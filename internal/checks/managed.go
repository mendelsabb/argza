package checks

// POL-0002: files the team said only config management may change (rules.conf `managed =`). argza keeps a
// stamp per file (inode, size, ctime), never the contents, so secrets in configs never reach its state or alerts.

import (
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"time"

	"github.com/mendelsabb/argza/internal/check"
	"github.com/mendelsabb/argza/internal/host"
	"github.com/mendelsabb/argza/internal/rules"
)

var polManaged = check.Check{ID: "POL-0002", Title: "A managed file was changed by hand", Category: "rules", Judgment: true, Event: true}

func init() {
	polManaged.Run, polManaged.Learn = runManaged, learnManaged
	check.Register(polManaged)
}

const (
	managedKnown  = "managed-files"
	managedBudget = 5000  // files per managed folder: bounded however big /etc/nginx gets
	managedMax    = 10000 // files in all: beyond this we say so instead of comparing a partial list
)

// managedFiles stamps every managed file. denied: some of them can't even be listed.
func managedFiles(h *host.Host, paths []string) (map[string]string, map[string]bool) {
	out := map[string]string{}
	denied := map[string]bool{}
	stamp := func(p string) {
		fi, err := h.Stat(p)
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				denied[p] = true
			}
			return
		}
		if fi.Mode().IsRegular() {
			s, _ := host.ChangeStamp(fi)
			out[p] = s
		}
	}
	for _, m := range paths {
		fi, err := h.Stat(m)
		switch {
		case errors.Is(err, fs.ErrPermission):
			denied[m] = true
		case err != nil:
			continue // doesn't exist (yet): when it appears, it's a new file
		case fi.IsDir():
			if _, err := h.ReadDir(m); errors.Is(err, fs.ErrPermission) {
				denied[m] = true
				continue
			}
			h.Walk([]string{m}, 6, managedBudget, nil, func(p string, d fs.DirEntry) {
				if d.Type().IsRegular() {
					stamp(p)
				}
			})
		default:
			stamp(m)
		}
	}
	return out, denied
}

// The known file holds the managed roots ("root\t/etc/nginx/") and a stamp per file ("file\t/path\tstamp"),
// so a change to the managed list is told apart from files being created or deleted.
func readManagedKnown() (files map[string]string, roots map[string]bool, err error) {
	k, err := readKnownN(managedKnown, 4<<20)
	if err != nil {
		return nil, nil, err
	}
	files, roots = map[string]string{}, map[string]bool{}
	for line := range k {
		f := strings.Split(line, "\t")
		switch {
		case len(f) == 2 && f[0] == "root":
			roots[f[1]] = true
		case len(f) == 3 && f[0] == "file":
			files[f[1]] = f[2]
		}
	}
	return files, roots, nil
}

func learnManaged(h *host.Host) {
	r := rules.Load(h)
	if len(r.Managed) == 0 {
		return
	}
	cur, _ := managedFiles(h, r.Managed)
	if len(cur) > managedMax {
		return
	}
	k := map[string]bool{}
	for _, m := range r.Managed {
		k["root\t"+m] = true
	}
	for p, s := range cur {
		k["file\t"+p+"\t"+s] = true
	}
	writeKnownN(managedKnown, k, managedMax+len(r.Managed))
}

// under reports whether p is the managed root m or inside it.
func under(p, m string) bool {
	return p == m || strings.HasPrefix(p, strings.TrimSuffix(m, "/")+"/")
}

func underAny(p string, roots map[string]bool) bool {
	for m := range roots {
		if under(p, m) {
			return true
		}
	}
	return false
}

func runManaged(h *host.Host) []check.Finding {
	r := rules.Load(h)
	if len(r.Managed) == 0 {
		return []check.Finding{polManaged.Skip("no managed files in the team rules (managed = in " + rules.Path + ")")}
	}
	if ok, why := stateReadable(); !ok {
		return []check.Finding{polManaged.Skip(why)}
	}
	cur, denied := managedFiles(h, r.Managed)
	if len(cur) > managedMax {
		return []check.Finding{polManaged.Unknown(fmt.Sprintf("%d managed files is more than argza compares (%d): list smaller folders", len(cur), managedMax))}
	}
	known, knownRoots, err := readManagedKnown()
	if err != nil {
		return []check.Finding{polManaged.Ok(fmt.Sprintf("recording %d managed files; changes made by hand will be reported", len(cur)))}
	}
	now := nowFn()
	// the sudo log is read only when something changed, not every 15 seconds
	var cmds []sudoCmd
	var logDenied, logMissing, loaded bool
	logCmds := func() {
		if !loaded {
			cmds, logDenied, logMissing = sudoLogWhere(h, now)
			loaded = true
		}
	}
	curRoots := map[string]bool{}
	for _, m := range r.Managed {
		curRoots[m] = true
	}
	expected := map[string]bool{}
	for _, u := range r.ManagedBy {
		expected[u] = true
	}
	var out []check.Finding
	report := func(p, what string) {
		var at = now
		if fi, err := h.Stat(p); err == nil {
			_, at = host.ChangeStamp(fi)
		}
		logCmds()
		a := whoDid(cmds, at, []string{p}, true)
		a.Denied, a.Journal = logDenied, logMissing
		if byConfigManagement(cmds, at, p, expected) {
			return
		}
		f := polManaged.Base(check.Warn, check.Medium)
		f.Confidence = "high"
		f.Subject = p
		f.Summary = fmt.Sprintf("managed file %s %s at %s%s", p, what, at.Local().Format("15:04"), a.words())
		if a.Cmd == nil {
			f.Summary += loggedIn(h)
		}
		if r.Window != nil && !r.Window.In(at) {
			f.Severity = check.High
			f.Summary += " · outside the change window (" + r.Window.Text + ")"
		}
		if r.Group != "" {
			f.Summary = "[" + r.Group + "] " + f.Summary
		}
		f.UntrustedHostText = []string{p}
		f.Evidence = map[string]string{"file": p, "change": what, "group": r.Group}
		if a.Cmd != nil {
			f.Evidence["sudo_user"] = a.Cmd.User
		}
		f.Why = "Your team said only config management changes this (" + rules.Path + "). A hand edit works until the " +
			"next deploy silently overwrites it, or it's the change nobody can explain during the next outage."
		f.Fix = &check.Fix{Investigate: true, Commands: []string{
			"ls -l --time=ctime " + q(p),
			"# put it back by running your config management, or commit the change there so it stays",
		}}
		out = append(out, f)
	}
	// a folder added to or removed from the managed list: baseline it quietly, say once that the list changed
	var added, removed []string
	for m := range curRoots {
		if !knownRoots[m] {
			added = append(added, m)
		}
	}
	for m := range knownRoots {
		if !curRoots[m] {
			removed = append(removed, m)
		}
	}
	if len(knownRoots) > 0 && (len(added) > 0 || len(removed) > 0) {
		sort.Strings(added)
		sort.Strings(removed)
		f := polManaged.Base(check.Warn, check.Low)
		f.Subject = "managed list"
		f.Summary = "the managed files list in " + rules.Path + " changed:"
		if len(added) > 0 {
			f.Summary += " added " + strings.Join(added, ", ")
		}
		if len(removed) > 0 {
			f.Summary += " removed " + strings.Join(removed, ", ")
		}
		f.Summary += " (their current files are the new baseline)"
		f.UntrustedHostText = append(added, removed...)
		f.Why = "What argza protects changed. Usually that's your team editing the rules; if not, someone is making room for a change."
		f.Fix = &check.Fix{Investigate: true, Commands: []string{"ls -l --time=ctime " + rules.Path}}
		out = append(out, f)
	}
	for p, s := range cur {
		if !underAny(p, knownRoots) && len(knownRoots) > 0 {
			continue // under a newly added folder: baseline, not "created"
		}
		old, ok := known[p]
		switch {
		case !ok:
			report(p, "was created")
		case old != s:
			report(p, "was changed")
		}
	}
	for p := range known {
		if _, ok := cur[p]; !ok && !underDenied(p, denied) && underAny(p, curRoots) {
			report(p, "was deleted")
		}
	}
	if len(out) == 0 {
		if len(denied) > 0 {
			return []check.Finding{polManaged.Unknown("some managed paths can't be read: " + strings.Join(keysOf(denied), ", ") + " (deep mode)")}
		}
		return []check.Finding{polManaged.Ok(fmt.Sprintf("%d managed files unchanged", len(cur)))}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Subject < out[j].Subject })
	return out
}

// byConfigManagement: the change was made by a managed_by account. Either its sudo command names the file,
// or every sudo command just before the change came from managed_by accounts: real Ansible runs
// "sh -c 'echo BECOME-SUCCESS-… ; python3 …/AnsiballZ_lineinfile.py'", which never names the target file.
// A hand edit made by someone else at the same moment still alerts.
func byConfigManagement(cmds []sudoCmd, at time.Time, p string, expected map[string]bool) bool {
	if len(expected) == 0 {
		return false
	}
	var window []sudoCmd
	for _, c := range cmds {
		if !c.When.After(at.Add(5*time.Second)) && at.Sub(c.When) <= 2*time.Minute {
			window = append(window, c)
		}
	}
	for _, c := range window { // a managed_by command that names the file settles it
		if expected[c.User] && mentions(c.Cmd, p) {
			return true
		}
	}
	for _, c := range window { // otherwise only if nobody else ran sudo then
		if !expected[c.User] {
			return false
		}
	}
	return len(window) > 0
}

func underDenied(p string, denied map[string]bool) bool {
	for d := range denied {
		if p == d || strings.HasPrefix(p, strings.TrimSuffix(d, "/")+"/") {
			return true
		}
	}
	return false
}

func keysOf(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
