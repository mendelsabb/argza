package checks

// POL-0001: the team's rules (/etc/argza/rules.conf; see README "Team rules"). Each rule is checked with data
// argza already measures; a break names what changed and who was on the server, and says how to undo
// it. "Who" is evidence, not a verdict: the socket's owner for a port, the sessions open at the time.

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mendelsabb/argza/internal/check"
	"github.com/mendelsabb/argza/internal/host"
	"github.com/mendelsabb/argza/internal/rules"
)

var polRule = check.Check{ID: "POL-0001", Title: "A team rule is broken", Category: "rules", Judgment: true}

func init() {
	polRule.Run, polRule.Learn = runPolicy, learnPolicy
	check.Register(polRule)
}

// RuleResult is one rule on one server: kept, broken (with details), or excepted.
type RuleResult struct {
	Rule      string   `json:"rule"` // ports, users, ssh_passwords, ...
	Want      string   `json:"want"` // what the rule says, in words
	Kept      bool     `json:"kept"`
	Breaks    []string `json:"breaks,omitempty"`         // one per broken item ("port 8080 open to the network")
	Detail    []string `json:"items,omitempty"`          // the item keys used for exceptions ("8080")
	Excepted  []string `json:"allowed,omitempty"`        // breaks accepted by an exception, with its reason and end date
	Expired   []string `json:"exception_over,omitempty"` // exceptions that ran out
	Unchecked string   `json:"unchecked,omitempty"`      // why it couldn't be checked ("" if it was)
}

// runID runs another check and returns its problems (warn/fail).
func runID(h *host.Host, id string) ([]check.Finding, bool) {
	fs, conclusive, _ := runIDNote(h, id)
	return fs, conclusive
}

// runIDNote also says when the check had nothing to look at (it only skipped).
func runIDNote(h *host.Host, id string) ([]check.Finding, bool, bool) {
	for _, c := range check.All() {
		if c.ID == id && c.Run != nil {
			var out []check.Finding
			conclusive, onlySkipped := false, true
			for _, f := range c.Run(h) {
				if f.Status != check.Skipped {
					onlySkipped = false
				}
				switch f.Status {
				case check.Warn, check.Fail:
					out = append(out, f)
					conclusive = true
				case check.Pass, check.Skipped: // skipped = nothing to check here (e.g. no database), so the rule holds
					conclusive = true
				}
			}
			return out, conclusive, onlySkipped && conclusive
		}
	}
	return nil, false, false
}

func userName(h *host.Host, uid int) string {
	if pw, err := h.Lines("/etc/passwd"); err == nil {
		for _, l := range pw {
			if f := strings.Split(l, ":"); len(f) > 2 && f[2] == strconv.Itoa(uid) {
				return f[0]
			}
		}
	}
	return "uid " + strconv.Itoa(uid)
}

// EvaluateRules checks the server against the team's rules.
func EvaluateRules(h *host.Host, r rules.Rules, now time.Time) []RuleResult {
	var out []RuleResult
	add := func(rr RuleResult) {
		// apply exceptions item by item
		var keep, keepD []string
		for i, b := range rr.Breaks {
			d := ""
			if i < len(rr.Detail) {
				d = rr.Detail[i]
			}
			if e, ok := r.Exception(rr.Rule, d, now); ok {
				if e.Active(now) {
					rr.Excepted = append(rr.Excepted, fmt.Sprintf("%s (accepted until %s: %s)", b, e.Until.Format("2006-01-02"), e.Reason))
					continue
				}
				rr.Expired = append(rr.Expired, fmt.Sprintf("%s (exception ended %s)", b, e.Until.Format("2006-01-02")))
			}
			keep, keepD = append(keep, b), append(keepD, d)
		}
		rr.Breaks, rr.Detail = keep, keepD
		rr.Kept = len(rr.Breaks) == 0 && rr.Unchecked == ""
		out = append(out, rr)
	}

	if r.Ports != nil {
		rr := RuleResult{Rule: "ports", Want: "only ports " + joinInts(r.Ports) + " reachable from the network"}
		allowed := map[int]bool{}
		for _, p := range r.Ports {
			allowed[p] = true
		}
		ls, err := listeners(h)
		if err != nil {
			rr.Unchecked = "cannot read /proc/net/tcp"
		}
		seen := map[int]bool{}
		for _, l := range ls {
			ex := exposure(l.ip)
			if ex == "" || allowed[l.port] || seen[l.port] {
				continue
			}
			seen[l.port] = true
			who := ""
			if l.uid >= 0 {
				who = ", opened by a process running as " + userName(h, l.uid)
			}
			rr.Breaks = append(rr.Breaks, fmt.Sprintf("port %d open on %s%s", l.port, ex, who))
			rr.Detail = append(rr.Detail, strconv.Itoa(l.port))
		}
		add(rr)
	}
	if r.Users != nil {
		rr := RuleResult{Rule: "users", Want: "only " + strings.Join(r.Users, ", ") + " (and root) can log in"}
		allowed := map[string]bool{"root": true, "argza": true}
		for _, u := range r.Users {
			allowed[u] = true
		}
		as, err := accounts(h)
		if err != nil {
			rr.Unchecked = "cannot read /etc/passwd"
		}
		for _, a := range as {
			if allowed[a.Name] || !canLogin(a) || (a.UID > 0 && a.UID < 1000 && !neverLogin[a.Name]) {
				continue // system accounts are USR-0004's job, except the ones that should never log in
			}
			rr.Breaks = append(rr.Breaks, fmt.Sprintf("account %s can log in (shell %s)", a.Name, a.Shell))
			rr.Detail = append(rr.Detail, a.Name)
		}
		add(rr)
	}
	// rules that are "this check must pass"
	type byCheck struct {
		on   bool
		rule string
		want string
		id   string
	}
	for _, b := range []byCheck{
		{r.SSHPasswords != nil && !*r.SSHPasswords, "ssh_passwords", "SSH accepts keys only, no passwords", "SSH-0001"},
		{r.RootLogin != nil && !*r.RootLogin, "root_login", "root can't log in over SSH with a password", "SSH-0002"},
		{r.PasswordlessSudo != nil && !*r.PasswordlessSudo, "passwordless_sudo", "sudo always asks for a password", "USR-0002"},
		{r.Firewall, "firewall", "a host firewall is on", "FW-0001"},
		{r.AutoUpdates, "auto_updates", "automatic security updates are on", "UPD-0001"},
		{r.Backups, "backups", "databases are backed up", "BAK-0001"},
		{r.TimeSync, "time_sync", "the clock is synchronised", "TIME-0001"},
	} {
		if !b.on {
			continue
		}
		rr := RuleResult{Rule: b.rule, Want: b.want}
		fs, conclusive, nothing := runIDNote(h, b.id)
		if nothing {
			rr.Want += " (nothing to check on this server)"
		}
		if !conclusive {
			rr.Unchecked = "needs more access to check (run with sudo, or deep mode)"
		}
		for _, f := range fs {
			rr.Breaks = append(rr.Breaks, f.Summary)
			rr.Detail = append(rr.Detail, f.Subject)
		}
		add(rr)
	}
	if r.MaxDisk > 0 {
		rr := RuleResult{Rule: "max_disk", Want: fmt.Sprintf("no disk above %d%%", r.MaxDisk)}
		ms, err := mounts(h)
		if err != nil {
			rr.Unchecked = "cannot list filesystems"
		}
		for _, m := range ms {
			st, err := h.Statfs(m.dir)
			if err != nil || st.Total == 0 {
				continue
			}
			if p := pct(st.Total-st.Free, st.Total); p > float64(r.MaxDisk) {
				rr.Breaks = append(rr.Breaks, fmt.Sprintf("%s is %.0f%% full", m.dir, p))
				rr.Detail = append(rr.Detail, m.dir)
			}
		}
		add(rr)
	}
	return out
}

func joinInts(xs []int) string {
	s := make([]string, len(xs))
	for i, x := range xs {
		s[i] = strconv.Itoa(x)
	}
	return strings.Join(s, ", ")
}

// ruleHints are words a sudo command behind each kind of break would contain.
var ruleHints = map[string][]string{
	"ssh_passwords":     {"sshd_config", "sshd"},
	"root_login":        {"sshd_config", "sshd"},
	"passwordless_sudo": {"sudoers", "visudo"},
	"firewall":          {"ufw", "firewall", "iptables", "nft"},
	"auto_updates":      {"unattended", "apt-config", "dnf-automatic"},
	"time_sync":         {"timedatectl", "chrony", "timesyncd", "ntp"},
	"users":             {"useradd", "adduser", "usermod", "chsh"},
}

var undo = map[string]string{
	"ports":             "sudo ss -tlnp | grep ':<port> '   # which program; stop it, bind it to 127.0.0.1, or add an exception",
	"users":             "sudo usermod -s /usr/sbin/nologin <account>   # or add it to users = in " + rules.Path,
	"ssh_passwords":     "argza explain SSH-0001   # the exact steps to turn SSH passwords off safely",
	"root_login":        "argza explain SSH-0002",
	"passwordless_sudo": "argza explain USR-0002",
	"firewall":          "argza explain FW-0001",
	"auto_updates":      "argza explain UPD-0001",
	"backups":           "argza explain BAK-0001",
	"time_sync":         "argza explain TIME-0001",
	"max_disk":          "argza explain DISK-0001",
}

func runPolicy(h *host.Host) []check.Finding {
	r := rules.Load(h)
	if !r.Exists {
		return []check.Finding{polRule.Skip("no team rules on this server (create them: sudo argza rules init)")}
	}
	now := nowFn()
	results := EvaluateRules(h, r, now)
	who := loggedIn(h)
	seen, haveSeen := readBreaks()
	att := newBreakWho(h, now)
	outside := r.Window != nil && !r.Window.In(now)
	var out []check.Finding
	kept := 0
	for _, rr := range results {
		if rr.Kept {
			kept++
		}
		for i, b := range rr.Breaks {
			f := polRule.Base(check.Warn, check.High)
			f.Confidence = "high"
			f.Subject = rr.Rule + ":" + rr.Detail[i]
			// who: worked out once, when the break first appeared, and remembered. A break that was already
			// there when argza started gets no sudo name: whoever ran sudo last didn't cause it.
			key := rr.Rule + ":" + rr.Detail[i]
			text, known := seen[key]
			if !known && haveSeen {
				text = att.of(rr.Rule, rr.Detail[i])
			}
			f.Summary = fmt.Sprintf("rule broken: %s (rule: %s)%s", b, rr.Want, text)
			if text == "" {
				f.Summary += who
			}
			if outside {
				f.Summary += " · outside the change window (" + r.Window.Text + ")"
			}
			if r.Group != "" {
				f.Summary = "[" + r.Group + "] " + f.Summary
			}
			f.UntrustedHostText = []string{b}
			f.Evidence = map[string]string{"rule": rr.Rule, "item": rr.Detail[i], "group": r.Group}
			f.Why = "Your team agreed this server must look a certain way (" + rules.Path + "). Something changed it. " +
				"If it was on purpose, put it back or add a dated exception so everyone knows why."
			cmd := strings.ReplaceAll(strings.ReplaceAll(undo[rr.Rule], "<port>", rr.Detail[i]), "<account>", rr.Detail[i])
			f.Fix = &check.Fix{Investigate: true, Commands: []string{cmd,
				fmt.Sprintf("# accepted on purpose? add to %s: except = %s %s until YYYY-MM-DD <reason>", rules.Path, rr.Rule, rr.Detail[i])}}
			out = append(out, f)
		}
	}
	if len(r.Problems) > 0 {
		f := polRule.Base(check.Warn, check.Medium)
		f.Subject = "rules.conf"
		f.Summary = "some lines in " + rules.Path + " were not understood: " + strings.Join(r.Problems, "; ")
		f.Why = "A rule that isn't understood isn't checked."
		f.Fix = &check.Fix{Commands: []string{"sudo nano " + rules.Path}}
		out = append(out, f)
	}
	if len(out) == 0 {
		return []check.Finding{polRule.Ok(fmt.Sprintf("all %d team rules kept", kept))}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Subject < out[j].Subject })
	return out
}

// --- first-seen attribution for rule breaks ---------------------------------------------------------------

const breaksKnown = "rule-breaks"

// readBreaks returns what was learned about each open break ("rule:item" -> who text). ok is false before
// the watcher's first round, when every break is one that was already there.
func readBreaks() (map[string]string, bool) {
	k, err := readKnown(breaksKnown)
	if err != nil {
		return nil, false
	}
	m := map[string]string{}
	for line := range k {
		key, text, _ := strings.Cut(line, "\t")
		m[key] = text
	}
	return m, true
}

// breakWho reads the sudo log at most once, and only if a new break needs it.
type breakWho struct {
	h       *host.Host
	now     time.Time
	loaded  bool
	cmds    []sudoCmd
	denied  bool
	missing bool
}

func newBreakWho(h *host.Host, now time.Time) *breakWho { return &breakWho{h: h, now: now} }

func (b *breakWho) of(rule, item string) string {
	if !b.loaded {
		b.cmds, b.denied, b.missing = sudoLogWhere(b.h, b.now)
		b.loaded = true
	}
	a := whoDid(b.cmds, b.now, append([]string{item}, ruleHints[rule]...), false)
	a.Denied, a.Journal = b.denied, b.missing
	return a.words()
}

// learnPolicy remembers the open breaks and, for new ones, who caused them.
func learnPolicy(h *host.Host) {
	r := rules.Load(h)
	if !r.Exists {
		return
	}
	now := nowFn()
	seen, haveSeen := readBreaks()
	att := newBreakWho(h, now)
	out := map[string]bool{}
	for _, rr := range EvaluateRules(h, r, now) {
		for _, d := range rr.Detail {
			key := rr.Rule + ":" + d
			text, ok := seen[key]
			if !ok && haveSeen {
				text = att.of(rr.Rule, d)
			}
			out[key+"\t"+text] = true
		}
	}
	writeKnown(breaksKnown, out)
}
