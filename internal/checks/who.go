package checks

// "Who did it": the sudo command behind a change, read from the system's own auth log. argza never runs
// journalctl (it runs no other program, and that promise is tested); on Debian/Ubuntu/RHEL with rsyslog the
// same lines are in /var/log/auth.log or /var/log/secure, readable in deep mode. Command lines are masked
// by the redactor (mysql -pSecret, tokens) before they go anywhere.

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mendelsabb/argza/internal/host"
	"github.com/mendelsabb/argza/internal/journal"
	"github.com/mendelsabb/argza/internal/redact"
)

var authLogs = []string{"/var/log/auth.log", "/var/log/secure"}

// sudoTail: how much of the log to read. 512 KiB is days of sudo lines on a normal server.
const sudoTail = 512 << 10

type sudoCmd struct {
	When    time.Time
	User    string // who typed sudo
	As      string // USER= (root, or another account)
	Cmd     string // as logged: mask it (String does) before it goes anywhere
	Ansible bool
	Source  string // "the journal" (sender verified by journald) or "auth.log" (plain text anyone can add to)
	// Unreadable: the journal shows a sudo command by User at When, but its text was compressed
	Unreadable bool
}

// sudoLog reads recent sudo commands. denied: the log exists but this run can't read it (not deep mode).
func sudoLog(h *host.Host, now time.Time) (cmds []sudoCmd, denied bool) {
	cmds, denied, _ = sudoLogWhere(h, now)
	return cmds, denied
}

// sudoLogWhere also reports missing: neither a journal nor auth.log/secure to read.
func sudoLogWhere(h *host.Host, now time.Time) (cmds []sudoCmd, denied, missing bool) {
	// the journal first: journald records which program sent each line (_COMM, _EXE come from the kernel),
	// so a line written with `logger -t sudo` can't pass for sudo's
	// If no journal file could be parsed (a newer format, damage), or none had a sudo entry at all, auth.log
	// is still read: "couldn't read the journal" must never turn into "nobody ran sudo".
	jc, jfound, jdenied, jparsed := sudoJournal(h, now)
	if jparsed && len(jc) > 0 {
		return jc, false, false
	}
	missing = true
	for _, p := range authLogs {
		b, err := h.ReadTail(p, sudoTail)
		if errors.Is(err, fs.ErrPermission) {
			denied, missing = true, false
			continue
		}
		if err != nil {
			continue
		}
		missing = false
		for _, l := range strings.Split(string(b), "\n") {
			if c, ok := parseSudoLine(l, now); ok {
				c.Source = "auth.log"
				cmds = append(cmds, c)
			}
		}
		return cmds, false, false
	}
	if jparsed {
		return nil, false, false // the journal was read: nobody ran sudo in the window
	}
	if jfound && jdenied {
		return nil, true, false // journal only, and it needs deep mode
	}
	return nil, denied, missing
}

// sudoWindow: how far back "who" looks. whoDid uses 15 minutes; a little more for clock skew.
const sudoWindow = 20 * time.Minute

// sudoExes are the real sudo binaries. _EXE is recorded by journald from the kernel, so only the full path
// can be trusted: _COMM is just the program's name, and `cp /usr/bin/logger ~/sudo` would pass a name check.
// /usr/lib/cargo/bin/sudo is sudo-rs (Ubuntu 25.10+).
var sudoExes = map[string]bool{"/usr/bin/sudo": true, "/bin/sudo": true, "/usr/sbin/sudo": true,
	"/usr/local/bin/sudo": true, "/usr/lib/cargo/bin/sudo": true}

// sudoJournal reads sudo's entries of the last 20 minutes from the journal: the system file and the per-user
// files (journald splits by UID by default, and sudo's lines are filed under the user who ran it), plus any
// archive rotated within the window. found: journal files exist; denied: none could be opened; parsed: at
// least one file was readable as a journal.
func sudoJournal(h *host.Host, now time.Time) (cmds []sudoCmd, found, denied, parsed bool) {
	var files []string
	for _, d := range []string{"/var/log/journal", "/run/log/journal"} {
		for _, g := range []string{"/*/system.journal", "/*/user-*.journal"} {
			for _, p := range h.Glob(d + g) {
				if !strings.Contains(path.Base(p), "@") {
					files = append(files, p)
				}
			}
		}
		for _, a := range append(h.Glob(d+"/*/system@*.journal"), h.Glob(d+"/*/user-*@*.journal")...) {
			if fi, err := h.Stat(a); err == nil && now.Sub(fi.ModTime()) < sudoWindow {
				files = append(files, a) // rotated during the window: it holds the start of it
			}
		}
		if _, err := h.ReadDir(d); errors.Is(err, fs.ErrPermission) {
			found, denied = true, true
		}
	}
	opened := false
	for _, p := range files {
		found = true
		f, err := h.OpenRegular(p)
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				denied = true
			}
			continue
		}
		opened = true
		st, _ := f.Stat()
		r, err := journal.Open(f, st.Size())
		if err != nil {
			f.Close()
			continue
		}
		parsed = true
		es, _ := r.Matching("_COMM=sudo", now.Add(-sudoWindow), []string{"_EXE", "MESSAGE", "_UID"}, 2000)
		f.Close()
		for _, e := range es {
			if !sudoExes[e.Fields["_EXE"]] {
				if _, ok := e.Fields["_EXE"]; ok || e.Skipped == 0 {
					continue // a program called sudo that isn't sudo: forged
				}
			}
			msg, ok := e.Fields["MESSAGE"]
			if !ok && e.Skipped > 0 {
				// sudo said something we can't read (compressed: a long command). It still counts: it's a sudo
				// command by this user at this time, and it must not be read as "nobody ran sudo".
				u := e.Fields["_UID"]
				if uid, err := strconv.Atoi(u); err == nil {
					u = userName(h, uid)
				}
				cmds = append(cmds, sudoCmd{When: e.When, User: u, Source: "the journal", Unreadable: true})
				continue
			}
			if c, ok := parseSudoMessage(msg); ok {
				c.When, c.Source = e.When, "the journal"
				cmds = append(cmds, c)
			}
		}
	}
	if opened {
		denied = false
	}
	sort.SliceStable(cmds, func(i, k int) bool { return cmds[i].When.Before(cmds[k].When) })
	return cmds, found, denied, parsed
}

// parseSudoLine reads one rsyslog line, in either timestamp format:
//
//	2026-12-24T17:13:08.123456+02:00 web-3 sudo:      dev : TTY=pts/0 ; PWD=/home/dev ; USER=root ; COMMAND=/usr/bin/vim /etc/nginx/nginx.conf
//	Dec 24 17:13:08 web-3 sudo:      dev : TTY=pts/0 ; PWD=/home/dev ; USER=root ; COMMAND=/usr/bin/vim /etc/nginx/nginx.conf
func parseSudoLine(l string, now time.Time) (sudoCmd, bool) {
	i := strings.Index(l, " sudo: ")
	if i < 0 {
		i = strings.Index(l, " sudo[")
		if i < 0 {
			return sudoCmd{}, false
		}
	}
	head, rest := l[:i], l[i:]
	j := strings.Index(rest, ": ")
	if j < 0 {
		return sudoCmd{}, false
	}
	c, ok := parseSudoMessage(rest[j+2:])
	if !ok {
		return sudoCmd{}, false
	}
	// timestamp: the host name is the last field of head
	hf := strings.Fields(head)
	if len(hf) < 2 {
		return sudoCmd{}, false
	}
	ts := strings.Join(hf[:len(hf)-1], " ")
	if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
		c.When = t
	} else if t, err := time.ParseInLocation("Jan _2 15:04:05", ts, time.Local); err == nil {
		c.When = time.Date(now.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, time.Local)
		if c.When.After(now.Add(24 * time.Hour)) { // "Dec 31" read on Jan 1
			c.When = c.When.AddDate(-1, 0, 0)
		}
	} else {
		return sudoCmd{}, false
	}
	return c, true
}

// parseSudoMessage reads sudo's message: "dev : TTY=pts/0 ; PWD=/home/dev ; USER=root ; COMMAND=/usr/bin/vim x".
func parseSudoMessage(rest string) (sudoCmd, bool) {
	rest = strings.TrimSpace(rest)
	user, fields, ok := strings.Cut(rest, " : ")
	if !ok || strings.Contains(fields, "incorrect password") || strings.Contains(fields, "NOT in sudoers") ||
		strings.Contains(fields, "command not allowed") || !strings.Contains(fields, "COMMAND=") {
		return sudoCmd{}, false // a refused attempt ran nothing
	}
	// only sudo's own "ran a command" format: every part before COMMAND is KEY=value (TTY, PWD, USER, GROUP,
	// ENV, TSID, CHROOT, CWD). Refusals like "a password is required ; ..." have a free-text part.
	if pre, _, _ := strings.Cut(fields, "COMMAND="); true {
		for _, seg := range strings.Split(strings.TrimSuffix(strings.TrimSpace(pre), ";"), " ; ") {
			seg = strings.TrimSpace(seg)
			k, _, ok := strings.Cut(seg, "=")
			if seg == "" {
				continue
			}
			if !ok || k == "" || strings.ToUpper(k) != k || strings.ContainsAny(k, " \t") {
				return sudoCmd{}, false
			}
		}
	}
	c := sudoCmd{User: strings.TrimSpace(user)}
	for _, kv := range strings.Split(fields, " ; ") {
		k, v, _ := strings.Cut(strings.TrimSpace(kv), "=")
		switch k {
		case "USER":
			c.As = v
		case "COMMAND":
			// COMMAND is last and may itself contain " ; " (sh -c "a ; b"): take everything after it
			if x := strings.Index(fields, "COMMAND="); x >= 0 {
				v = fields[x+len("COMMAND="):]
			}
			c.Ansible = strings.Contains(v, "BECOME-SUCCESS-")
			c.Cmd = v
		}
	}
	if exe := strings.Fields(c.Cmd); len(exe) > 0 && strings.HasSuffix(exe[0], "/argza") || c.Cmd == "argza" {
		return sudoCmd{}, false // argza's own runs explain nothing (and would blame whoever ran a scan)
	}
	return c, c.User != ""
}

func (c sudoCmd) String() string {
	if c.Unreadable {
		return fmt.Sprintf("%s shows %s ran a sudo command at %s (too long to read here: journalctl _COMM=sudo shows it)",
			c.Source, c.User, c.When.Local().Format("15:04"))
	}
	cmd := redact.String(c.Cmd)
	if c.Ansible {
		cmd = "an Ansible task (become)"
	} else if len(cmd) > 120 {
		cmd = cmd[:117] + "..."
	}
	as := ""
	if c.As != "" && c.As != "root" {
		as = " -u " + c.As
	}
	// "auth.log shows": any local account can write a line that looks like sudo's (logger -t sudo), so that
	// is what the log says, not proof. "the journal shows" is backed by journald's record of the sender.
	src := c.Source
	if src == "" {
		src = "auth.log"
	}
	return fmt.Sprintf("%s shows %s ran sudo%s %s at %s", src, c.User, as, cmd, c.When.Local().Format("15:04"))
}

// attribution is what we could learn about who caused a change at time `at`.
type attribution struct {
	Cmd     *sudoCmd
	Matched bool // the command mentions the changed thing (port, file, account)
	Denied  bool // the log exists but needs deep mode
	Journal bool // no sudo history to read at all (no journal files, no auth log)
}

// whoDid finds the sudo command behind a change at `at`: one that mentions any hint (a port, a path, an
// account) within 15 minutes before; failing that, the last sudo command in the 2 minutes before.
func whoDid(cmds []sudoCmd, at time.Time, hints []string, closest bool) attribution {
	var best, near *sudoCmd
	for i := range cmds {
		c := &cmds[i]
		if c.When.After(at.Add(time.Minute)) || at.Sub(c.When) > 15*time.Minute {
			continue
		}
		for _, hnt := range hints {
			if mentions(c.Cmd, hnt) {
				best = c // later lines win: the most recent matching command
				break
			}
		}
		if at.Sub(c.When) <= 2*time.Minute {
			near = c
		}
	}
	switch {
	case best != nil:
		return attribution{Cmd: best, Matched: true}
	case near != nil && closest:
		return attribution{Cmd: near}
	}
	return attribution{}
}

// words says it honestly: a command that names the change, or only the closest one in time.
func (a attribution) words() string {
	switch {
	case a.Cmd != nil && a.Matched:
		return " · " + a.Cmd.String()
	case a.Cmd != nil:
		return " · closest sudo command: " + a.Cmd.String()
	case a.Denied:
		return " · (deep mode would show the sudo command behind it)"
	case a.Journal:
		return " · (no sudo history is kept on this system)"
	}
	return ""
}

// mentions reports whether cmd contains hint as a whole word: account "dev" must not match /dev/null, and port
// 8080 must not match 18080. Paths match whole: "/etc/nginx/" matches "/etc/nginx/nginx.conf".
func mentions(cmd, hint string) bool {
	if len(hint) < 2 {
		return false
	}
	word := func(b byte) bool {
		return b == '_' || b == '-' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
	}
	for i := 0; i+len(hint) <= len(cmd); {
		j := strings.Index(cmd[i:], hint)
		if j < 0 {
			return false
		}
		j += i
		before := j == 0 || !word(cmd[j-1]) && cmd[j-1] != '/'
		if strings.HasPrefix(hint, "/") {
			before = j == 0 || !word(cmd[j-1])
		}
		end := j + len(hint)
		after := end == len(cmd) || !word(cmd[end]) || strings.HasSuffix(hint, "/")
		if before && after {
			return true
		}
		i = j + 1
	}
	return false
}
