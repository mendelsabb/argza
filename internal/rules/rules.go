// Package rules reads the team's rules for a server (/etc/argza/rules.conf): what the team agreed the
// server must look like. argza checks the server against them all the time and reports every break with
// what changed, who was on the server and how to put it back. It never blocks anything (detect and alert
// only, decided 2026-12-24).
//
// The format is the same "key = value" as profile.conf and alerts.conf: no parser dependency, easy to ship
// with Ansible or a ConfigMap, easy to diff. Explicit lines override the pack they come after.
package rules

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mendelsabb/argza/internal/host"
)

const Path = "/etc/argza/rules.conf"

// Rules is what the team asked for. A nil or zero field means "no rule about this".
type Rules struct {
	Group            string
	Packs            []string
	Ports            []int    // only these ports may be reachable from the network
	Users            []string // only these accounts may log in (root is implied)
	SSHPasswords     *bool    // false: SSH must not accept passwords
	RootLogin        *bool    // false: root must not log in over SSH with a password
	PasswordlessSudo *bool    // false: nobody may sudo without a password
	Firewall         bool     // a host firewall must be on
	AutoUpdates      bool     // automatic security updates must be on
	Backups          bool     // databases must show signs of backups
	TimeSync         bool     // the clock must be synchronised
	MaxDisk          int      // no filesystem above this %
	Managed          []string // files and folders only config management may change
	ManagedBy        []string // accounts whose sudo changes are expected (the Ansible/CI user)
	Window           *Window  // when changes are allowed
	Except           []Exception
	Problems         []string // lines we couldn't understand (shown to the user, never fatal)
	Exists           bool
}

// Exception is an accepted, time-limited break: who accepted it, why, until when.
type Exception struct {
	Rule   string // e.g. "ports"
	Detail string // e.g. "8080" ("" = the whole rule)
	Until  time.Time
	Reason string
}

// Active reports whether the exception still applies at t.
func (e Exception) Active(t time.Time) bool { return e.Until.IsZero() || !t.After(e.Until) }

// Packs are ready-made rule sets. They are starting points written from the security study, not
// certifications: "production" does not make a server SOC 2 compliant, it covers what such audits ask first.
var Packs = map[string][]string{
	"basics": {
		"ssh_passwords = no", "root_login = no", "firewall = required", "auto_updates = required", "max_disk = 90",
	},
	"production": {
		"pack = basics", "passwordless_sudo = no", "backups = required", "time_sync = required", "max_disk = 85",
	},
	"strict": {
		"pack = production", "max_disk = 80",
	},
}

// PackNames lists the packs in a stable order.
func PackNames() []string {
	var n []string
	for k := range Packs {
		n = append(n, k)
	}
	sort.Strings(n)
	return n
}

// Load reads the rules file. A missing file means no rules (argza works without them).
func Load(h *host.Host) Rules {
	var r Rules
	lines, err := h.Lines(Path)
	if err != nil {
		return r
	}
	r.Exists = true
	for i, l := range lines {
		r.apply(strings.TrimSpace(l), i+1, 0)
	}
	return r
}

// Parse reads rules from text (tests, and the hub later).
func Parse(text string) Rules {
	r := Rules{Exists: true}
	for i, l := range strings.Split(text, "\n") {
		r.apply(strings.TrimSpace(l), i+1, 0)
	}
	return r
}

func no(v string) *bool {
	switch strings.ToLower(v) {
	case "no", "false", "off", "never", "forbidden":
		b := false
		return &b
	case "yes", "true", "on", "allowed":
		b := true
		return &b
	}
	return nil
}

func required(v string) (bool, bool) {
	switch strings.ToLower(v) {
	case "required", "yes", "on", "true":
		return true, true
	case "no", "off", "false", "optional":
		return false, true
	}
	return false, false
}

func (r *Rules) apply(l string, n, depth int) {
	if i := strings.Index(l, " #"); i >= 0 {
		l = strings.TrimSpace(l[:i])
	}
	if l == "" || strings.HasPrefix(l, "#") {
		return
	}
	k, v, ok := strings.Cut(l, "=")
	k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
	bad := func(why string) { r.Problems = append(r.Problems, fmt.Sprintf("line %d: %s", n, why)) }
	if !ok {
		bad("expected key = value")
		return
	}
	switch k {
	case "group":
		r.Group = v
	case "pack":
		p, found := Packs[strings.ToLower(v)]
		if !found || depth > 3 {
			bad("unknown pack " + strconv.Quote(v) + " (packs: " + strings.Join(PackNames(), ", ") + ")")
			return
		}
		if depth == 0 { // the packs the team named, not the ones they include
			r.Packs = append(r.Packs, strings.ToLower(v))
		}
		for _, pl := range p {
			r.apply(pl, n, depth+1)
		}
	case "ports":
		r.Ports = []int{}
		for _, f := range strings.FieldsFunc(v, func(c rune) bool { return c == ',' || c == ' ' }) {
			p, err := strconv.Atoi(f)
			if err != nil || p < 1 || p > 65535 {
				bad("not a port: " + strconv.Quote(f))
				continue
			}
			r.Ports = append(r.Ports, p)
		}
	case "users":
		r.Users = strings.FieldsFunc(v, func(c rune) bool { return c == ',' || c == ' ' })
	case "ssh_passwords", "root_login", "passwordless_sudo":
		b := no(v)
		if b == nil {
			bad(k + " must be yes or no")
			return
		}
		*map[string]**bool{"ssh_passwords": &r.SSHPasswords, "root_login": &r.RootLogin, "passwordless_sudo": &r.PasswordlessSudo}[k] = b
	case "firewall", "auto_updates", "backups", "time_sync":
		b, ok := required(v)
		if !ok {
			bad(k + " must be required or no")
			return
		}
		*map[string]*bool{"firewall": &r.Firewall, "auto_updates": &r.AutoUpdates, "backups": &r.Backups, "time_sync": &r.TimeSync}[k] = b
	case "max_disk":
		p, err := strconv.Atoi(strings.TrimSuffix(v, "%"))
		if err != nil || p < 1 || p > 100 {
			bad("max_disk must be a percentage")
			return
		}
		r.MaxDisk = p
	case "managed":
		for _, f := range strings.Fields(v) {
			if !strings.HasPrefix(f, "/") || strings.Contains(f, "..") {
				bad("managed: " + strconv.Quote(f) + " must be an absolute path")
				continue
			}
			r.Managed = append(r.Managed, f)
		}
	case "managed_by":
		r.ManagedBy = strings.FieldsFunc(v, func(c rune) bool { return c == ',' || c == ' ' })
	case "change_window":
		w, err := ParseWindow(v)
		if err != nil {
			bad("change_window: " + err.Error())
			return
		}
		r.Window = &w
	case "except":
		// except = <rule> [detail] until YYYY-MM-DD <reason...>
		f := strings.Fields(v)
		e := Exception{}
		if len(f) == 0 {
			bad("except needs a rule name")
			return
		}
		e.Rule = strings.ToLower(f[0])
		rest := f[1:]
		if len(rest) > 0 && rest[0] != "until" {
			e.Detail, rest = rest[0], rest[1:]
		}
		if len(rest) >= 2 && rest[0] == "until" {
			t, err := time.ParseInLocation("2006-01-02", rest[1], time.Local)
			if err != nil {
				bad("except: date must be YYYY-MM-DD")
				return
			}
			e.Until, rest = t.Add(24*time.Hour-time.Second), rest[2:] // the whole last day
		} else {
			bad("except needs an end date: except = " + e.Rule + " until YYYY-MM-DD reason")
			return
		}
		e.Reason = strings.Join(rest, " ")
		if e.Reason == "" {
			bad("except needs a reason, so everyone knows why it's allowed")
			return
		}
		r.Except = append(r.Except, e)
	default:
		bad("unknown rule " + strconv.Quote(k))
	}
}

// Window is when changes are allowed, in the server's local time: days and an hour range.
type Window struct {
	Days     [7]bool // time.Weekday index
	From, To int     // minutes after midnight; To may be < From (overnight window)
	Text     string
}

var dayIdx = map[string]int{"sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6}

// ParseWindow reads "Sun-Thu 09:00-17:00", "Mon,Wed 22:00-02:00" or "daily 08:00-20:00".
func ParseWindow(v string) (Window, error) {
	w := Window{Text: v}
	f := strings.Fields(v)
	if len(f) != 2 {
		return w, fmt.Errorf("write it like: Sun-Thu 09:00-17:00")
	}
	if strings.EqualFold(f[0], "daily") {
		for i := range w.Days {
			w.Days[i] = true
		}
	} else {
		for _, part := range strings.Split(strings.ToLower(f[0]), ",") {
			a, b, rng := strings.Cut(part, "-")
			ai, ok1 := dayIdx[a]
			bi, ok2 := dayIdx[b]
			if !rng {
				bi, ok2 = ai, ok1
			}
			if !ok1 || !ok2 {
				return w, fmt.Errorf("unknown day in %q (use Sun Mon Tue Wed Thu Fri Sat)", part)
			}
			for i := ai; ; i = (i + 1) % 7 {
				w.Days[i] = true
				if i == bi {
					break
				}
			}
		}
	}
	hm := func(s string) (int, error) {
		t, err := time.Parse("15:04", s)
		if err != nil {
			return 0, fmt.Errorf("time %q must be HH:MM", s)
		}
		return t.Hour()*60 + t.Minute(), nil
	}
	a, b, ok := strings.Cut(f[1], "-")
	if !ok {
		return w, fmt.Errorf("hours must be like 09:00-17:00")
	}
	var err error
	if w.From, err = hm(a); err != nil {
		return w, err
	}
	if w.To, err = hm(b); err != nil {
		return w, err
	}
	return w, nil
}

// In reports whether t falls inside the window. An overnight window (22:00-02:00) belongs to the day it starts.
func (w Window) In(t time.Time) bool {
	m := t.Hour()*60 + t.Minute()
	if w.From <= w.To {
		return w.Days[t.Weekday()] && m >= w.From && m < w.To
	}
	if m >= w.From {
		return w.Days[t.Weekday()]
	}
	return m < w.To && w.Days[(t.Weekday()+6)%7]
}

// Exception returns the exception covering rule/detail at t, if any (active or expired).
func (r Rules) Exception(rule, detail string, t time.Time) (Exception, bool) {
	var old Exception
	found := false
	for _, e := range r.Except {
		if e.Rule == rule && (e.Detail == "" || e.Detail == detail) {
			if e.Active(t) {
				return e, true // an active exception wins over one that ran out
			}
			old, found = e, true
		}
	}
	return old, found
}

// Template is written by `argza rules init`.
const Template = `# argza team rules: what this server must look like. argza checks them all the time and alerts on
# every break (what changed, who was logged in, how to undo). It never blocks anything.
# Ship the same file to every server of a group (Ansible, Puppet, a ConfigMap). See the result: argza rules
#
# group = production-web
# pack = production            # basics | production | strict (later lines override the pack)
# ports = 22 80 443            # only these may be reachable from the network
# users = deploy ubuntu        # only these accounts may log in (root is always allowed)
# ssh_passwords = no
# root_login = no
# passwordless_sudo = no
# firewall = required
# auto_updates = required
# backups = required
# time_sync = required
# max_disk = 85
#
# Files only your config management may change (hand edits are reported, with the sudo command in deep mode):
# managed = /etc/nginx/ /etc/ssh/sshd_config
# managed_by = deploy          # the account Ansible/CI uses: its changes are expected
# change_window = Sun-Thu 09:00-17:00   # changes outside it are flagged
#
# Accepted exceptions need an end date and a reason:
# except = ports 8080 until 2027-01-15 load test, ok'd by dana
`
