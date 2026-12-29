// Package check defines findings and the check registry.
package check

import (
	"sort"
	"strings"

	"github.com/mendelsabb/argza/internal/host"
)

type Status string

const (
	Fail    Status = "fail"
	Warn    Status = "warn"
	Pass    Status = "pass"
	Unknown Status = "unknown" // can't be seen from inside the machine, or couldn't be read
	Skipped Status = "skipped" // not applicable here
)

type Severity string

const (
	Critical Severity = "critical"
	High     Severity = "high"
	Medium   Severity = "medium"
	Low      Severity = "low"
	Info     Severity = "info"
)

func (s Severity) Rank() int {
	return map[Severity]int{Critical: 4, High: 3, Medium: 2, Low: 1, Info: 0}[s]
}

// Fix is shown to the human. Only `argza fix` runs a command, exactly as shown and after a yes; commands
// with placeholders or hidden parts are only ever shown.
type Fix struct {
	Commands []string `json:"commands"`
	Verify   string   `json:"verify,omitempty"`
	Undo     string   `json:"undo,omitempty"`
	Warning  string   `json:"warning,omitempty"` // e.g. can lock you out
	// Investigate means the commands help a person look into the problem; they are not a fix, and
	// deciding what to do needs human judgment (is this process mine? which files can go?).
	Investigate bool `json:"investigate,omitempty"`
}

// Runnable reports whether a fix command line is one argza can execute itself: a real command, not a
// "# ..." note, and with no "<placeholder>" or "[REDACTED" that a person must fill in by hand first.
func Runnable(c string) bool {
	c = strings.TrimSpace(c)
	return c != "" && !strings.HasPrefix(c, "#") && !strings.Contains(c, "<") && !strings.Contains(c, "[REDACTED")
}

// CanApply reports whether argza can apply this fix itself (after a yes), as opposed to only showing
// guidance the person has to carry out. A nil fix, an Investigate fix, or one with no runnable command
// is guide-only. The scan list and the fix flow both use this so the [auto-fix]/[guide] label a user
// sees matches what actually happens when they run `argza fix`.
func (f *Fix) CanApply() bool {
	if f == nil || f.Investigate {
		return false
	}
	for _, c := range f.Commands {
		if Runnable(c) {
			return true
		}
	}
	return false
}

// Finding is one result of one check. Evidence holds only values the check chose to expose; host-made
// strings (paths, unit names) go in UntrustedHostText so AI consumers can treat them as data.
type Finding struct {
	ID                string            `json:"id"`
	Subject           string            `json:"subject,omitempty"` // what this finding is about (port, mount, file, user); with ID it identifies the problem
	Title             string            `json:"title"`
	Category          string            `json:"category"` // ops | security
	Status            Status            `json:"status"`
	Severity          Severity          `json:"severity"`
	Confidence        string            `json:"confidence"` // high | medium | low
	Summary           string            `json:"summary"`    // what we saw, one line
	Why               string            `json:"why"`
	Fix               *Fix              `json:"fix,omitempty"`
	Evidence          map[string]string `json:"evidence,omitempty"`
	UntrustedHostText []string          `json:"untrusted_host_text,omitempty"`
	References        []string          `json:"references,omitempty"`
	Reason            string            `json:"reason,omitempty"` // for unknown/skipped
}

// Check is one detector. Run may return several findings (e.g. one per filesystem).
type Check struct {
	ID, Title, Category string
	Run                 func(h *host.Host) []Finding
	// Judgment marks checks whose commands investigate rather than fix (see Fix.Investigate).
	Judgment bool
	// Event marks checks that report something that happened (a login, a new account). The watcher
	// alerts once and never sends "fixed" or reminders for them.
	Event bool
	// Learn, if set, is called by the watcher after each round so the check can remember what it has
	// already reported (known login addresses, known accounts) in StateDir.
	Learn func(h *host.Host)
}

// StateDir is where the watcher keeps what checks have learned. Checks only read it; Learn writes it.
var StateDir = "/var/lib/argza"

var registry []Check

func Register(c Check) { registry = append(registry, c) }

func All() []Check {
	out := append([]Check(nil), registry...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Base fills the static fields of a finding from its check.
func (c Check) Base(st Status, sev Severity) Finding {
	return Finding{ID: c.ID, Title: c.Title, Category: c.Category, Status: st, Severity: sev, Confidence: "high"}
}

func (c Check) Skip(reason string) Finding {
	f := c.Base(Skipped, Info)
	f.Reason = reason
	return f
}

func (c Check) Unknown(reason string) Finding {
	f := c.Base(Unknown, Info)
	f.Reason = reason
	return f
}

func (c Check) Ok(summary string) Finding {
	f := c.Base(Pass, Info)
	f.Summary = summary
	return f
}

// Split turns one finding about many items into one finding per item, so each port, file, account or
// process has its own identity: a second backdoor account is a new problem, not an update to an old one.
func Split(f Finding, subjects []string, summary func(subject string) string) []Finding {
	out := make([]Finding, 0, len(subjects))
	for _, s := range subjects {
		x := f
		x.Subject = s
		x.Summary = summary(s)
		x.UntrustedHostText = []string{s}
		x.Evidence = map[string]string{}
		for k, v := range f.Evidence {
			x.Evidence[k] = v
		}
		out = append(out, x)
	}
	return out
}

// FillFix gives each finding its own Fix with the placeholder (e.g. "<file>", "<folder>") replaced by
// the finding's Subject, so an auto-fix runs on the real path instead of a literal placeholder. Use it
// only where the Subject is exactly the thing the fix acts on (a file or folder path). Findings share a
// Fix pointer after Split, so this copies the Fix before editing it. If the Subject is sensitive, the
// report layer still redacts it in the shown command, which makes it non-runnable (safe by design).
// FillFix replaces placeholder with each finding's Subject in its fix commands,
// verify and undo, but only when the Subject is a path (contains "/"). Use it for
// fixes whose placeholder stands for a file or folder, so a username or other
// non-path subject is never pasted into a path-shaped command by mistake.
func FillFix(findings []Finding, placeholder string) []Finding {
	return fillFix(findings, placeholder, func(s string) bool { return strings.Contains(s, "/") })
}

// FillFixSubject is FillFix without the path guard: it fills the placeholder from
// the Subject for every finding that has one. Use it when the placeholder is the
// subject itself (a user, a container, a group) rather than a path.
func FillFixSubject(findings []Finding, placeholder string) []Finding {
	return fillFix(findings, placeholder, func(string) bool { return true })
}

func fillFix(findings []Finding, placeholder string, want func(string) bool) []Finding {
	for i := range findings {
		f := &findings[i]
		if f.Fix == nil || f.Subject == "" || !want(f.Subject) {
			continue
		}
		fx := *f.Fix
		fx.Commands = append([]string(nil), f.Fix.Commands...)
		for j := range fx.Commands {
			fx.Commands[j] = strings.ReplaceAll(fx.Commands[j], placeholder, f.Subject)
		}
		fx.Verify = strings.ReplaceAll(fx.Verify, placeholder, f.Subject)
		fx.Undo = strings.ReplaceAll(fx.Undo, placeholder, f.Subject)
		f.Fix = &fx
	}
	return findings
}

// RunAll runs every check; a panicking check becomes "unknown", never a crash.
func RunAll(h *host.Host) []Finding {
	var out []Finding
	for _, c := range All() {
		out = append(out, safeRun(c, h)...)
	}
	return out
}

func safeRun(c Check, h *host.Host) (fs []Finding) {
	defer func() {
		if r := recover(); r != nil {
			fs = []Finding{c.Unknown("internal error in check")}
		}
	}()
	fs = c.Run(h)
	if c.Judgment {
		for i := range fs {
			if fs[i].Fix != nil {
				x := *fs[i].Fix
				x.Investigate = true
				fs[i].Fix = &x
			}
		}
	}
	return fs
}
