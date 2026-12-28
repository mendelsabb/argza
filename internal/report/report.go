// Package report turns findings into the human report, JSON, and exit codes. Every string that leaves
// the process goes through redact.String here, whatever the format.
package report

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/mendelsabb/argza/internal/check"
	"github.com/mendelsabb/argza/internal/host"
	"github.com/mendelsabb/argza/internal/redact"
)

const SchemaVersion = "argza.report/v0"

type Report struct {
	Schema   string            `json:"schema"`
	Tool     map[string]string `json:"tool"`
	Host     map[string]string `json:"host"`
	Run      map[string]string `json:"run"`
	Counts   map[string]int    `json:"counts"`
	Findings []check.Finding   `json:"findings"`

	focus string // "" normal, "security" for the narrowed `argza scan --security` view
}

// OnlySecurity narrows the report to security findings: the "is this box breached or exposed right now"
// view (signs of attack, SSH, accounts, firewall, open ports, readable secrets, persistence, updates).
// Grade, counts and exit code all follow the narrowed set, so a clean security grade means those checks
// passed, not that the whole machine is healthy.
func (r Report) OnlySecurity() Report {
	sec := make([]check.Finding, 0, len(r.Findings))
	counts := map[string]int{}
	for _, f := range r.Findings {
		if f.Category == "security" {
			sec = append(sec, f)
			counts[string(f.Status)]++
		}
	}
	r.Findings = sec
	r.Counts = counts
	r.focus = "security"
	return r
}

func New(h *host.Host, version string, fs []check.Finding) Report {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	tier := "basic"
	if os.Geteuid() == 0 {
		tier = "root"
	}
	r := Report{
		Schema: SchemaVersion,
		Tool:   map[string]string{"name": "argza", "version": version},
		Host:   map[string]string{"name": hostname(h), "os": h.OS.ID, "os_version": h.OS.VersionID, "os_family": h.OS.Family()},
		Run:    map[string]string{"id": hex.EncodeToString(b), "time": time.Now().UTC().Format(time.RFC3339), "tier": tier},
		Counts: map[string]int{},
	}
	safe := make([]check.Finding, len(fs))
	for i := range fs {
		safe[i] = clone(fs[i]) // never mutate the caller's findings (the watcher keeps them)
		scrub(&safe[i])
		r.Counts[string(safe[i].Status)]++
	}
	sortFindings(safe)
	r.Findings = safe
	return r
}

func hostname(h *host.Host) string {
	b, err := h.ReadFile("/proc/sys/kernel/hostname")
	if err != nil {
		return ""
	}
	return capText(strings.TrimSpace(string(b)), 64)
}

func problem(f check.Finding) bool { return f.Status == check.Fail || f.Status == check.Warn }

func sortFindings(fs []check.Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if problem(a) != problem(b) {
			return problem(a)
		}
		if a.Severity.Rank() != b.Severity.Rank() {
			return a.Severity.Rank() > b.Severity.Rank()
		}
		return a.ID < b.ID
	})
}

func clone(f check.Finding) check.Finding {
	c := f
	if f.Evidence != nil {
		c.Evidence = make(map[string]string, len(f.Evidence))
		for k, v := range f.Evidence {
			c.Evidence[k] = v
		}
	}
	c.UntrustedHostText = append([]string(nil), f.UntrustedHostText...)
	c.References = append([]string(nil), f.References...)
	if f.Fix != nil {
		fx := *f.Fix
		fx.Commands = append([]string(nil), f.Fix.Commands...)
		c.Fix = &fx
	}
	return c
}

// capText redacts first and only then shortens, so a secret is never cut into a piece too short to match.
func capText(s string, n int) string {
	s = redact.String(s)
	if len(s) > n {
		s = s[:n] + "…"
	}
	return s
}

// scrub redacts every string field of a finding.
func scrub(f *check.Finding) {
	f.Summary, f.Why, f.Reason = capText(f.Summary, 400), redact.String(f.Why), redact.String(f.Reason)
	f.Subject = capText(f.Subject, 256)
	for k, v := range f.Evidence {
		f.Evidence[k] = capText(v, 512)
	}
	for i, s := range f.UntrustedHostText {
		f.UntrustedHostText[i] = capText(s, 256)
	}
	if f.Fix != nil {
		for i, c := range f.Fix.Commands {
			f.Fix.Commands[i] = redact.String(c)
		}
		f.Fix.Verify, f.Fix.Undo, f.Fix.Warning = redact.String(f.Fix.Verify), redact.String(f.Fix.Undo), redact.String(f.Fix.Warning)
	}
}

// ExitCode: 0 nothing to do, 1 warnings only, 2 at least one failure of high or critical severity.
func (r Report) ExitCode() int {
	code := 0
	for _, f := range r.Findings {
		if f.Status == check.Fail && f.Severity.Rank() >= check.High.Rank() {
			return 2
		}
		if problem(f) {
			code = 1
		}
	}
	return code
}

func (r Report) JSON(w io.Writer) error {
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	return e.Encode(r)
}

var sevLabel = map[check.Severity]string{check.Critical: "CRITICAL", check.High: "HIGH", check.Medium: "MEDIUM", check.Low: "LOW", check.Info: "INFO"}

// Text writes the human report: the top problems first, then a one-line tally.
func (r Report) Text(w io.Writer, all bool) {
	host := r.Host["os"] + " " + r.Host["os_version"]
	fmt.Fprintf(w, "argza %s · %s · %s mode\n\n", r.Tool["version"], strings.TrimSpace(host), r.Run["tier"])
	// one entry per check: findings split per item (files, ports, accounts) are shown together
	var probs []check.Finding
	items := map[string][]string{}
	for _, f := range r.Findings {
		if !problem(f) {
			continue
		}
		if _, dup := items[f.ID]; !dup {
			probs = append(probs, f)
		}
		items[f.ID] = append(items[f.ID], f.Summary)
	}
	if len(probs) == 0 {
		fmt.Fprintln(w, "No problems found.")
	}
	limit := 5
	if all || len(probs) < limit {
		limit = len(probs)
	}
	for i, f := range probs[:limit] {
		fmt.Fprintf(w, "%d. [%s] %s  (%s)\n", i+1, sevLabel[f.Severity], f.Title, f.ID)
		sums := items[f.ID]
		for j, s := range sums {
			if j == 8 {
				fmt.Fprintf(w, "   … and %d more (argza explain %s)\n", len(sums)-8, f.ID)
				break
			}
			fmt.Fprintf(w, "   %s\n", s)
		}
		fmt.Fprintf(w, "   Why: %s\n", f.Why)
		if f.Fix != nil {
			if f.Fix.Warning != "" {
				fmt.Fprintf(w, "   ⚠ %s\n", f.Fix.Warning)
			}
			fmt.Fprintln(w, "   Fix:")
			for _, c := range f.Fix.Commands {
				fmt.Fprintf(w, "     %s\n", c)
			}
			if f.Fix.Verify != "" {
				fmt.Fprintf(w, "   Check it worked: %s\n", f.Fix.Verify)
			}
		}
		fmt.Fprintln(w)
	}
	if len(probs) > limit {
		fmt.Fprintf(w, "… and %d more. Run `argza scan --all` to see them.\n\n", len(probs)-limit)
	}
	fmt.Fprintf(w, "%d failed · %d warnings · %d passed · %d couldn't check · %d not applicable\n",
		r.Counts["fail"], r.Counts["warn"], r.Counts["pass"], r.Counts["unknown"], r.Counts["skipped"])
	if r.Counts["unknown"] > 0 && r.Run["tier"] == "basic" {
		fmt.Fprintln(w, "Some checks need more access: see `argza scan --all` for what was not checked and why.")
	}
	if all {
		for _, f := range r.Findings {
			if f.Status == check.Unknown || f.Status == check.Skipped {
				fmt.Fprintf(w, "  - %s %s: %s (%s)\n", f.ID, f.Status, f.Title, f.Reason)
			}
		}
	}
	fmt.Fprintln(w, "\nargza changed nothing and sent nothing anywhere. Fixes above are for you to run.")
}

// Explain writes everything about one finding, sized to paste into a chat with a person or an AI.
func Explain(w io.Writer, f check.Finding) {
	fmt.Fprintf(w, "%s: %s\nStatus: %s, severity %s, confidence %s\n", f.ID, f.Title, f.Status, f.Severity, f.Confidence)
	if f.Summary != "" {
		fmt.Fprintf(w, "What argza saw: %s\n", f.Summary)
	}
	if f.Reason != "" {
		fmt.Fprintf(w, "Note: %s\n", f.Reason)
	}
	if f.Why != "" {
		fmt.Fprintf(w, "Why it matters: %s\n", f.Why)
	}
	if f.Fix != nil {
		if f.Fix.Warning != "" {
			fmt.Fprintf(w, "Before you start: %s\n", f.Fix.Warning)
		}
		if f.Fix.Investigate {
			fmt.Fprintln(w, "Look into it:")
		} else {
			fmt.Fprintln(w, "Fix:")
		}
		for _, c := range f.Fix.Commands {
			fmt.Fprintf(w, "  %s\n", c)
		}
		if f.Fix.Verify != "" {
			fmt.Fprintf(w, "Check it worked: %s\n", f.Fix.Verify)
		}
		if f.Fix.Undo != "" {
			fmt.Fprintf(w, "Undo: %s\n", f.Fix.Undo)
		}
	}
	for _, r := range f.References {
		fmt.Fprintf(w, "More: %s\n", r)
	}
}
