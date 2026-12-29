package report

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/mendelsabb/argza/internal/check"
)

// Style colours the terminal report. Zero value = no colour (pipes, NO_COLOR, dumb terminals).
type Style struct{ Color bool }

func (s Style) c(code, txt string) string {
	if !s.Color {
		return txt
	}
	return "\x1b[" + code + "m" + txt + "\x1b[0m"
}
func (s Style) Bold(t string) string  { return s.c("1", t) }
func (s Style) Dim(t string) string   { return s.c("2", t) }
func (s Style) Red(t string) string   { return s.c("31", t) }
func (s Style) Green(t string) string { return s.c("32", t) }
func (s Style) Yellow(t string) string {
	return s.c("33", t)
}
func (s Style) Cyan(t string) string { return s.c("36", t) }

func (s Style) Sev(v check.Severity) string {
	label := strings.ToUpper(string(v))
	switch v {
	case check.Critical:
		return s.c("1;97;41", " "+label+" ")
	case check.High:
		return s.c("1;31", "● "+label)
	case check.Medium:
		return s.c("1;33", "● "+label)
	}
	return s.c("36", "● "+label)
}

// areas groups checks the way people think about a server.
var areas = []struct {
	name     string
	prefixes []string
}{
	{"Disk & files", []string{"DISK", "LOG", "SYS", "FS"}},
	{"Memory & CPU", []string{"MEM", "PERF"}},
	{"Network", []string{"NET", "DNS", "WEB"}},
	{"Firewall", []string{"FW"}},
	{"SSH", []string{"SSH"}},
	{"Users & root", []string{"USR", "DOCK-0002"}},
	{"Secrets", []string{"SEC"}},
	{"Updates & OS", []string{"UPD", "OS", "TIME"}},
	{"Services & backups", []string{"SVC", "BAK", "TLS", "DOCK-0001"}},
	{"Signs of attack", []string{"IOC"}},
}

func areaOf(id string) int {
	best, bestLen := -1, 0
	for i, a := range areas {
		for _, p := range a.prefixes {
			if strings.HasPrefix(id, p) && len(p) > bestLen {
				best, bestLen = i, len(p)
			}
		}
	}
	return best
}

// imageDefault lists what fresh cloud images ship with on purpose (no firewall, no swap, cloud-init's
// passwordless sudo, a reboot after first-boot updates). Only these are softened in the grade: real damage
// such as an end-of-life OS, readable secrets or missing backups always costs in full.
var imageDefault = map[string]bool{"FW-0001": true, "MEM-0002": true, "USR-0002": true, "UPD-0002": true}

// cloudInitSudo: only the passwordless sudo that cloud-init writes for the image's default user is a
// default. The same line anywhere else may have been added by an attacker, so it costs in full.
func cloudInitSudo(f check.Finding) bool {
	return strings.HasPrefix(f.Evidence["file"], "/etc/sudoers.d/90-cloud-init")
}

// Grade turns the problems into a letter. It counts problems, it doesn't prove safety; the report says so.
func (r Report) Grade() (string, int) {
	score, setup := 100, 0
	seen := map[string]bool{}
	for _, f := range r.Findings {
		if !problem(f) || seen[f.ID] {
			continue
		}
		seen[f.ID] = true // a check with 10 bad files costs the same as one: the fix is the same
		cost := map[check.Severity]int{check.Critical: 35, check.High: 18, check.Medium: 7, check.Low: 2}[f.Severity]
		if imageDefault[f.ID] && f.Severity == check.Medium && (f.ID != "USR-0002" || cloudInitSudo(f)) {
			setup += min(cost, 4) // a default the owner hasn't decided on yet, not damage
			continue
		}
		score -= cost
	}
	score -= min(setup, 12) // a brand-new cloud image still gets a B
	if score < 0 {
		score = 0
	}
	switch {
	case score >= 95:
		return "A", score
	case score >= 80:
		return "B", score
	case score >= 60:
		return "C", score
	case score >= 40:
		return "D", score
	}
	return "F", score
}

func firstSentence(s string) string {
	if i := strings.Index(s, ". "); i > 0 {
		return s[:i+1]
	}
	return s
}

// Pretty writes the human report: a verdict, a map of the server, then the problems in order.
func (r Report) Pretty(w io.Writer, st Style, all bool) {
	host := strings.TrimSpace(r.Host["os"] + " " + r.Host["os_version"])
	head := []string{r.Host["name"], host, fmt.Sprintf("%d checks", len(uniqIDs(r.Findings)))}
	if d := r.Run["duration"]; d != "" {
		head[2] += " in " + d
	}
	if r.focus == "security" {
		head = append(head, "security only")
	}
	fmt.Fprintf(w, "\n %s %s\n\n", st.Bold(st.Accent("argza")), st.Dim("· "+strings.Join(nonEmpty(head), " · ")))

	// one entry per check: findings split per item (files, ports, accounts) are shown together
	var probs []check.Finding
	items := map[string][]string{}
	urgent, crit, high := 0, 0, 0
	for _, f := range r.Findings {
		if !problem(f) {
			continue
		}
		if _, dup := items[f.ID]; !dup {
			probs = append(probs, f)
			switch f.Severity {
			case check.Critical:
				crit, urgent = crit+1, urgent+1
			case check.High:
				high, urgent = high+1, urgent+1
			}
		}
		items[f.ID] = append(items[f.ID], f.Summary)
	}

	grade, score := r.Grade()
	gradeCol := map[string]func(string) string{"A": st.Green, "B": st.Green, "C": st.Yellow, "D": st.Red, "F": st.Red}[grade]
	bar := strings.Repeat("▰", score/10) + strings.Repeat("▱", 10-score/10)
	verdict := "nothing to fix"
	switch {
	case len(probs) > 0 && urgent == 0:
		verdict = fmt.Sprintf("%d %s to fix · nothing urgent", len(probs), plural(len(probs), "thing", "things"))
	case urgent > 0:
		sev := []string{}
		if crit > 0 {
			sev = append(sev, fmt.Sprintf("%d critical", crit))
		}
		if high > 0 {
			sev = append(sev, fmt.Sprintf("%d high", high))
		}
		verdict = fmt.Sprintf("%d to fix · %d urgent (%s)", len(probs), urgent, strings.Join(sev, ", "))
	}
	fmt.Fprintf(w, "  Server health  %s  %s   %s\n\n", st.Bold(gradeCol(" "+grade+" ")), gradeCol(bar), verdict)

	// the map: one tick per area, three columns. Skipped in the narrowed security view, where the
	// ops areas would all read ✔ and wrongly suggest the whole machine was checked.
	cells := make([]string, 0, len(areas))
	for i, a := range areas {
		if r.focus == "security" {
			break
		}
		state := ""
		for _, f := range r.Findings {
			if areaOf(f.ID) != i {
				continue
			}
			switch {
			case f.Status == check.Fail:
				state = "fail"
			case f.Status == check.Warn && state != "fail":
				state = "warn"
			case f.Status == check.Pass && state == "":
				state = "pass"
			case f.Status == check.Unknown && state == "":
				state = "unknown"
			}
		}
		icon := map[string]string{"fail": st.Red("✗"), "warn": st.Yellow("!"), "pass": st.Green("✔"), "unknown": st.Dim("?"), "": st.Dim("·")}[state]
		cells = append(cells, fmt.Sprintf("%s %-20s", icon, a.name))
	}
	for i := 0; i < len(cells); i += 3 {
		end := i + 3
		if end > len(cells) {
			end = len(cells)
		}
		fmt.Fprintf(w, "  %s\n", strings.Join(cells[i:end], " "))
	}
	if len(cells) > 0 {
		fmt.Fprintf(w, "\n  %s\n", st.Dim("✔ clear   ! worth a look   ✗ has a problem   ·   grade A (best) to F (worst)"))
	}

	if len(probs) == 0 {
		fmt.Fprintf(w, "\n  %s\n", st.Green("No problems found. argza watches for new ones: sudo argza install"))
	} else {
		fmt.Fprintf(w, "\n  %s\n", st.Bold("To fix, most important first"))
	}
	limit := 5
	if all || len(probs) < limit {
		limit = len(probs)
	}
	anyAutoFix, anyGuide := false, false
	for i, f := range probs[:limit] {
		tag := ""
		switch {
		case f.Fix != nil && f.Fix.CanApply():
			tag = "  " + st.Dim("[auto-fix]")
			anyAutoFix = true
		case f.Fix != nil:
			tag = "  " + st.Dim("[guide]")
			anyGuide = true
		}
		fmt.Fprintf(w, "\n  %s  %s  %s  %s%s\n", st.Bold(fmt.Sprint(i+1)), st.Sev(f.Severity), st.Bold(f.Title), st.Dim(f.ID), tag)
		sums := items[f.ID]
		for j, s := range sums {
			if j == 5 {
				fmt.Fprintf(w, "     %s\n", st.Dim(fmt.Sprintf("… and %d more", len(sums)-5)))
				break
			}
			fmt.Fprintf(w, "     %s\n", st.Dim(s))
		}
		fmt.Fprintf(w, "     %s\n", firstSentence(f.Why))
		if f.Reason != "" {
			fmt.Fprintf(w, "     %s %s\n", st.Dim("⚙"), st.Dim(f.Reason))
		}
		if all && f.Fix != nil {
			if f.Fix.Warning != "" {
				fmt.Fprintf(w, "     %s %s\n", st.Yellow("⚠"), f.Fix.Warning)
			}
			for _, c := range f.Fix.Commands {
				fmt.Fprintf(w, "       %s\n", st.Cyan(c))
			}
		}
		// Auto-fixable problems point straight at the verb that fixes them; first-time users read
		// "explain" as "more reading", not "a solution". Guide/manual ones still point at explain.
		verb := "argza explain " + f.ID
		if f.Fix != nil && f.Fix.CanApply() {
			verb = "argza fix " + f.ID
		}
		fmt.Fprintf(w, "     %s %s\n", st.Dim("→"), st.Cyan(verb))
	}
	if len(probs) > limit {
		fmt.Fprintf(w, "\n  %s\n", st.Dim(fmt.Sprintf("… %d more: argza scan --all", len(probs)-limit)))
	}
	if anyAutoFix || anyGuide {
		legend := []string{}
		if anyAutoFix {
			legend = append(legend, "[auto-fix] argza can apply after your yes")
		}
		if anyGuide {
			legend = append(legend, "[guide] argza shows the steps, you run them")
		}
		fmt.Fprintf(w, "\n  %s\n", st.Dim(strings.Join(legend, "   ·   ")))
	}

	fmt.Fprintln(w)
	if n := r.Counts["unknown"]; n > 0 {
		hint := "argza scan --all shows why"
		if r.Run["tier"] == "basic" {
			hint = "run with sudo to check more"
		}
		fmt.Fprintf(w, "  %s\n", st.Dim(fmt.Sprintf("%d %s couldn't run · %s", n, plural(n, "check", "checks"), hint)))
	}
	if all {
		for _, f := range r.Findings {
			if f.Status == check.Unknown || f.Status == check.Skipped {
				fmt.Fprintf(w, "  %s\n", st.Dim(fmt.Sprintf("  %s %s: %s (%s)", f.ID, f.Status, f.Title, f.Reason)))
			}
		}
	}
	if r.focus == "security" {
		fmt.Fprintf(w, "  %s\n", st.Dim("Security checks only (a clean grade here isn't a healthy machine) · full report: argza scan"))
	}
	fmt.Fprintf(w, "  %s\n\n", st.Dim("Read-only: argza changed nothing and sent nothing anywhere. The grade counts what was found; it isn't a guarantee."))
}

// PrettyExplain writes one problem in full: what, why, how to fix, how to check, how to undo.
func PrettyExplain(w io.Writer, st Style, f check.Finding) {
	status := map[check.Status]string{check.Fail: st.Sev(f.Severity), check.Warn: st.Sev(f.Severity),
		check.Pass: st.Green("✔ OK"), check.Unknown: st.Dim("? couldn't check"), check.Skipped: st.Dim("· not applicable")}[f.Status]
	fmt.Fprintf(w, "\n  %s  %s  %s\n", status, st.Bold(f.Title), st.Dim(f.ID))
	if f.Summary != "" {
		fmt.Fprintf(w, "\n  %s\n  %s\n", st.Bold("What argza saw"), f.Summary)
	}
	if f.Reason != "" {
		fmt.Fprintf(w, "\n  %s\n", st.Dim(f.Reason))
	}
	if f.Why != "" && f.Status != check.Pass {
		fmt.Fprintf(w, "\n  %s\n  %s\n", st.Bold("Why it matters"), f.Why)
	}
	if f.Fix != nil && f.Status != check.Pass {
		if f.Fix.Warning != "" {
			fmt.Fprintf(w, "\n  %s %s\n", st.Yellow("⚠ Before you start:"), f.Fix.Warning)
		}
		fixHeader := "How to fix it"
		if f.Fix.Investigate {
			fixHeader = "How to look into it"
		}
		fmt.Fprintf(w, "\n  %s\n", st.Bold(fixHeader))
		for _, c := range f.Fix.Commands {
			fmt.Fprintf(w, "    %s\n", st.Cyan(c))
		}
		if f.Fix.Verify != "" {
			fmt.Fprintf(w, "\n  %s\n    %s\n", st.Bold("Check it worked"), st.Cyan(f.Fix.Verify))
		}
		if f.Fix.Undo != "" {
			fmt.Fprintf(w, "\n  %s\n    %s\n", st.Bold("Undo"), f.Fix.Undo)
		}
	}
	for _, ref := range f.References {
		fmt.Fprintf(w, "\n  %s %s\n", st.Dim("More:"), ref)
	}
	fmt.Fprintln(w)
}

func uniqIDs(fs []check.Finding) map[string]bool {
	m := map[string]bool{}
	for _, f := range fs {
		m[f.ID] = true
	}
	return m
}

func nonEmpty(xs []string) []string {
	var out []string
	for _, x := range xs {
		if strings.TrimSpace(x) != "" {
			out = append(out, x)
		}
	}
	return out
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// Accent is argza's own colour (mint), in true colour where the terminal says it supports it.
func (s Style) Accent(t string) string {
	if os.Getenv("COLORTERM") == "truecolor" || os.Getenv("COLORTERM") == "24bit" {
		return s.c("38;2;103;245;192", t)
	}
	return s.c("38;5;85", t)
}

// Muted is a soft grey that stays readable (dim is too faint on some terminals).
func (s Style) Muted(t string) string { return s.c("38;5;245", t) }

// Problems counts the open problems, one per check, as the report shows them.
func (r Report) Problems() (all, urgent int) {
	seen := map[string]bool{}
	for _, f := range r.Findings {
		if !problem(f) || seen[f.ID] {
			continue
		}
		seen[f.ID] = true
		all++
		if f.Severity.Rank() >= check.High.Rank() {
			urgent++
		}
	}
	return
}
