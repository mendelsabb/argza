package watch

import (
	"fmt"
	"sort"
	"strings"

	"github.com/mendelsabb/argza/internal/check"
)

// Delivery classes: not every true finding deserves a phone buzz.
//
//	Now      something is breaking, about to break, or someone did something: pushed within seconds.
//	Summary  how the server is set up (no swap, no firewall, reboot pending): listed once a day, never pushed.
//	OnChange a security setting: Summary if it was already so when argza started, Now if it changes later.
//
// Unknown checks default to Now: a new check must never be silenced by accident.
type class int

const (
	classNow class = iota
	classSummary
	classOnChange
)

var onChangeIDs = map[string]bool{"SSH-0001": true, "SSH-0002": true, "USR-0002": true, "FS-0003": true,
	"POL-0001": true} // a rule broken while argza watches goes out now; standing breaks at start go to the summary

// classOf decides the channel for one finding. Some checks are urgent only past a threshold.
func classOf(f check.Finding) class {
	switch f.ID {
	case "DISK-0001": // 80–90% is worth knowing; 90%+ is urgent
		if f.Status != check.Fail {
			return classSummary
		}
	case "NET-0001": // on a private network it's posture; on all interfaces bots find it within hours
		if f.Status != check.Fail {
			return classSummary
		}
	case "USR-0003": // a package's system account (no login shell) goes in the summary; one that can log in pushes
		if f.Severity.Rank() < check.High.Rank() {
			return classSummary
		}
	case "SVC-0003": // one or two crashes systemd already fixed: the summary; a loop (High) pushes
		if f.Severity.Rank() < check.Medium.Rank() {
			return classSummary
		}
	case "DISK-0004", "NET-0005", "TIME-0001":
		if f.Severity.Rank() < check.High.Rank() {
			return classSummary
		}
	case "TLS-0001": // under 7 days (or expired) is urgent; 7–21 days goes in the summary
		if f.Status != check.Fail {
			return classSummary
		}
	}
	if check.SetupChoice[f.ID] {
		return classSummary
	}
	if onChangeIDs[f.ID] {
		return classOnChange
	}
	return classNow
}

// pushes reports whether this event for this finding goes to the phone now. The first round after a fresh
// start counts as "already so" for on-change settings.
func (w *Watcher) pushes(f check.Finding) bool {
	switch classOf(f) {
	case classSummary:
		return false
	case classOnChange:
		return !w.batching
	}
	return true
}

// summaryItems are the open problems that only go in the daily summary, most severe first.
func (w *Watcher) summaryItems() []check.Finding {
	var out []check.Finding
	for k, o := range w.state {
		if w.unsent[k] {
			out = append(out, o.f)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Severity.Rank() != out[j].Severity.Rank() {
			return out[i].Severity.Rank() > out[j].Severity.Rank()
		}
		return Key(out[i]) < Key(out[j])
	})
	return out
}

// dailyText is the one calm message a day: what's worth fixing when there's time, or all quiet.
func (w *Watcher) dailyText() string {
	items := w.summaryItems()
	urgent := len(w.state) - len(items)
	var b strings.Builder
	if urgent > 0 {
		fmt.Fprintf(&b, "%d urgent problem(s) still open: run `argza scan`. ", urgent)
	}
	if len(items) == 0 {
		if urgent == 0 {
			return fmt.Sprintf("All quiet. %d checks keep running; nothing needs your attention.", len(w.byID))
		}
		return strings.TrimSpace(b.String())
	}
	var list []string
	for i, f := range items {
		if i == 6 {
			list = append(list, fmt.Sprintf("and %d more", len(items)-6))
			break
		}
		list = append(list, f.Title)
	}
	fmt.Fprintf(&b, "Worth fixing when you have time: %s. Guided fixes: `sudo argza fix`.", strings.Join(list, "; "))
	return b.String()
}
