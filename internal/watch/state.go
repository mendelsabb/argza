package watch

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/mendelsabb/argza/internal/check"
	"github.com/mendelsabb/argza/internal/safefile"
)

// The watcher's memory survives restarts (package upgrades, a watchdog kill, a reboot): which problems are
// open and since when, what is being held for a summary, and when the scheduled messages last went out.
// Without it every restart would re-announce every open problem as new, and a problem fixed while
// argza was down would never get its "Fixed" message.

const stateVersion = 1
const stateFile = "state.json"
const stateMax = 1 << 20 // never read or write more than 1 MB

type savedOpen struct {
	Finding check.Finding `json:"finding"`
	Since   time.Time     `json:"since"`
	Last    time.Time     `json:"last"`
}

type savedState struct {
	Version    int             `json:"version"`
	Saved      time.Time       `json:"saved"`
	Open       []savedOpen     `json:"open"`
	Held       []check.Finding `json:"held,omitempty"`
	Unsent     []string        `json:"unsent,omitempty"` // problems held before the owner was ever told about them
	LastDigest string          `json:"last_digest,omitempty"`
	LastHeld   string          `json:"last_held,omitempty"`
}

// loadState restores the watcher's memory. A missing, unreadable, oversized or unknown-version file means
// a fresh start; it never stops the watcher.
func (w *Watcher) loadState() bool {
	if w.opt.StateDir == "" {
		return false
	}
	p := filepath.Join(w.opt.StateDir, stateFile)
	fi, err := os.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > stateMax {
		return false
	}
	b, err := safefile.Read(p, stateMax)
	if err != nil {
		return false
	}
	var s savedState
	if json.Unmarshal(b, &s) != nil || s.Version != stateVersion {
		logf("state file not understood; starting fresh")
		return false
	}
	for _, o := range s.Open {
		w.state[Key(o.Finding)] = &open{f: o.Finding, since: o.Since, last: o.Last}
	}
	for _, f := range s.Held {
		w.hold(f)
	}
	for _, k := range s.Unsent {
		w.unsent[k] = true
	}
	w.lastDigest, w.lastHeld = s.LastDigest, s.LastHeld
	logf("restored state from %s: %d open problem(s)", s.Saved.Local().Format("2006-01-02 15:04"), len(s.Open))
	return true
}

// saveState writes the memory atomically: a new file next to it, then a rename (which replaces a planted
// link rather than following it). Only the watcher, as the argza user, writes here.
func (w *Watcher) saveState() {
	if w.opt.StateDir == "" {
		return
	}
	s := savedState{Version: stateVersion, Held: w.held, Unsent: keys(w.unsent), LastDigest: w.lastDigest, LastHeld: w.lastHeld}
	for _, o := range w.state {
		s.Open = append(s.Open, savedOpen{Finding: o.f, Since: o.since, Last: o.last})
	}
	sort.Slice(s.Open, func(i, j int) bool { return Key(s.Open[i].Finding) < Key(s.Open[j].Finding) })
	same, err := json.Marshal(s)
	if err != nil || string(same) == w.lastSaved { // nothing changed: no disk write (the time stamp doesn't count)
		return
	}
	s.Saved = w.now().UTC()
	b, err := json.Marshal(s)
	if err != nil || len(b) > stateMax {
		return
	}
	if safefile.WriteAtomic(w.opt.StateDir, stateFile, b, 0o600) != nil {
		return
	}
	w.lastSaved = string(same)
	w.writes++
}

func keys(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// flushStart sends what the first round found as one message instead of one alert per problem: on a new
// install, and after a restart (where only problems that appeared while argza was down are left).
// Critical problems were already sent on their own.
func (w *Watcher) flushStart(restored bool) {
	w.batching = false
	later := len(w.summaryItems())
	if w.send == nil || (len(w.batch) == 0 && (later == 0 || restored)) {
		w.batch = nil
		return
	}
	var list []string
	for _, f := range w.batch {
		list = append(list, string(f.Severity)+" "+f.Title)
	}
	more := ""
	if len(list) > 8 {
		more = fmt.Sprintf(" and %d more", len(list)-8)
		list = list[:8]
	}
	msg := "on duty."
	if len(w.batch) > 0 {
		lead := "on duty. Found"
		if restored {
			lead = "back on duty. New since it last ran:"
		}
		msg = fmt.Sprintf("%s %d problem(s): %s%s. Run `argza scan` for details and fixes.", lead, len(w.batch), strings.Join(list, "; "), more)
	}
	if later > 0 && !restored {
		msg += fmt.Sprintf(" %d thing(s) worth improving go in a daily summary (`sudo argza fix` walks you through them).", later)
	}
	w.send.Send(Event{Kind: "started", Host: w.name, At: w.now(), Finding: check.Finding{Severity: check.Info, Summary: msg}})
	w.batch = nil
}
