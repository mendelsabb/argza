package watch

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mendelsabb/argza/internal/check"
	"github.com/mendelsabb/argza/internal/checks"
	"github.com/mendelsabb/argza/internal/host"
	"github.com/mendelsabb/argza/internal/profile"
	"github.com/mendelsabb/argza/internal/report"
	"github.com/mendelsabb/argza/internal/safefile"
)

// Probe sets: cheap checks that run often, so the dangerous changes are seen within seconds.
var (
	// every 2 s: each is a few small /proc reads or one statfs per disk
	FastIDs = []string{"NET-0001", "NET-0002", "MEM-0001", "SYS-0001", "DISK-0001", "DISK-0002", "DISK-0003",
		"SVC-0001", "AUTH-0001", "USR-0003"}
	// every 15 s: these walk /proc or folders
	MediumIDs = []string{"IOC-0001", "PERF-0001", "NET-0003", "FS-0002", "SVC-0003", "PROC-0001", "IOC-0004", "IOC-0005", "KRN-0001", "KRN-0002", "USR-0004", "AUTH-0002", "SSH-0003", "POL-0001", "DOCK-0003", "POL-0002"}
)

// clearAfter: a problem found by a frequent probe (a number that can hover at a threshold: disk %, ports,
// pressure) counts as fixed only after this many clean runs in a row, so it can't flap. Config checks
// don't flap and run rarely, so one clean run is enough for them.
const clearAfter = 2

func cleanRunsNeeded(id string) int {
	for _, x := range append(append([]string{}, FastIDs...), MediumIDs...) {
		if x == id {
			return clearAfter
		}
	}
	return 1
}

type Options struct {
	Version   string
	StateDir  string
	FullEvery time.Duration
	Fast      time.Duration
	Medium    time.Duration
	Remind    time.Duration
	// StopReason says why the watcher is stopping ("stop", "signal", "restart", "shutdown"); tests set it,
	// production asks systemd.
	StopReason func() string
}

// againCooldown is the shortest gap between two "still restarting" messages for one problem.
const againCooldown = 15 * time.Minute

type open struct {
	f      check.Finding
	since  time.Time
	last   time.Time // last alert or reminder
	misses int       // consecutive conclusive runs without this problem
}

type Watcher struct {
	h     *host.Host
	opt   Options
	send  *Sender
	byID  map[string]check.Check
	state map[string]*open // ID|Subject -> open problem
	name  string

	prof       profile.Profile
	held       []check.Finding // alerts kept back (quiet hours, or not urgent enough to push), one per problem
	started    time.Time
	lastDigest string          // date of the last daily digest
	lastHeld   string          // date the held alerts were last summarised (wake_me=critical)
	lastSaved  string          // the state file as last written, so an unchanged round writes nothing
	unsent     map[string]bool // problems whose "new" alert is still held: a Fixed for those is swallowed
	writes     int             // state file writes (tests)
	batching   bool            // first round after start: group alerts into one message
	batch      []check.Finding // what the first round found
	blind      []string        // checks the last full scan could not run (e.g. root-only files), so status never over-promises
	ticks      int

	// injectable for tests
	run func(ids []string) []check.Finding
	now func() time.Time
}

// Key identifies one problem: which check, about what (port, mount, file, account...).
func Key(f check.Finding) string { return f.ID + "|" + f.Subject }

func problem(f check.Finding) bool { return f.Status == check.Fail || f.Status == check.Warn }

func New(h *host.Host, opt Options, s *Sender) *Watcher {
	w := &Watcher{h: h, opt: opt, send: s, byID: map[string]check.Check{}, state: map[string]*open{}, unsent: map[string]bool{}, now: time.Now}
	for _, c := range check.All() {
		w.byID[c.ID] = c
	}
	for _, id := range append(append([]string{}, FastIDs...), MediumIDs...) {
		if _, ok := w.byID[id]; !ok {
			logf("WARNING: probe %s is not a registered check", id)
		}
	}
	w.run = func(ids []string) []check.Finding {
		w.prof = profile.Load(h) // re-read each round: edits to profile.conf apply without a restart
		if ids == nil {
			return w.prof.Apply(check.RunAll(h))
		}
		var fs []check.Finding
		for _, id := range ids {
			if c, ok := w.byID[id]; ok {
				fs = append(fs, runOne(c, h)...)
			}
		}
		return w.prof.Apply(fs)
	}
	w.prof = profile.Load(h)
	w.started = time.Now()
	if opt.StateDir != "" {
		check.StateDir = opt.StateDir
	}
	if b, err := h.ReadFile("/proc/sys/kernel/hostname"); err == nil {
		w.name = strings.TrimSpace(string(b))
	}
	if w.name == "" {
		w.name, _ = os.Hostname()
	}
	return w
}

// limitResources keeps argza small no matter what: a soft memory ceiling for the Go runtime, at most two
// OS threads running Go code, and a lower CPU priority. systemd adds hard limits on top (see install).
func limitResources() {
	debug.SetMemoryLimit(40 << 20)
	debug.SetGCPercent(50)
	runtime.GOMAXPROCS(2)
	lowerPriority()
}

// Run never returns until stop is closed. A panic in a round is caught and logged; the watcher keeps
// going, and it pings the systemd watchdog so a hang (not just a crash) gets it restarted.
func (w *Watcher) Run(stop <-chan struct{}) {
	limitResources()
	logf("watching %s: %d checks, fast probes every %s, full scan every %s, %d alert channel(s)",
		w.name, len(w.byID), w.opt.Fast, w.opt.FullEvery, len(w.send.cfg.Channels))
	if w.send.cfg.Problem != "" {
		logf("ERROR: %s", w.send.cfg.Problem)
	} else if len(w.send.cfg.Channels) == 0 {
		logf("no alert channels configured (/etc/argza/alerts.conf): alerts go to the journal only")
	}
	fw := newFileWatch(w.h)
	full := time.NewTicker(w.opt.FullEvery)
	fast := time.NewTicker(w.opt.Fast)
	med := time.NewTicker(w.opt.Medium)
	defer full.Stop()
	defer fast.Stop()
	defer med.Stop()
	// Ready before the first full scan: on a big server it can take a while, and systemd must not count
	// that as a failed start.
	sdNotify("READY=1")
	restored := w.loadState()
	if !restored && w.now().Format("15:04") >= w.summaryTime() {
		w.lastDigest = w.now().Format("2006-01-02") // the "on duty" message just said it; the digest starts tomorrow
	}
	w.batching = true
	w.round(nil, true)
	w.flushStart(restored)
	w.saveState()
	sdNotify("WATCHDOG=1")
	w.writeHeartbeat()
	w.send.Ping()
	var debounce <-chan time.Time
	changed := map[string]bool{}
	for {
		select {
		case <-stop:
			sdNotify("STOPPING=1")
			w.lastWords()
			w.send.Close(3 * time.Second)
			return
		case <-full.C:
			if w.send.cfg.Problem != "" {
				logf("ERROR: %s", w.send.cfg.Problem)
			}
			fw.ensure() // re-add watches on folders created or recreated since
			sdNotify("WATCHDOG=1")
			w.round(nil, true)
			sdNotify("WATCHDOG=1")
		case <-fast.C:
			w.round(FastIDs, false)
			sdNotify("WATCHDOG=1")
			w.ticks++
			if w.ticks%30 == 0 { // about once a minute
				w.writeHeartbeat()
				w.calm()
				w.saveState()
			}
			if w.ticks%150 == 0 { // about every 5 minutes
				w.send.Ping()
			}
		case <-med.C:
			w.round(MediumIDs, false)
		case p := <-fw.events:
			changed[p] = true
			debounce = time.After(1500 * time.Millisecond) // editors and package managers write in bursts
		case <-debounce:
			debounce = nil
			logf("config changed (%s); checking again", summarize(changed)) // one line per burst, not per file
			changed = map[string]bool{}
			sdNotify("WATCHDOG=1")
			w.round(nil, true)
			sdNotify("WATCHDOG=1")
		}
	}
}

func (w *Watcher) round(ids []string, full bool) {
	defer func() {
		if r := recover(); r != nil {
			logf("internal error during a scan round; continuing")
		}
	}()
	fs := w.run(ids)
	ran := map[string]bool{}
	if ids == nil {
		for id := range w.byID {
			ran[id] = true
		}
	} else {
		for _, id := range ids {
			ran[id] = true
		}
	}
	r := report.New(w.h, w.opt.Version, fs) // works on redacted copies
	now := w.now()
	seen := map[string]bool{}
	inconclusive := map[string]bool{} // a check that couldn't run this round can't prove anything is fixed
	partly := map[string][]string{}   // ...unless it says which folders it couldn't read: then the rest is proven
	for _, f := range r.Findings {
		if f.Status == check.Unknown {
			inconclusive[f.ID] = true
			if d := f.Evidence["denied"]; d != "" {
				partly[f.ID] = strings.Split(d, "\n")
			}
		}
		if !problem(f) {
			continue
		}
		k := Key(f)
		seen[k] = true
		o, ok := w.state[k]
		if !ok {
			w.state[k] = &open{f: f, since: now, last: now}
			w.emit("new", f)
			continue
		}
		o.misses = 0
		prev := o.f
		o.f = f
		switch {
		case f.Severity.Rank() > prev.Severity.Rank():
			o.last = now
			w.emit("worse", f)
		case counterGrew(prev, f, "oom_kills_since_boot"):
			o.last = now
			w.emit("again", f)
		case counterGrew(prev, f, "restarts") && now.Sub(o.last) >= againCooldown:
			// a crash loop restarts every few seconds: one "still crashing" message per cooldown,
			// carrying the latest count, instead of one per restart
			o.last = now
			w.emit("again", f)
		case w.opt.Remind > 0 && now.Sub(o.last) >= w.opt.Remind && f.Severity.Rank() >= check.High.Rank() && !w.byID[f.ID].Event:
			o.last = now
			w.emit("reminder", f)
		}
	}
	for k, o := range w.state {
		if !ran[o.f.ID] || seen[k] {
			continue
		}
		if inconclusive[o.f.ID] {
			d, ok := partly[o.f.ID]
			if !ok || o.f.Subject == "" || insideAny(o.f.Subject, d) {
				continue
			}
		}
		if c, ok := w.byID[o.f.ID]; ok && c.Event {
			delete(w.state, k) // a login or a new account isn't "fixed": it was reported once, that's all
			continue
		}
		o.misses++
		if o.misses >= cleanRunsNeeded(o.f.ID) {
			delete(w.state, k)
			w.emit("resolved", o.f)
		}
	}
	w.saveState()
	// checks that remember what they reported (known logins, known accounts) learn it now, after alerting
	for id := range ran {
		if c, ok := w.byID[id]; ok && c.Learn != nil && !inconclusive[id] && w.opt.StateDir != "" {
			c.Learn(w.h)
		}
	}
	if full {
		if w.opt.StateDir != "" {
			checks.KeepSnapshots(w.h) // "day one" once, then a weekly snapshot, for `argza changes`
		}
		w.saveReport(r)
		w.blind = w.blind[:0]
		seen := map[string]bool{}
		for _, f := range r.Findings {
			if f.Status == check.Unknown && !seen[f.ID] {
				seen[f.ID] = true
				w.blind = append(w.blind, f.ID)
			}
		}
	}
}

func counterGrew(prev, cur check.Finding, key string) bool {
	a, err1 := strconv.Atoi(prev.Evidence[key])
	b, err2 := strconv.Atoi(cur.Evidence[key])
	return err1 == nil && err2 == nil && b > a
}

func runOne(c check.Check, h *host.Host) (fs []check.Finding) {
	defer func() {
		if recover() != nil {
			fs = []check.Finding{c.Unknown("internal error in check")}
		}
	}()
	return c.Run(h)
}

// emitHook lets tests observe events without a network.
var emitHook func(kind string, f check.Finding)

func (w *Watcher) emit(kind string, f check.Finding) {
	if emitHook != nil {
		emitHook(kind, f)
	}
	e := Event{Kind: kind, Host: w.name, Finding: f, At: w.now()}
	logEvent(e)
	w.appendHistory(e)
	if w.send == nil {
		return
	}
	if kind == "resolved" {
		w.unhold(f)
		if w.unsent[Key(f)] {
			delete(w.unsent, Key(f))
			return // you were never told about it, so there's nothing to call fixed
		}
	}
	if kind != "resolved" && !w.pushes(f) {
		if kind == "new" {
			w.unsent[Key(f)] = true // goes in the daily summary; no "Fixed" for it either
		}
		return
	}
	if kind != "resolved" && !w.prof.Wake(f.Severity, e.At) {
		w.hold(f)
		if kind == "new" {
			w.unsent[Key(f)] = true
		}
		return
	}
	delete(w.unsent, Key(f)) // told now (e.g. a summary item that got worse), so its "Fixed" will come too
	if w.batching && kind == "new" && f.Severity != check.Critical {
		w.batch = append(w.batch, f)
		return
	}
	w.send.Send(e)
}

const maxHeld = 200

// hold keeps one entry per problem (the latest), bounded, for the next summary.
func (w *Watcher) hold(f check.Finding) {
	k := Key(f)
	for i, h := range w.held {
		if Key(h) == k {
			w.held[i] = f
			return
		}
	}
	if len(w.held) >= maxHeld {
		w.held = w.held[1:]
	}
	w.held = append(w.held, f)
}

func (w *Watcher) unhold(f check.Finding) bool {
	k := Key(f)
	for i, h := range w.held {
		if Key(h) == k {
			w.held = append(w.held[:i], w.held[i+1:]...)
			return true
		}
	}
	return false
}

// summaryTime is when held alerts go out for people who only want to be woken for critical problems:
// with the daily message if there is one, otherwise at 09:00.
func (w *Watcher) summaryTime() string {
	if w.prof.DailyDigest != "" {
		return w.prof.DailyDigest
	}
	return "09:00"
}

// calm sends the scheduled messages: the summary of alerts that were held back (when quiet hours end, or
// once a day for people who only want critical problems pushed), and the daily "all quiet" (or "N open").
func (w *Watcher) calm() {
	if w.send == nil {
		return
	}
	now := w.now()
	today := now.Format("2006-01-02")
	release := w.prof.Wake(check.Medium, now) // quiet hours are over
	if w.prof.WakeMe == "critical" {
		release = now.Format("15:04") >= w.summaryTime() && w.lastHeld != today
	}
	if len(w.held) > 0 && release {
		w.lastHeld = today
		var list []string
		for _, f := range w.held {
			list = append(list, string(f.Severity)+" "+f.Title)
		}
		more := ""
		if len(list) > 8 {
			more = fmt.Sprintf(" and %d more", len(list)-8)
			list = list[:8]
		}
		w.send.Send(Event{Kind: "morning", Host: w.name, At: now, Finding: check.Finding{Severity: check.Info,
			Summary: fmt.Sprintf("%d alert(s) waited for this summary: %s%s. Run `argza scan` for details.", len(w.held), strings.Join(list, "; "), more)}})
		w.held = nil
		w.unsent = map[string]bool{} // told now
	}
	// the daily message: what's worth fixing (summary-class problems), or "all quiet" if the owner asked for it
	if now.Format("15:04") < w.summaryTime() || w.lastDigest == today {
		return
	}
	if w.prof.DailyDigest == "" && len(w.summaryItems()) == 0 {
		return
	}
	w.lastDigest = today
	msg := w.dailyText()
	w.send.Send(Event{Kind: "digest", Host: w.name, At: now, Finding: check.Finding{Severity: check.Info, Summary: msg}})
}

// writeHeartbeat records that argza is on duty (read by `argza status`). Once a minute, tiny.
func (w *Watcher) writeHeartbeat() {
	if w.opt.StateDir == "" {
		return
	}
	b, _ := json.Marshal(map[string]any{"started": w.started.UTC(), "last": w.now().UTC(), "open": len(w.state), "checks": len(w.byID), "blind": w.blind})
	_ = safefile.WriteAtomic(w.opt.StateDir, "heartbeat", b, 0o644)
}

// --- bounded state on disk -------------------------------------------------------------------------

const historyMax = 256 << 10 // the alert history never grows past 256 KB

func (w *Watcher) saveReport(r report.Report) {
	if w.opt.StateDir == "" {
		return
	}
	b, err := json.Marshal(r)
	if err != nil || len(b) > 2<<20 {
		return
	}
	_ = safefile.WriteAtomic(w.opt.StateDir, "last.json", b, 0o600)
}

func (w *Watcher) appendHistory(e Event) {
	if w.opt.StateDir == "" {
		return
	}
	p := filepath.Join(w.opt.StateDir, "alerts.log")
	if st, err := os.Lstat(p); err == nil && st.Mode().IsRegular() && st.Size() > historyMax {
		trimHistory(w.opt.StateDir, p)
	}
	line, _ := json.Marshal(map[string]string{"time": e.At.UTC().Format(time.RFC3339), "event": e.Kind,
		"id": e.Finding.ID, "subject": e.Finding.Subject, "severity": string(e.Finding.Severity), "summary": e.Finding.Summary})
	_ = safefile.Append(w.opt.StateDir, "alerts.log", append(line, '\n'), 0o600)
}

// trimHistory keeps the newest half of the file.
func trimHistory(dir, p string) {
	b, err := safefile.Read(p, 4<<20)
	if err != nil {
		return
	}
	b = b[len(b)/2:]
	if i := strings.IndexByte(string(b), '\n'); i >= 0 {
		b = b[i+1:]
	}
	_ = safefile.WriteAtomic(dir, filepath.Base(p), b, 0o600)
}

// Open returns the currently open problems, most severe first.
func (w *Watcher) Open() []check.Finding {
	var out []check.Finding
	for _, o := range w.state {
		out = append(out, o.f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Severity.Rank() > out[j].Severity.Rank() })
	return out
}

// sdNotify talks to systemd (Type=notify, WatchdogSec). A no-op when not run by systemd.
func sdNotify(state string) {
	addr := os.Getenv("NOTIFY_SOCKET")
	if addr == "" {
		return
	}
	if addr[0] == '@' {
		addr = "\x00" + addr[1:]
	}
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: addr, Net: "unixgram"})
	if err != nil {
		return
	}
	defer c.Close()
	_, _ = c.Write([]byte(state))
}

// summarize names up to 3 changed files and counts the rest.
func summarize(files map[string]bool) string {
	var l []string
	for f := range files {
		l = append(l, f)
	}
	sort.Strings(l)
	if len(l) > 3 {
		return fmt.Sprintf("%s and %d more", strings.Join(l[:3], ", "), len(l)-3)
	}
	return strings.Join(l, ", ")
}

func oneLine(s string) string { return strings.ReplaceAll(s, "\n", " · ") }

func logf(format string, a ...any) {
	fmt.Fprintf(os.Stdout, "argza: "+format+"\n", a...)
}

// lastWords: attackers switch monitoring off first (TeamTNT, Rocke). When argza is stopped or killed and
// the server isn't shutting down or restarting it, it says so before it goes: a stopped guard must not look
// like a quiet server. If the message can't go out now, the outbox sends it on the next start.
func (w *Watcher) lastWords() {
	reason := ""
	if w.opt.StopReason != nil {
		reason = w.opt.StopReason()
	} else {
		reason = checks.StopReason(w.h)
	}
	if reason != "stop" && reason != "signal" {
		return
	}
	how := "with systemctl stop"
	if reason == "signal" {
		how = "by a kill signal"
	}
	f := check.Finding{ID: "GW-0001", Title: "argza was stopped", Category: "security", Status: check.Fail,
		Severity: check.High, Confidence: "high",
		Summary: "argza was stopped " + how + " (not a reboot or an upgrade). Until it runs again, nothing on this server is watched.",
		Why:     "If you stopped it, ignore this. If not, someone may be switching off monitoring: it is the first thing most attackers do.",
		Fix: &check.Fix{Investigate: true, Commands: []string{
			"sudo journalctl _COMM=sudo --since -15min --no-pager | grep -i systemctl   # who ran it",
			"sudo systemctl start argza",
		}}}
	logf("stopped %s: sending last words", how)
	w.send.Send(Event{Kind: "new", Host: w.name, At: w.now(), Finding: f})
}

// insideAny reports whether path p is one of dirs or inside one of them.
func insideAny(p string, dirs []string) bool {
	for _, d := range dirs {
		if d != "" && (p == d || strings.HasPrefix(p, strings.TrimSuffix(d, "/")+"/")) {
			return true
		}
	}
	return false
}
