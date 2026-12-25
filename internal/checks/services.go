package checks

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/mendelsabb/argza/internal/check"
	"github.com/mendelsabb/argza/internal/host"
	"github.com/mendelsabb/argza/internal/profile"
)

// Services are read from systemd itself over the system D-Bus, the same read-only interface
// `systemctl --failed` uses as a normal user. Nothing is started, stopped or changed.

var svcFailed = check.Check{ID: "SVC-0001", Title: "A service has failed or is down", Category: "ops", Judgment: true}
var svcLoop = check.Check{ID: "SVC-0003", Title: "A service keeps crashing and restarting", Category: "ops", Judgment: true}

func init() {
	svcFailed.Run, svcLoop.Run = runSvcFailed, runSvcLoop
	check.Register(svcFailed)
	check.Register(svcLoop)
}

type unitStatus struct {
	Name, Description, Load, Active, Sub, Following string
	Path                                            dbus.ObjectPath
	JobID                                           uint32
	JobType                                         string
	JobPath                                         dbus.ObjectPath
}

// one connection, reused across probes; dropped and redialled if systemd or dbus restarts
var bus struct {
	sync.Mutex
	c *dbus.Conn
}

// busPath lets tests and fixtures point at another socket.
var busPath = "unix:path=/run/dbus/system_bus_socket"

func systemd(h *host.Host) (dbus.BusObject, error) {
	if h.Root != "/" && h.Root != "" {
		return nil, fmt.Errorf("systemd is only queried on the live host")
	}
	bus.Lock()
	defer bus.Unlock()
	if bus.c == nil || !bus.c.Connected() {
		c, err := dbus.Dial(busPath)
		if err != nil {
			return nil, err
		}
		if err = c.Auth(nil); err == nil {
			err = c.Hello()
		}
		if err != nil {
			c.Close()
			return nil, err
		}
		bus.c = c
	}
	return bus.c.Object("org.freedesktop.systemd1", "/org/freedesktop/systemd1"), nil
}

func listUnits(h *host.Host) ([]unitStatus, error) {
	o, err := systemd(h)
	if err != nil {
		return nil, err
	}
	var us []unitStatus
	c := call(o, "org.freedesktop.systemd1.Manager.ListUnits")
	if c.Err != nil {
		bus.Lock()
		if bus.c != nil {
			bus.c.Close()
			bus.c = nil
		}
		bus.Unlock()
		return nil, c.Err
	}
	return us, c.Store(&us)
}

func noSystemd(c check.Check, h *host.Host, err error) check.Finding {
	if h.InContainer() || !h.Exists("/run/systemd/system") {
		return c.Skip("systemd is not running here")
	}
	return c.Unknown("could not ask systemd about services (" + err.Error() + ")")
}

func shortUnit(n string) string { return strings.TrimSuffix(n, ".service") }

func runSvcFailed(h *host.Host) []check.Finding {
	us, err := listUnits(h)
	if err != nil {
		return []check.Finding{noSystemd(svcFailed, h, err)}
	}
	byName := map[string]unitStatus{}
	var failed []string
	for _, u := range us {
		byName[u.Name] = u
		if strings.HasSuffix(u.Name, ".service") && u.Active == "failed" {
			failed = append(failed, u.Name)
		}
	}
	sort.Strings(failed)
	mustRun := map[string]bool{}
	for _, want := range profile.Load(h).Services {
		if !strings.Contains(want, ".") {
			want += ".service"
		}
		mustRun[want] = true
	}
	var out []check.Finding
	for _, n := range failed {
		f := svcFailed.Base(check.Fail, check.High)
		f.Subject = n
		f.Summary = shortUnit(n) + " has failed and is not running"
		if mustRun[n] { // a crash of a must-run service is as urgent as a stop (it's the same key, so no double alert)
			f.Severity = check.Critical
			f.Summary = "important service " + shortUnit(n) + " has crashed and is not running"
		}
		f.UntrustedHostText = []string{n, byName[n].Description}
		f.Why = "systemd tried to run it and it stopped with an error. Whatever it does (a website, a database, a " +
			"backup job) is not happening right now, and nothing else will tell you."
		f.Fix = svcFix(n)
		out = append(out, f)
	}
	// the services the owner said must always run (argza setup, question 6)
	for _, want := range profile.Load(h).Services {
		n := want
		if !strings.Contains(n, ".") {
			n += ".service"
		}
		u, ok := byName[n]
		if ok && (u.Active == "active" || u.Active == "reloading" || u.Active == "activating" || u.Active == "failed") {
			downSince.Lock()
			delete(downSince.m, n)
			downSince.Unlock()
			continue // running, or already reported as failed above
		}
		// a routine `systemctl restart` passes through deactivating (or inactive with its start job queued) for a
		// moment: give that 5 s. A service that is simply dead, with nothing queued, is reported at once.
		transient := ok && (u.Active == "deactivating" || (u.JobPath != "" && u.JobPath != "/"))
		if transient && !downLongEnough(n) {
			continue
		}
		state := "is not running"
		if ok {
			state = "is " + u.Active + " (" + u.Sub + ")"
		} else if !h.Exists("/etc/systemd/system/"+n) && !h.Exists("/lib/systemd/system/"+n) && !h.Exists("/usr/lib/systemd/system/"+n) {
			state = "is not installed on this server"
		}
		f := svcFailed.Base(check.Fail, check.Critical)
		f.Subject = n
		f.Summary = "important service " + shortUnit(n) + " " + state
		f.UntrustedHostText = []string{n}
		f.Why = "You told argza this service must always run. It is down now, so what depends on it is down too."
		f.Fix = svcFix(n)
		out = append(out, f)
	}
	if len(out) == 0 {
		return []check.Finding{svcFailed.Ok(fmt.Sprintf("no failed services (%d units checked)", len(us)))}
	}
	return out
}

// downSince remembers when a must-run service was first seen down. The lab found that a routine
// `systemctl restart docker` sent CRITICAL "deactivating", then fixed, then CRITICAL again.
var downSince struct {
	sync.Mutex
	m map[string]time.Time
}

const downGrace = 5 * time.Second

func downLongEnough(n string) bool {
	downSince.Lock()
	defer downSince.Unlock()
	if downSince.m == nil {
		downSince.m = map[string]time.Time{}
	}
	now := nowFn()
	first, seen := downSince.m[n]
	if !seen {
		downSince.m[n] = now
		return false
	}
	return now.Sub(first) >= downGrace
}

func svcFix(n string) *check.Fix {
	return &check.Fix{Commands: []string{
		"sudo systemctl status " + q(n) + " --no-pager   # what state, and the last log lines",
		"sudo journalctl -u " + q(n) + " -n 50 --no-pager   # why it stopped",
		"sudo systemctl restart " + q(n) + "   # once you know why; if it's not needed any more: sudo systemctl disable " + q(n),
	}, Verify: "systemctl is-active " + q(n)}
}

// restarts seen per unit; a crash loop is a service that systemd keeps restarting
func runSvcLoop(h *host.Host) []check.Finding {
	us, err := listUnits(h)
	if err != nil {
		return []check.Finding{noSystemd(svcLoop, h, err)}
	}
	var out []check.Finding
	for _, u := range us {
		if !strings.HasSuffix(u.Name, ".service") || u.Load != "loaded" || u.Active == "inactive" {
			continue
		}
		n, ok := nRestarts(u.Path)
		looping := u.Sub == "auto-restart" // crashed, waiting to be restarted right now
		if !looping && ok && n > 0 && n < 3 {
			// one or two crashes that systemd fixed by itself: worth knowing (daily summary), not a page,
			// and only while the last one is recent
			if at, ok := lastStart(u.Path); ok && time.Since(at) < 24*time.Hour {
				out = append(out, oneCrash(u, n, at))
			}
			continue
		}
		if !looping && (!ok || n < 3) {
			continue
		}
		f := svcLoop.Base(check.Warn, check.High)
		if n >= 10 || looping {
			f.Status = check.Fail
		}
		f.Subject = u.Name
		f.Evidence = map[string]string{"restarts": fmt.Sprint(n), "state": u.Active + "/" + u.Sub}
		f.Summary = fmt.Sprintf("%s was restarted %d times after crashing", shortUnit(u.Name), n)
		if looping {
			f.Summary = shortUnit(u.Name) + " crashed and systemd is about to restart it"
			if n > 0 {
				f.Summary += fmt.Sprintf(" (restart number %d)", n+1)
			}
		}
		f.UntrustedHostText = []string{u.Name}
		f.Why = "systemd restarts it each time it dies, so it looks up most of the time. But every crash drops " +
			"requests and connections, and a crash loop often means a bad config, a full disk or a missing dependency."
		f.Fix = &check.Fix{Commands: []string{
			"sudo journalctl -u " + q(u.Name) + " -n 80 --no-pager   # the error just before each restart",
			"systemctl show " + q(u.Name) + " -p NRestarts,ExecMainStatus,Result",
		}}
		out = append(out, f)
	}
	if len(out) == 0 {
		return []check.Finding{svcLoop.Ok("no service is crash-looping")}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Subject < out[j].Subject })
	return out
}

func oneCrash(u unitStatus, n uint32, at time.Time) check.Finding {
	f := svcLoop.Base(check.Warn, check.Low)
	f.Subject = u.Name
	f.Evidence = map[string]string{"restarts": fmt.Sprint(n), "state": u.Active + "/" + u.Sub}
	times := "once"
	if n == 2 {
		times = "twice"
	}
	f.Summary = fmt.Sprintf("%s crashed %s and systemd brought it back (last at %s)", shortUnit(u.Name), times, at.Local().Format("15:04"))
	f.UntrustedHostText = []string{u.Name}
	f.Why = "It's running again, so nobody noticed. But each crash dropped whatever it was doing, and the reason " +
		"is still there: one crash is often the first of many."
	f.Fix = &check.Fix{Commands: []string{
		"sudo journalctl -u " + q(u.Name) + " -n 80 --no-pager   # the error just before the restart",
		"systemctl show " + q(u.Name) + " -p NRestarts,ExecMainStatus,Result",
	}}
	return f
}

// lastStart is when systemd last started the service's main process: after a crash, the restart time.
func lastStart(p dbus.ObjectPath) (time.Time, bool) {
	v, ok := serviceProp(p, "ExecMainStartTimestamp")
	us, ok2 := v.(uint64)
	if !ok || !ok2 || us == 0 {
		return time.Time{}, false
	}
	return time.UnixMicro(int64(us)), true
}

func nRestarts(p dbus.ObjectPath) (uint32, bool) {
	v, ok := serviceProp(p, "NRestarts")
	n, ok2 := v.(uint32)
	return n, ok && ok2
}

func serviceProp(p dbus.ObjectPath, name string) (any, bool) {
	bus.Lock()
	c := bus.c
	bus.Unlock()
	if c == nil {
		return 0, false
	}
	var v dbus.Variant
	err := call(c.Object("org.freedesktop.systemd1", p), "org.freedesktop.DBus.Properties.Get",
		"org.freedesktop.systemd1.Service", name).Store(&v)
	if err != nil {
		return nil, false
	}
	return v.Value(), true
}

// call bounds every request to systemd: a hung bus never stalls a probe.
func call(o dbus.BusObject, method string, args ...any) *dbus.Call {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return o.CallWithContext(ctx, method, 0, args...)
}

// StopReason tells why argza is being stopped, so it can send "last words" only when that matters:
// "shutdown" (the server is going down), "restart" (systemctl restart, a package upgrade), "stop"
// (someone ran systemctl stop) or "signal" (killed directly, no systemd job). "" if systemd can't be asked.
func StopReason(h *host.Host) string {
	o, err := systemd(h)
	if err != nil {
		return ""
	}
	var v dbus.Variant
	if call(o, "org.freedesktop.DBus.Properties.Get", "org.freedesktop.systemd1.Manager", "SystemState").Store(&v) == nil {
		if s, _ := v.Value().(string); s == "stopping" {
			return "shutdown"
		}
	}
	var unit dbus.ObjectPath
	if call(o, "org.freedesktop.systemd1.Manager.GetUnit", "argza.service").Store(&unit) != nil {
		return ""
	}
	bus.Lock()
	c := bus.c
	bus.Unlock()
	if c == nil {
		return ""
	}
	var job dbus.Variant
	if call(c.Object("org.freedesktop.systemd1", unit), "org.freedesktop.DBus.Properties.Get", "org.freedesktop.systemd1.Unit", "Job").Store(&job) != nil {
		return ""
	}
	// Job is (id uint32, path ObjectPath); id 0 means no job: the process got a signal from someone directly
	var jp dbus.ObjectPath
	if st, ok := job.Value().([]any); ok && len(st) == 2 {
		if id, _ := st[0].(uint32); id == 0 {
			return "signal"
		}
		jp, _ = st[1].(dbus.ObjectPath)
	}
	var jt dbus.Variant
	if jp == "" || call(c.Object("org.freedesktop.systemd1", jp), "org.freedesktop.DBus.Properties.Get", "org.freedesktop.systemd1.Job", "JobType").Store(&jt) != nil {
		return ""
	}
	switch t, _ := jt.Value().(string); t {
	case "stop":
		return "stop"
	case "restart", "try-restart", "reload-or-restart", "reload-or-try-restart":
		return "restart"
	default:
		return t
	}
}
