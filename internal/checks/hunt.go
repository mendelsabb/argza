package checks

// Detections from our study of real Linux compromises. Every one reads only files the
// unprivileged service can read (measured on a VM): /proc/<pid>/stat, cmdline, status, cgroup,
// /proc/1/mountinfo, /proc/modules, /sys/module and a few /proc/sys/kernel values.

import (
	"bytes"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mendelsabb/argza/internal/check"
	"github.com/mendelsabb/argza/internal/host"
)

var (
	procHog    = check.Check{ID: "PROC-0001", Title: "A process has been using several CPU cores for a long time", Category: "security", Judgment: true}
	fakeKthr   = check.Check{ID: "IOC-0004", Title: "A program is disguised as a kernel thread", Category: "security", Judgment: true}
	procMount  = check.Check{ID: "IOC-0005", Title: "Something is hiding a process (mount over /proc)", Category: "security", Judgment: true}
	kernHelper = check.Check{ID: "KRN-0001", Title: "A kernel helper points to an unexpected program", Category: "security", Judgment: true}
	kernHidden = check.Check{ID: "KRN-0002", Title: "A kernel module is hidden", Category: "security", Judgment: true}
)

func init() {
	procHog.Run, fakeKthr.Run, procMount.Run, kernHelper.Run, kernHidden.Run = runProcHog, runFakeKthread, runProcMount, runKernHelper, runKernHidden
	for _, c := range []check.Check{procHog, fakeKthr, procMount, kernHelper, kernHidden} {
		check.Register(c)
	}
}

// --- reading /proc/<pid>/stat ----------------------------------------------------------------------

const pfKthread = 0x00200000 // PF_KTHREAD in the flags field: set only for real kernel threads

type procStat struct {
	pid   string
	comm  string
	ppid  int
	flags uint64
	ticks uint64 // utime + stime, all threads, in clock ticks (100 per second)
	start uint64 // start time in ticks since boot: (pid, start) identifies a process for good
}

// parseStat reads the fields we need. comm can contain spaces and parentheses, so it is cut at the last ')'.
func parseStat(pid string, b []byte) (procStat, bool) {
	i, j := bytes.IndexByte(b, '('), bytes.LastIndexByte(b, ')')
	if i < 0 || j < i {
		return procStat{}, false
	}
	f := strings.Fields(string(b[j+1:]))
	if len(f) < 20 {
		return procStat{}, false
	}
	n := func(k int) uint64 { v, _ := strconv.ParseUint(f[k], 10, 64); return v }
	ppid, _ := strconv.Atoi(f[1])
	return procStat{pid: pid, comm: string(b[i+1 : j]), ppid: ppid, flags: n(6), ticks: n(11) + n(12), start: n(19)}, true
}

func allProcs(h *host.Host) ([]procStat, error) {
	ents, err := h.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	var out []procStat
	for _, e := range ents {
		pid := e.Name()
		if pid[0] < '0' || pid[0] > '9' || isSelf(h, pid) {
			continue
		}
		b, err := h.ReadFile("/proc/" + pid + "/stat")
		if err != nil {
			continue // gone already
		}
		if s, ok := parseStat(pid, b); ok {
			out = append(out, s)
		}
	}
	return out, nil
}

func argv0(h *host.Host, pid string) string {
	cl, err := h.ReadFile("/proc/" + pid + "/cmdline")
	if err != nil {
		return ""
	}
	if i := bytes.IndexByte(cl, 0); i >= 0 {
		cl = cl[:i]
	}
	if len(cl) > 120 {
		cl = cl[:120]
	}
	return string(cl)
}

// owner returns the user name of a process (from the real uid in /proc/<pid>/status).
func owner(h *host.Host, pid string) string {
	lines, err := h.Lines("/proc/" + pid + "/status")
	if err != nil {
		return "?"
	}
	uid := ""
	for _, l := range lines {
		if strings.HasPrefix(l, "Uid:") {
			if f := strings.Fields(l); len(f) > 1 {
				uid = f[1]
			}
		}
	}
	if pw, err := h.Lines("/etc/passwd"); err == nil {
		for _, l := range pw {
			if f := strings.Split(l, ":"); len(f) > 2 && f[2] == uid {
				return f[0]
			}
		}
	}
	return "uid " + uid
}

var containerID = regexp.MustCompile(`(?:docker|cri-containerd|crio|libpod)[-/]([0-9a-f]{12})[0-9a-f]{52}`)

// container names the container a process runs in, from its cgroup ("" on the host).
func container(h *host.Host, pid string) string {
	b, err := h.ReadFile("/proc/" + pid + "/cgroup")
	if err != nil {
		return ""
	}
	if m := containerID.FindSubmatch(b); m != nil {
		return string(m[1])
	}
	return ""
}

func cpuCount(h *host.Host) int {
	lines, err := h.Lines("/proc/stat")
	if err != nil {
		return 1
	}
	n := 0
	for _, l := range lines {
		if strings.HasPrefix(l, "cpu") && len(l) > 3 && l[3] >= '0' && l[3] <= '9' {
			n++
		}
	}
	return max(n, 1)
}

// --- PROC-0001: sustained CPU per process ---------------------------------------------------------
//
// A miner wants to stay, so it breaks nothing: dashboards stay green while it burns every core (in the
// incidents we read it ran 1 to 20 days before anyone noticed, usually through the cloud bill or lag).
// Its name is disguised and its file often deleted, so names alone miss it. What it can't hide is CPU
// time, which /proc/<pid>/stat shows for every process to every user.

const (
	hogFor     = 10 * time.Minute // how long before we say anything: builds and spikes are shorter
	hogMinGap  = 10 * time.Second // ignore samples closer than this (CPU% is noisy over short gaps)
	hogMaxKept = 4096
)

type hogState struct {
	ticks   uint64
	at      time.Time
	hotFrom time.Time // zero while not hot
	cores   float64
}

var hogs struct {
	sync.Mutex
	m map[string]*hogState // key: pid/start
}

// hogLimit: most of one core (a single-threaded miner measures 0.99, never 1.0) and close to half the
// machine (a 4-core server: 1.8 cores).
func hogLimit(ncpu int) float64 { return max(0.9, 0.45*float64(ncpu)) }

func runProcHog(h *host.Host) []check.Finding {
	procs, err := allProcs(h)
	if err != nil {
		return []check.Finding{procHog.Unknown("cannot list /proc")}
	}
	now, limit := nowFn(), hogLimit(cpuCount(h))
	uptime := uptimeSeconds(h)
	hogs.Lock()
	defer hogs.Unlock()
	if hogs.m == nil {
		hogs.m = map[string]*hogState{}
	}
	seen := map[string]bool{}
	var out []check.Finding
	for _, p := range procs {
		if p.flags&pfKthread != 0 {
			continue
		}
		key := p.pid + "/" + strconv.FormatUint(p.start, 10)
		seen[key] = true
		s := hogs.m[key]
		if s == nil {
			// first sight (a fresh start, or a one-off scan): a process older than hogFor whose whole-life
			// average is over the limit has been burning all along: say so now, not 10 minutes from now
			if age := uptime - float64(p.start)/100; uptime > 0 && age >= hogFor.Seconds() {
				if avg := float64(p.ticks) / 100 / age; avg >= limit {
					out = append(out, hogFinding(h, p, avg, time.Duration(age)*time.Second))
					if len(hogs.m) < hogMaxKept {
						hogs.m[key] = &hogState{ticks: p.ticks, at: now, hotFrom: now.Add(-time.Duration(age) * time.Second), cores: avg}
					}
					continue
				}
			}
			if len(hogs.m) < hogMaxKept {
				hogs.m[key] = &hogState{ticks: p.ticks, at: now}
			}
			continue
		}
		dt := now.Sub(s.at)
		if dt < hogMinGap {
			continue
		}
		s.cores = float64(p.ticks-s.ticks) / 100 / dt.Seconds()
		s.ticks, s.at = p.ticks, now
		if s.cores < limit {
			s.hotFrom = time.Time{}
			continue
		}
		if s.hotFrom.IsZero() {
			s.hotFrom = now.Add(-dt) // it was already hot over the whole gap
		}
		if since := now.Sub(s.hotFrom); since >= hogFor {
			out = append(out, hogFinding(h, p, s.cores, since))
		}
	}
	for k := range hogs.m {
		if !seen[k] {
			delete(hogs.m, k)
		}
	}
	if len(out) == 0 {
		return []check.Finding{procHog.Ok(fmt.Sprintf("no process has used %.1f+ cores for %d minutes", limit, int(hogFor.Minutes())))}
	}
	return out
}

func hogFinding(h *host.Host, p procStat, cores float64, since time.Duration) check.Finding {
	user, ctr, arg0 := owner(h, p.pid), container(h, p.pid), argv0(h, p.pid)
	where := "on the server"
	if ctr != "" {
		where = "in container " + ctr
	}
	f := procHog.Base(check.Warn, check.High)
	f.Confidence = "medium"
	f.Subject = p.comm + " (pid " + p.pid + ")"
	name := p.comm
	if b := path.Base(arg0); arg0 != "" && b != p.comm && !strings.HasPrefix(b, p.comm) {
		name = fmt.Sprintf("%s (calling itself %q)", p.comm, b) // a different name than the program's own: a disguise or a renamed worker
	}
	f.Summary = fmt.Sprintf("%s (pid %s, user %s, %s) has used %.1f CPU cores for %d minutes", name, p.pid, user, where, cores, int(since.Minutes()))
	f.UntrustedHostText = []string{p.comm, arg0}
	f.Evidence = map[string]string{"pid": p.pid, "user": user, "container": ctr, "cores": fmt.Sprintf("%.1f", cores)}
	f.Why = "If this is your build, backup, video job or a busy database, it's fine: this alert names it so you can tell " +
		"at a glance. If you don't recognise it, treat it as a crypto-miner until proven otherwise: they break nothing, " +
		"so dashboards stay green, and they hide behind innocent names like kworker, rsyslogd or a random word."
	cmds := []string{
		"ps -o pid,user,etime,%cpu,cmd -p " + p.pid + "   # what it is, who runs it, since when",
		"sudo ls -l /proc/" + p.pid + "/exe   # the real program file; '(deleted)' or /tmp, /dev/shm, a dot-folder = bad sign",
	}
	if ctr != "" {
		cmds = append(cmds, "docker ps --no-trunc | grep "+ctr+"   # which container; then check its published ports and image version")
	}
	cmds = append(cmds, "# not yours? don't just kill it: find how it got in first: argza explain PROC-0001")
	f.Fix = &check.Fix{Commands: cmds}
	return f
}

// --- IOC-0004: a program disguised as a kernel thread ---------------------------------------------
//
// Real kernel threads have the PF_KTHREAD flag and no command line; `ps` shows them in [brackets].
// Malware names itself kworker/0:1, kdevtmpfs, [kthreadd]... to look like one (Mimo, perfctl, Kinsing).
// The kernel sets the flag; a program can't fake it.

// kthreadName matches the names of real kernel threads. A bracketed argv[0] only counts when a kernel
// thread's name is inside the brackets: Celery and others title workers "[celeryd: ...]".
const kthreadNames = `(kworker/|ksoftirqd/\d|migration/\d|cpuhp/\d|rcu_|irq/\d|jbd2/|kswapd\d|kcompactd\d|idle_inject/|kthreadd$|khugepaged$|kdevtmpfs$|kauditd$|kblockd$|ksmd$|kintegrityd$|writeback$|kthrotld$|oom_reaper$|netns$|khungtaskd$)`

var kthreadName = regexp.MustCompile(`^` + kthreadNames)
var kthreadBracketed = regexp.MustCompile(`^\[` + strings.ReplaceAll(kthreadNames, "$", `\]?$`) + `.*\]?$`)

func runFakeKthread(h *host.Host) []check.Finding {
	procs, err := allProcs(h)
	if err != nil {
		return []check.Finding{fakeKthr.Unknown("cannot list /proc")}
	}
	var out []check.Finding
	for _, p := range procs {
		if p.flags&pfKthread != 0 {
			continue // a real kernel thread
		}
		a0 := argv0(h, p.pid)
		name := ""
		switch {
		case kthreadName.MatchString(strings.Trim(p.comm, "[]")):
			name = p.comm
		case strings.HasPrefix(a0, "[") && kthreadBracketed.MatchString(a0):
			name = a0
		case a0 != "" && !strings.HasPrefix(a0, "[") && kthreadName.MatchString(path.Base(a0)):
			name = a0
		default:
			continue
		}
		f := fakeKthr.Base(check.Fail, check.Critical)
		f.Confidence = "high"
		f.Subject = name + " (pid " + p.pid + ")"
		f.Summary = fmt.Sprintf("pid %s calls itself %q but is a normal program (user %s), not a kernel thread", p.pid, name, owner(h, p.pid))
		f.UntrustedHostText = []string{p.comm, a0}
		f.Why = "Kernel threads are marked by the kernel itself and can't be imitated. A normal program using a kernel " +
			"thread's name has only one reason to: to be skipped when someone looks at the process list. Miners and " +
			"backdoors (Kinsing, perfctl, Mimo) do exactly this."
		f.Fix = &check.Fix{Commands: []string{
			"ps -o pid,ppid,user,etime,%cpu,cmd -p " + p.pid,
			"sudo ls -l /proc/" + p.pid + "/exe /proc/" + p.pid + "/cwd   # where it really runs from",
			"# don't kill it yet: it usually reinstalls itself. Follow: argza explain IOC-0004",
		}}
		out = append(out, f)
	}
	if len(out) == 0 {
		return []check.Finding{fakeKthr.Ok("every process named like a kernel thread is a real one")}
	}
	return out
}

// --- IOC-0005: a mount over /proc/<pid> hides that process from ps, top and most tools (T1564.013) ---

var procPidMount = regexp.MustCompile(`^/proc/[0-9]+(/|$)`)

func runProcMount(h *host.Host) []check.Finding {
	lines, err := h.Lines("/proc/1/mountinfo")
	if err != nil {
		return []check.Finding{procMount.Unknown("cannot read /proc/1/mountinfo")}
	}
	var hits []string
	for _, l := range lines {
		if f := strings.Fields(l); len(f) > 4 && procPidMount.MatchString(f[4]) {
			hits = append(hits, f[4])
		}
	}
	if len(hits) == 0 {
		return []check.Finding{procMount.Ok("no mounts over /proc/<pid>")}
	}
	f := procMount.Base(check.Fail, check.Critical)
	f.Confidence = "high"
	f.Why = "Mounting an empty folder over /proc/<pid> makes that process vanish from ps, top and monitoring tools. " +
		"No normal software does it; TeamTNT and other botnets do, to hide miners."
	f.Fix = &check.Fix{Commands: []string{
		"grep ' /proc/[0-9]' /proc/1/mountinfo   # which process is hidden",
		"# the hidden pid is the number in the path: sudo umount /proc/<pid>, then look at it with ps. See: argza explain IOC-0005",
	}}
	return check.Split(f, uniq(hits), func(s string) string { return "a mount hides process " + s })
}

// --- KRN-0001: kernel helpers that run as root -------------------------------------------------------
//
// The kernel runs /proc/sys/kernel/modprobe (to load modules) and a "|program" in core_pattern (on every
// crash) as root. Kernel exploits overwrite modprobe_path (the public CVE-2024-1086 exploit does), and
// core_pattern is a classic way out of a privileged container.

var okModprobe = map[string]bool{"/sbin/modprobe": true, "/usr/sbin/modprobe": true, "/bin/modprobe": true,
	"/usr/bin/modprobe": true, "/bin/true": true, "/usr/bin/true": true, "/bin/false": true, "/usr/bin/false": true}

var okCoreHandler = map[string]bool{"/usr/share/apport/apport": true, "/usr/lib/systemd/systemd-coredump": true,
	"/lib/systemd/systemd-coredump": true, "/usr/libexec/abrt-hook-ccpp": true, "/bin/false": true, "/usr/bin/false": true}

func runKernHelper(h *host.Host) []check.Finding {
	var hits []string
	read := 0
	if b, err := h.ReadFile("/proc/sys/kernel/modprobe"); err == nil {
		read++
		if v := strings.TrimSpace(string(b)); v != "" && !okModprobe[v] {
			hits = append(hits, "module loader is "+v)
		}
	}
	if b, err := h.ReadFile("/proc/sys/kernel/core_pattern"); err == nil {
		read++
		if v := strings.TrimSpace(string(b)); strings.HasPrefix(v, "|") {
			if prog := strings.Fields(strings.TrimPrefix(v, "|")); len(prog) > 0 && !okCoreHandler[prog[0]] {
				hits = append(hits, "crash handler is "+prog[0])
			}
		}
	}
	if b, err := h.ReadFile("/sys/kernel/uevent_helper"); err == nil {
		read++
		if v := strings.TrimSpace(string(b)); v != "" {
			hits = append(hits, "device event helper is "+v)
		}
	}
	if read == 0 {
		return []check.Finding{kernHelper.Unknown("cannot read the kernel helper settings")}
	}
	if len(hits) == 0 {
		return []check.Finding{kernHelper.Ok("module loader and crash handler are the standard ones")}
	}
	f := kernHelper.Base(check.Fail, check.Critical)
	f.Confidence = "medium"
	f.UntrustedHostText = hits
	f.Why = "The kernel runs these programs as root whenever a module is needed, a program crashes or a device appears. " +
		"Pointing one somewhere else is how kernel exploits and container escapes turn a foothold into full root. " +
		"Some security tools change them on purpose: if you installed one, check it's theirs."
	f.Fix = &check.Fix{Commands: []string{
		"cat /proc/sys/kernel/modprobe /proc/sys/kernel/core_pattern /sys/kernel/uevent_helper",
		"grep -rs 'modprobe\\|core_pattern\\|uevent_helper' /etc/sysctl.conf /etc/sysctl.d/ /usr/lib/sysctl.d/   # set on purpose?",
		"# not set on purpose: the server is likely rooted. Plan a rebuild and read: argza explain KRN-0001",
	}}
	return check.Split(f, hits, func(s string) string { return s })
}

// --- KRN-0002: a loaded module that /proc/modules doesn't list ----------------------------------------
//
// Rootkits like Diamorphine remove themselves from the module list but leave /sys/module/<name>. Loaded
// modules have an "initstate" file there; modules built into the kernel never do.

func runKernHidden(h *host.Host) []check.Finding {
	lines, err := h.Lines("/proc/modules")
	if err != nil {
		return []check.Finding{kernHidden.Unknown("cannot read /proc/modules")}
	}
	listed := map[string]bool{}
	for _, l := range lines {
		if f := strings.Fields(l); len(f) > 0 {
			listed[f[0]] = true
		}
	}
	ents, err := h.ReadDir("/sys/module")
	if err != nil {
		return []check.Finding{kernHidden.Unknown("cannot list /sys/module")}
	}
	var hidden []string
	for _, e := range ents {
		name := e.Name()
		if listed[name] {
			continue
		}
		if _, err := h.ReadFile("/sys/module/" + name + "/initstate"); err == nil {
			hidden = append(hidden, name)
		}
	}
	if len(hidden) == 0 {
		return []check.Finding{kernHidden.Ok(fmt.Sprintf("all %d loaded modules are listed", len(listed)))}
	}
	sort.Strings(hidden)
	f := kernHidden.Base(check.Fail, check.Critical)
	f.Confidence = "high"
	f.UntrustedHostText = hidden
	f.Why = "A module the kernel has loaded but hides from its own list is how kernel rootkits (Diamorphine, Reptile) " +
		"stay invisible. Nothing on this server can be trusted to tell the truth now, including argza."
	f.Fix = &check.Fix{Commands: []string{
		"ls /sys/module/" + hidden[0] + "/   # the hidden module",
		"# a rooted kernel can't be cleaned in place: copy your data off, rebuild the server, rotate every secret it had",
	}}
	return check.Split(f, hidden, func(s string) string { return "kernel module " + s + " is loaded but hidden" })
}

// syncGrace: how long after boot a clock may still be unsynchronised without it being a problem.
const syncGrace = 300

// uptimeSeconds is the time since boot, or 0 if /proc/uptime can't be read.
func uptimeSeconds(h *host.Host) float64 {
	b, err := h.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return 0
	}
	v, _ := strconv.ParseFloat(f[0], 64)
	return v
}
