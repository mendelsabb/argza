package checks

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mendelsabb/argza/internal/check"
	"github.com/mendelsabb/argza/internal/host"
)

// stat builds a /proc/<pid>/stat line: comm, ppid, flags, cpu ticks, start time.
func stat(pid int, comm string, ppid int, flags, ticks, start uint64) string {
	// fields after ")": state ppid pgrp session tty tpgid flags minflt cminflt majflt cmajflt utime stime ... starttime(20th)
	return fmt.Sprintf("%d (%s) S %d %d %d 0 -1 %d 0 0 0 0 %d 0 0 0 20 0 1 0 %d 1000 100\n", pid, comm, ppid, pid, pid, flags, ticks, start)
}

func ids(fs []check.Finding, st check.Status) []string {
	var out []string
	for _, f := range fs {
		if f.Status == st {
			out = append(out, f.Subject)
		}
	}
	return out
}

func TestFakeKernelThread(t *testing.T) {
	h := fixture(t, map[string]string{
		"/proc/2/stat":      stat(2, "kthreadd", 0, pfKthread, 0, 1),
		"/proc/2/cmdline":   "",
		"/proc/40/stat":     stat(40, "kworker/0:1", 2, pfKthread, 0, 5),
		"/proc/40/cmdline":  "",
		"/proc/900/stat":    stat(900, "kworker/0:2", 1, 0x400000, 0, 900), // a normal program with a kthread's name
		"/proc/900/cmdline": "kworker/0:2\x00",
		"/proc/901/stat":    stat(901, "bash", 1, 0x400000, 0, 901),
		"/proc/901/cmdline": "[kthreadd]\x00",                           // argv[0] faked with brackets
		"/proc/902/stat":    stat(902, "watchdog", 1, 0x400000, 0, 902), // the userspace watchdog daemon: legit
		"/proc/902/cmdline": "/usr/sbin/watchdog\x00",
		"/proc/904/stat":    stat(904, "celery", 1, 0x400000, 0, 904), // Celery titles its workers in brackets: legit
		"/proc/904/cmdline": "[celeryd: celery@web:ForkPoolWorker-1]\x00",
		"/proc/903/stat":    stat(903, "nginx", 1, 0x400000, 0, 903),
		"/proc/903/cmdline": "nginx: master process\x00",
		"/etc/passwd":       "root:x:0:0::/root:/bin/bash\n",
	})
	got := ids(runFakeKthread(h), check.Fail)
	if len(got) != 2 || !strings.Contains(strings.Join(got, ","), "900") || !strings.Contains(strings.Join(got, ","), "901") {
		t.Fatalf("got %v, want pids 900 and 901 only", got)
	}
}

func TestProcHogNeedsTenMinutesAndNamesTheContainer(t *testing.T) {
	root := t.TempDir()
	write := func(p, c string) {
		os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755)
		os.WriteFile(filepath.Join(root, p), []byte(c), 0o644)
	}
	write("/proc/stat", "cpu 1 2 3\ncpu0 1\ncpu1 1\ncpu2 1\ncpu3 1\n")
	write("/etc/passwd", "root:x:0:0::/root:/bin/bash\nplausible:x:999:999::/:/sbin/nologin\n")
	write("/proc/700/status", "Name:\tlinuxsys\nUid:\t999\t999\t999\t999\n")
	write("/proc/700/cmdline", "linuxsys\x00")
	write("/proc/700/cgroup", "0::/system.slice/docker-4d17d32ed6efe92ea61d16602f9c6cd5261cdd3820adec427ee68d4088b6ab5b.scope\n")
	write("/proc/701/status", "Name:\tpostgres\nUid:\t0\n")
	write("/proc/701/cmdline", "postgres\x00")
	h := host.New(root, filepath.Join(root, "proc"))
	hogs.m = nil
	t0 := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	defer func() { nowFn = time.Now }()
	var last []check.Finding
	for i := 0; i <= 44; i++ { // 15 s rounds for 11 minutes
		nowFn = func() time.Time { return t0.Add(time.Duration(i) * 15 * time.Second) }
		write("/proc/700/stat", stat(700, "linuxsys", 1, 0x400000, uint64(i)*15*380, 50)) // 3.8 cores
		write("/proc/701/stat", stat(701, "postgres", 1, 0x400000, uint64(i)*15*50, 60))  // half a core
		last = runProcHog(h)
		if i == 36 && len(ids(last, check.Warn)) != 0 { // 9 minutes: too early
			t.Fatalf("alerted after 9 minutes: %v", ids(last, check.Warn))
		}
	}
	w := ids(last, check.Warn)
	if len(w) != 1 || !strings.Contains(w[0], "linuxsys") {
		t.Fatalf("got %v", w)
	}
	for _, f := range last {
		if f.Status == check.Warn && (!strings.Contains(f.Summary, "container 4d17d32ed6ef") || !strings.Contains(f.Summary, "user plausible")) {
			t.Fatalf("summary doesn't name user and container: %s", f.Summary)
		}
	}
}

func TestProcMountAndKernelTamper(t *testing.T) {
	clean := fixture(t, map[string]string{
		"/proc/1/mountinfo":               "22 1 0:21 / /proc rw,nosuid - proc proc rw\n",
		"/proc/sys/kernel/modprobe":       "/sbin/modprobe\n",
		"/proc/sys/kernel/core_pattern":   "|/usr/share/apport/apport -p%p -s%s -c%c -d%d -P%P -u%u -g%g -- %E\n",
		"/proc/modules":                   "ext4 1 0 - Live 0x0\n",
		"/sys/module/ext4/initstate":      "live\n",
		"/sys/module/kernel/parameters/x": "1\n", // built in: no initstate
	})
	for _, fs := range [][]check.Finding{runProcMount(clean), runKernHelper(clean), runKernHidden(clean)} {
		if len(ids(fs, check.Fail)) != 0 {
			t.Fatalf("clean system flagged: %+v", fs)
		}
	}
	bad := fixture(t, map[string]string{
		"/proc/1/mountinfo":                 "22 1 0:21 / /proc rw - proc proc rw\n90 22 0:50 / /proc/4242 rw - tmpfs tmpfs rw\n",
		"/proc/sys/kernel/modprobe":         "/tmp/.x/pwn\n",
		"/proc/sys/kernel/core_pattern":     "|/var/lib/docker/overlay2/abc/merged/x\n",
		"/proc/modules":                     "ext4 1 0 - Live 0x0\n",
		"/sys/module/ext4/initstate":        "live\n",
		"/sys/module/diamorphine/initstate": "live\n",
	})
	if n := len(ids(runProcMount(bad), check.Fail)); n != 1 {
		t.Fatalf("proc mount: %d", n)
	}
	if n := len(ids(runKernHelper(bad), check.Fail)); n != 2 {
		t.Fatalf("kernel helpers: %d", n)
	}
	if got := ids(runKernHidden(bad), check.Fail); len(got) != 1 {
		t.Fatalf("hidden module: %v", got)
	}
}

// Found on a 2-core VM: a single-threaded burner measured 0.999 cores and never reached a 1.0 limit.
func TestHogLimitCatchesOneThreadOnSmallServers(t *testing.T) {
	if hogLimit(2) > 0.95 || hogLimit(1) > 0.95 {
		t.Fatalf("limits %v %v: a single thread at 99%% would never alert", hogLimit(1), hogLimit(2))
	}
	if hogLimit(4) < 1.5 {
		t.Fatalf("limit on 4 cores %v: one busy thread would alert", hogLimit(4))
	}
}

// A miner that has burned for an hour must be reported on first sight (after a restart, or by a one-off
// scan), not after another 10 minutes of watching.
func TestProcHogFirstSightUsesLifetimeAverage(t *testing.T) {
	hogs.m = nil
	h := fixture(t, map[string]string{
		"/proc/stat":       "cpu 1\ncpu0 1\ncpu1 1\n",
		"/proc/uptime":     "7200.00 100.00\n",
		"/proc/800/stat":   stat(800, "rsyslogd-e2164c0d", 1, 0x400000, 3600*100*190/100, 100*100), // 1.9 cores for 2 h
		"/proc/800/status": "Uid:\t999\n",
		"/proc/801/stat":   stat(801, "sshd", 1, 0x400000, 50, 100*100),
		"/proc/801/status": "Uid:\t0\n",
		"/proc/802/stat":   stat(802, "cc1plus", 1, 0x400000, 60*100*2, 7140*100), // a build, 1 minute old
		"/proc/802/status": "Uid:\t1000\n",
		"/etc/passwd":      "root:x:0:0::/root:/bin/bash\n",
	})
	w := ids(runProcHog(h), check.Warn)
	if len(w) != 1 || !strings.Contains(w[0], "rsyslogd-e2164c0d") {
		t.Fatalf("got %v", w)
	}
}
