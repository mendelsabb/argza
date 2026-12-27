package checks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mendelsabb/argza/internal/check"
	"github.com/mendelsabb/argza/internal/host"
)

func TestIOCProcCatchesMemfd(t *testing.T) {
	root := t.TempDir()
	mk := func(pid, comm, exeTarget string) {
		d := filepath.Join(root, "proc", pid)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(d, "comm"), []byte(comm+"\n"), 0o644)
		os.WriteFile(filepath.Join(d, "cmdline"), []byte(comm+"\x00"), 0o644)
		if err := os.Symlink(exeTarget, filepath.Join(d, "exe")); err != nil {
			t.Fatal(err)
		}
	}
	// A fileless payload: exe link points at an anonymous in-memory file.
	mk("777", "kworker", "/memfd:x (deleted)")
	// runc re-exec from a memfd must be ignored.
	mk("778", "runc", "/memfd:runc_cloned:/proc/self/exe (deleted)")
	h := host.New(root, filepath.Join(root, "proc"))

	var warnSubjects []string
	for _, f := range runIOCProc(h) {
		if f.Status == check.Warn {
			warnSubjects = append(warnSubjects, f.Summary)
		}
	}
	if len(warnSubjects) != 1 || !strings.Contains(warnSubjects[0], "777") || !strings.Contains(warnSubjects[0], "memfd") {
		t.Fatalf("expected one memfd warning for pid 777, got %v", warnSubjects)
	}
}

func TestMinerTuningMSRWrites(t *testing.T) {
	// A database server with 1 GB hugepages but no MSR writes must stay clean: hugepages alone are a
	// legitimate tuning and must never trigger IOC-0006 on their own.
	h := fixture(t, map[string]string{
		"/sys/kernel/mm/hugepages/hugepages-1048576kB/nr_hugepages": "16\n",
		"/proc/cmdline": "BOOT_IMAGE=/vmlinuz root=/dev/sda1 ro quiet\n",
	})
	if fs := runMinerTuning(h); len(fs) != 1 || fs[0].Status != check.Pass {
		t.Fatalf("hugepages alone must not trigger: %+v", fs)
	}

	// allow_writes off is explicitly fine.
	h = fixture(t, map[string]string{"/sys/module/msr/parameters/allow_writes": "N\n"})
	if fs := runMinerTuning(h); fs[0].Status != check.Pass {
		t.Fatalf("allow_writes=N must pass: %+v", fs)
	}

	// "default" rate-limits writes and must pass (it is not "on").
	h = fixture(t, map[string]string{"/sys/module/msr/parameters/allow_writes": "default\n"})
	if fs := runMinerTuning(h); fs[0].Status != check.Pass {
		t.Fatalf("allow_writes=default must pass: %+v", fs)
	}

	// MSR writes on is the signal: warn, high severity, medium confidence (no process is named, and a
	// real kernel is needed to see it, so it corroborates rather than fails the grade on its own).
	h = fixture(t, map[string]string{"/sys/module/msr/parameters/allow_writes": "on\n"})
	fs := runMinerTuning(h)
	if len(fs) != 1 || fs[0].Status != check.Warn || fs[0].Severity != check.High || fs[0].Confidence != "medium" {
		t.Fatalf("allow_writes=on must warn high/medium: %+v", fs)
	}
	if strings.Contains(fs[0].Summary, "hugepages") {
		t.Fatalf("no hugepages present, should not be mentioned: %q", fs[0].Summary)
	}

	// MSR writes plus 1 GB hugepages: still one warning, hugepages corroborate in the summary.
	h = fixture(t, map[string]string{
		"/sys/module/msr/parameters/allow_writes":                   "on\n",
		"/sys/kernel/mm/hugepages/hugepages-1048576kB/nr_hugepages": "8\n",
	})
	fs = runMinerTuning(h)
	if len(fs) != 1 || fs[0].Status != check.Warn || !strings.Contains(fs[0].Summary, "hugepages") {
		t.Fatalf("msr+hugepages: %+v", fs)
	}
}

func TestFilelessExeDetection(t *testing.T) {
	// The real /proc/<pid>/exe link for a memfd process, captured on a live kernel.
	if !isFilelessExe(strings.TrimSuffix("/memfd:evilpayload (deleted)", " (deleted)")) {
		t.Fatal("a /memfd: exe must be flagged as fileless")
	}
	// Container runtimes re-exec from a memfd; those must not be flagged.
	for _, runtime := range []string{
		"/memfd:runc_cloned:/proc/self/exe",
		"/memfd:containerd-shim",
		"/memfd:crun",
	} {
		if isFilelessExe(runtime) {
			t.Fatalf("runtime memfd must not be flagged: %q", runtime)
		}
	}
	// A normal on-disk program is not fileless.
	for _, exe := range []string{"/usr/bin/nginx", "/tmp/build/app", ""} {
		if isFilelessExe(exe) {
			t.Fatalf("on-disk exe must not be flagged: %q", exe)
		}
	}
}
