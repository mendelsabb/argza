package checks

import (
	"strings"
	"testing"

	"github.com/mendelsabb/argza/internal/check"
)

// Cases found on real cloud images (Debian 12, Rocky 9, Fedora, Ubuntu + k3s), December 2026.

func TestNewerKernel(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"5.14.0-611.5.1.el9_7.aarch64", "5.14.0-570.12.1.el9_6.aarch64", true},
		{"5.14.0-570.12.1.el9_6.aarch64", "5.14.0-611.5.1.el9_7.aarch64", false},
		{"6.8.0-90-generic", "6.8.0-88-generic", true},
		{"6.12.5-200.fc41.x86_64", "6.11.10-300.fc41.x86_64", true},
		{"6.8.0-88-generic", "6.8.0-88-generic", false},
	} {
		if got := newerKernel(c.a, c.b); got != c.want {
			t.Errorf("newerKernel(%q, %q) = %v", c.a, c.b, got)
		}
	}
}

func TestRebootPendingOnRHEL(t *testing.T) {
	h := fixture(t, map[string]string{
		"/etc/os-release":                                    "ID=rocky\nID_LIKE=\"rhel centos fedora\"\n",
		"/proc/sys/kernel/osrelease":                         "5.14.0-570.12.1.el9_6.aarch64\n",
		"/lib/modules/5.14.0-570.12.1.el9_6.aarch64/vmlinuz": "k",
		"/lib/modules/5.14.0-611.5.1.el9_7.aarch64/vmlinuz":  "k",
	})
	f := runReboot(h)[0]
	if f.Status != check.Warn || !strings.Contains(f.Summary, "5.14.0-611") {
		t.Fatalf("an installed newer kernel must mean a reboot is pending: %+v", f)
	}
}

func TestKernelFlavoursAreNotCompared(t *testing.T) {
	h := fixture(t, map[string]string{
		"/etc/os-release":                       "ID=ubuntu\nID_LIKE=debian\n",
		"/proc/sys/kernel/osrelease":            "6.8.0-88-generic\n",
		"/lib/modules/6.8.0-88-generic/vmlinuz": "k",
		"/lib/modules/6.8.0-1021-aws/vmlinuz":   "k",
	})
	if f := runReboot(h)[0]; f.Status != check.Pass {
		t.Fatalf("an -aws kernel beside a -generic one is not a pending reboot: %+v", f)
	}
}

func TestPackageInstallIsNotABrokenSystem(t *testing.T) {
	h := fixture(t, map[string]string{
		"/var/lib/dpkg/status": "Package: libc6\nStatus: install ok half-configured\n",
		"/proc/4242/comm":      "dpkg\n",
	})
	if f := runDpkgBroken(h)[0]; f.Status != check.Unknown {
		t.Fatalf("mid-install must be inconclusive, not a HIGH alert: %+v", f)
	}
}

func TestNodeAdvice(t *testing.T) {
	h := fixture(t, map[string]string{"/var/lib/rancher/k3s/server/token": "x", "/proc/meminfo": "MemTotal: 2000000 kB\nSwapTotal: 0 kB\n"})
	if f := runSwap(h)[0]; f.Status != check.Skipped {
		t.Fatalf("no swap advice on a Kubernetes node: %+v", f)
	}
	if _, ok := riskyPorts[10250]; ok {
		t.Fatal("the kubelet port is authenticated by default and must not be reported as an exposed database")
	}
}

func TestSudoRuleForMissingUser(t *testing.T) {
	h := fixture(t, map[string]string{"/etc/passwd": "root:x:0:0::/root:/bin/bash\n", "/etc/sudoers": "root ALL=(ALL) ALL\n",
		"/etc/sudoers.d/90-cloud-init-users": "rocky ALL=(ALL) NOPASSWD:ALL\n"})
	if f := runSudo(h)[0]; f.Status != check.Pass {
		t.Fatalf("a rule for an account that doesn't exist grants nothing: %+v", f)
	}
}

func TestRebootSeenFromInsideTheSandbox(t *testing.T) {
	// the service runs with ProtectKernelModules=yes: /lib/modules is hidden, /boot is not
	h := fixture(t, map[string]string{
		"/etc/os-release":                             "ID=rocky\nID_LIKE=\"rhel centos fedora\"\n",
		"/proc/sys/kernel/osrelease":                  "5.14.0-741.22.1.el9_9.aarch64\n",
		"/boot/vmlinuz-5.14.0-741.22.1.el9_9.aarch64": "k",
		"/boot/vmlinuz-5.14.0-741.38.1.el9_9.aarch64": "k",
		"/boot/vmlinuz-0-rescue-abc":                  "k",
	})
	if f := runReboot(h)[0]; f.Status != check.Warn || !strings.Contains(f.Summary, "741.38.1") {
		t.Fatalf("the watcher must see a newer kernel through /boot: %+v", f)
	}
}

func TestUbuntuShutdownHelperIsNotAnInstall(t *testing.T) {
	h := fixture(t, map[string]string{
		"/proc/812/comm":    "unattended-upgr\n",
		"/proc/812/cmdline": "/usr/bin/python3\x00/usr/share/unattended-upgrades/unattended-upgrade-shutdown\x00--wait-for-signal\x00",
	})
	if packageManagerBusy(h) {
		t.Fatal("Ubuntu's always-running shutdown helper must not count as an install")
	}
	h = fixture(t, map[string]string{"/proc/900/comm": "unattended-upgr\n", "/proc/900/cmdline": "/usr/bin/python3\x00/usr/bin/unattended-upgrade\x00"})
	if !packageManagerBusy(h) {
		t.Fatal("a real unattended-upgrade run is an install")
	}
}
