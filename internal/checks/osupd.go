package checks

import (
	"fmt"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/mendelsabb/argza/internal/check"
	"github.com/mendelsabb/argza/internal/host"
)

var osEOL = check.Check{ID: "OS-0001", Title: "Operating system no longer gets security updates", Category: "security", Judgment: true}
var updAuto = check.Check{ID: "UPD-0001", Title: "Automatic security updates are off", Category: "security"}
var updReboot = check.Check{ID: "UPD-0002", Title: "Reboot needed to apply installed updates", Category: "security"}

// Now is overridable in tests.
var Now = time.Now

func init() {
	osEOL.Run = runEOL
	updAuto.Run = runAutoUpdates
	updReboot.Run = runReboot
	check.Register(osEOL)
	check.Register(updAuto)
	check.Register(updReboot)
}

func cycleFor(o host.OSRelease) string {
	v := o.VersionID
	switch o.ID {
	case "debian", "rocky", "almalinux", "centos", "rhel":
		v, _, _ = strings.Cut(v, ".")
	case "alpine":
		parts := strings.Split(v, ".")
		if len(parts) >= 2 {
			v = parts[0] + "." + parts[1]
		}
	}
	return v
}

func runEOL(h *host.Host) []check.Finding {
	o := h.OS
	if o.ID == "" {
		return []check.Finding{osEOL.Unknown("no /etc/os-release")}
	}
	cyc := cycleFor(o)
	for _, r := range eolTable {
		if r.OS != o.ID || r.Cycle != cyc {
			continue
		}
		end, err := time.Parse("2006-01-02", r.EOL)
		if err != nil {
			break
		}
		days := int(end.Sub(Now()).Hours() / 24)
		name := o.Pretty
		if name == "" {
			name = o.ID + " " + o.VersionID
		}
		switch {
		case days < 0:
			f := osEOL.Base(check.Fail, check.High)
			f.Summary = fmt.Sprintf("%s stopped getting security updates on %s", name, r.EOL)
			f.Why = "New vulnerabilities in the kernel, OpenSSL, sudo and everything else will never be fixed on this " +
				"system. Bots scan for exactly these versions."
			f.Fix = eolFix(o)
			f.Evidence = map[string]string{"os": o.ID, "version": cyc, "eol": r.EOL}
			f.References = []string{"https://endoflife.date/"}
			return []check.Finding{f}
		case days < 180:
			f := osEOL.Base(check.Warn, check.Medium)
			f.Summary = fmt.Sprintf("%s stops getting security updates on %s (%d days)", name, r.EOL, days)
			f.Why = "Plan the upgrade now: upgrades done under pressure are the ones that break."
			f.Fix = eolFix(o)
			f.Evidence = map[string]string{"os": o.ID, "version": cyc, "eol": r.EOL}
			return []check.Finding{f}
		default:
			return []check.Finding{osEOL.Ok(fmt.Sprintf("%s is supported until %s", name, r.EOL))}
		}
	}
	return []check.Finding{osEOL.Unknown(fmt.Sprintf("no end-of-life data for %s %s", o.ID, cyc))}
}

func eolFix(o host.OSRelease) *check.Fix {
	switch o.ID {
	case "ubuntu":
		return &check.Fix{Commands: []string{
			"sudo apt update && sudo apt full-upgrade",
			"sudo do-release-upgrade   # or enable Ubuntu Pro (ESM) to extend security updates: sudo pro attach",
		}, Warning: "Take a snapshot first. A release upgrade over SSH should run inside tmux or screen."}
	case "debian":
		return &check.Fix{Commands: []string{"# follow the release notes for the next Debian version: https://www.debian.org/releases/"},
			Warning: "Take a snapshot first."}
	case "centos":
		return &check.Fix{Commands: []string{"# migrate to AlmaLinux or Rocky Linux (both offer migration scripts), or rebuild on a supported OS"},
			Warning: "Take a snapshot first."}
	}
	return &check.Fix{Commands: []string{"# upgrade to a supported release of your distribution, or rebuild on one"},
		Warning: "Take a snapshot first."}
}

func runAutoUpdates(h *host.Host) []check.Finding {
	switch h.OS.Family() {
	case "debian":
		enabled := false
		for _, p := range h.Glob("/etc/apt/apt.conf.d/*") {
			lines, _ := h.Lines(p)
			for _, l := range lines {
				l = strings.TrimSpace(l)
				if strings.HasPrefix(l, "APT::Periodic::Unattended-Upgrade") {
					enabled = strings.Contains(l, `"1"`) || strings.Contains(l, `"always"`)
				}
			}
		}
		installed := h.Exists("/usr/bin/unattended-upgrade")
		if st, err := h.Stat("/etc/systemd/system/apt-daily-upgrade.timer"); err == nil && st.Mode()&fs.ModeSymlink != 0 {
			if dst, _ := os.Readlink(h.Root + "/etc/systemd/system/apt-daily-upgrade.timer"); dst == "/dev/null" {
				enabled = false // timer masked: upgrades never run
			}
		}
		if enabled && installed {
			return []check.Finding{updAuto.Ok("unattended-upgrades is installed and enabled")}
		}
		f := updAuto.Base(check.Fail, check.High)
		f.Summary = "security updates are not installed automatically"
		if !installed {
			f.Summary = "unattended-upgrades is not installed"
		}
		f.Why = "Most break-ins use bugs that were already fixed. Without automatic security updates, the fix sits " +
			"in the repository while the server stays vulnerable."
		f.Fix = &check.Fix{Commands: []string{
			"sudo apt install unattended-upgrades",
			"sudo dpkg-reconfigure -plow unattended-upgrades",
		}, Verify: "sudo unattended-upgrade --dry-run --debug 2>&1 | tail -5"}
		return []check.Finding{f}
	case "rhel":
		if h.Exists("/etc/systemd/system/timers.target.wants/dnf-automatic-install.timer") {
			return []check.Finding{updAuto.Ok("dnf-automatic-install.timer is enabled")}
		}
		for _, t := range []string{"dnf-automatic.timer", "dnf5-automatic.timer"} {
			if h.Exists("/etc/systemd/system/timers.target.wants/"+t) && dnfApplies(h) {
				return []check.Finding{updAuto.Ok(t + " is enabled and applies updates")}
			}
		}
		f := updAuto.Base(check.Fail, check.High)
		f.Summary = "dnf-automatic is not enabled"
		f.Why = "Most break-ins use bugs that were already fixed. Without automatic security updates, the fix sits " +
			"in the repository while the server stays vulnerable."
		f.Fix = &check.Fix{Commands: []string{
			"sudo dnf install dnf-automatic",
			"sudo sed -i 's/^apply_updates.*/apply_updates = yes/' /etc/dnf/automatic.conf",
			"sudo systemctl enable --now dnf-automatic.timer",
		}, Verify: "systemctl list-timers dnf-automatic.timer"}
		return []check.Finding{f}
	case "alpine":
		return []check.Finding{updAuto.Skip("Alpine has no standard auto-update service; schedule `apk upgrade` yourself")}
	}
	return []check.Finding{updAuto.Unknown("unknown distribution")}
}

func runReboot(h *host.Host) []check.Finding {
	if h.Exists("/var/run/reboot-required") || h.Exists("/run/reboot-required") {
		f := updReboot.Base(check.Warn, check.Medium)
		f.Summary = "updates are installed but only take effect after a reboot"
		pk, _ := h.Lines("/run/reboot-required.pkgs")
		if len(pk) > 0 {
			f.Evidence = map[string]string{"packages": strings.Join(uniq(pk), " ")}
		}
		f.Why = "Kernel and core library fixes only protect you after a reboot. Automatic updates install them but don't reboot by default."
		f.Fix = &check.Fix{Commands: []string{"sudo reboot   # at a quiet time"},
			Verify:  "test ! -f /run/reboot-required && echo ok",
			Warning: `Or let unattended-upgrades do it: set Unattended-Upgrade::Automatic-Reboot "true" and a -Time.`}
		return []check.Finding{f}
	}
	running, err := h.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return []check.Finding{updReboot.Unknown("cannot read the running kernel version")}
	}
	cur := strings.TrimSpace(string(running))
	// Installed kernels: /lib/modules, or /boot/vmlinuz-* (the watcher's sandbox, ProtectKernelModules,
	// hides /lib/modules; /boot stays readable). Only kernels with an image count, not leftover module dirs.
	kernels := map[string]bool{}
	if dirs, _ := h.ReadDir("/lib/modules"); len(dirs) > 0 {
		for _, d := range dirs {
			if n := d.Name(); n == cur || h.Exists("/lib/modules/"+n+"/vmlinuz") || h.Exists("/boot/vmlinuz-"+n) {
				kernels[n] = true
			}
		}
	}
	if ents, _ := h.ReadDir("/boot"); len(ents) > 0 {
		for _, e := range ents {
			if n, ok := strings.CutPrefix(e.Name(), "vmlinuz-"); ok && !strings.Contains(n, "rescue") {
				kernels[n] = true
			}
		}
	}
	if len(kernels) == 0 {
		return []check.Finding{updReboot.Skip("no installed kernels visible (container?)")}
	}
	found := kernels[cur]
	// Rocky, Alma, RHEL and Fedora keep the old kernel installed, so "running kernel removed" never happens
	// there: look for an installed kernel newer than the running one.
	if found && h.OS.Family() == "rhel" { // elsewhere flavours (-generic, -aws, Pi builds) don't compare
		newest := cur
		for n := range kernels {
			if n != cur && newerKernel(n, newest) {
				newest = n
			}
		}
		if newest != cur {
			f := updReboot.Base(check.Warn, check.Medium)
			f.Summary = "a newer kernel (" + newest + ") is installed but the server still runs " + cur
			f.Evidence = map[string]string{"running_kernel": cur, "installed_kernel": newest}
			f.Why = "Kernel fixes only protect you after a reboot."
			f.Fix = &check.Fix{Commands: []string{"sudo reboot   # at a quiet time"}, Verify: "uname -r"}
			return []check.Finding{f}
		}
	}
	if !found {
		f := updReboot.Base(check.Warn, check.Medium)
		f.Summary = "the running kernel is no longer installed: a newer one is waiting for a reboot"
		f.Evidence = map[string]string{"running_kernel": cur}
		f.Why = "Kernel fixes only protect you after a reboot."
		f.Fix = &check.Fix{Commands: []string{"sudo reboot   # at a quiet time"}, Verify: "uname -r"}
		return []check.Finding{f}
	}
	return []check.Finding{updReboot.Ok("no reboot pending")}
}

// dnfApplies reports whether dnf-automatic installs updates (apply_updates = yes) instead of only downloading.
func dnfApplies(h *host.Host) bool {
	for _, p := range []string{"/etc/dnf/automatic.conf", "/etc/dnf/dnf5-plugins/automatic.conf"} {
		lines, _ := h.Lines(p)
		for _, l := range lines {
			k, v, ok := strings.Cut(l, "=")
			if ok && strings.TrimSpace(k) == "apply_updates" {
				v = strings.ToLower(strings.TrimSpace(v))
				return v == "yes" || v == "true" || v == "1"
			}
		}
	}
	return false
}

func uniq(xs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range xs {
		x = strings.TrimSpace(x)
		if x != "" && !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}

// newerKernel compares kernel release strings the way package managers do: digit runs as numbers, other
// runs as text ("5.14.0-611.5.1.el9_7" > "5.14.0-570.12.1.el9_6"; "6.8.0-90-generic" > "6.8.0-88-generic").
func newerKernel(a, b string) bool {
	split := func(s string) []string {
		var out []string
		cur := ""
		digit := false
		for _, r := range s {
			d := r >= '0' && r <= '9'
			alnum := d || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
			if !alnum {
				if cur != "" {
					out = append(out, cur)
				}
				cur = ""
				continue
			}
			if cur != "" && d != digit {
				out = append(out, cur)
				cur = ""
			}
			cur += string(r)
			digit = d
		}
		if cur != "" {
			out = append(out, cur)
		}
		return out
	}
	x, y := split(a), split(b)
	for i := 0; i < len(x) && i < len(y); i++ {
		if x[i] == y[i] {
			continue
		}
		xd, yd := x[i][0] >= '0' && x[i][0] <= '9', y[i][0] >= '0' && y[i][0] <= '9'
		if xd && yd {
			xs, ys := strings.TrimLeft(x[i], "0"), strings.TrimLeft(y[i], "0")
			if len(xs) != len(ys) {
				return len(xs) > len(ys)
			}
			return xs > ys
		}
		if xd != yd {
			return xd // a number beats text
		}
		return x[i] > y[i]
	}
	return len(x) > len(y)
}
