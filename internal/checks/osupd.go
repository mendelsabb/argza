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
	for _, flag := range []string{"/run/reboot-required", "/var/run/reboot-required"} {
		st, err := h.Stat(flag)
		if err != nil {
			continue
		}
		pk, _ := h.Lines("/run/reboot-required.pkgs")
		f := rebootFinding("updates are installed but only take effect after a reboot", st.ModTime(), uniq(pk), true)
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
			f := rebootFinding("a newer kernel ("+newest+") is installed but the server still runs "+cur,
				kernelTime(h, newest), nil, false)
			f.Evidence["running_kernel"], f.Evidence["installed_kernel"] = cur, newest
			return []check.Finding{f}
		}
	}
	if !found {
		var since time.Time
		for n := range kernels {
			if t := kernelTime(h, n); t.After(since) {
				since = t
			}
		}
		f := rebootFinding("the running kernel is no longer installed: a newer one is waiting for a reboot", since, nil, false)
		f.Evidence["running_kernel"] = cur
		return []check.Finding{f}
	}
	return []check.Finding{updReboot.Ok("no reboot pending")}
}

// rebootWait is how long a pending reboot can wait before it is worth more than a note. Patch day
// always leaves one; a week is enough to pick a quiet moment.
const rebootWait = 7 * 24 * time.Hour

// rebootFinding is the one wording for every "reboot pending" case. It is careful on purpose: a reboot is
// never the first thing to try on a sick server, but a patched kernel or library on disk protects nothing
// until the old one stops running. Low while it is fresh, Medium once it has waited more than a week.
func rebootFinding(summary string, since time.Time, pkgs []string, debian bool) check.Finding {
	f := updReboot.Base(check.Warn, check.Low)
	f.Summary = summary
	f.Evidence = map[string]string{}
	if len(pkgs) > 0 {
		f.Evidence["packages"] = strings.Join(pkgs, " ")
	}
	if !since.IsZero() {
		days := int(Now().Sub(since).Hours() / 24)
		f.Evidence["waiting_since"] = since.Format("2006-01-02")
		if Now().Sub(since) > rebootWait {
			f.Severity = check.Medium
			f.Summary += fmt.Sprintf(" (waiting %d days)", days)
		}
	}
	f.Why = "This is not a 'turn it off and on again' reboot. The updates are on disk, but the old kernel or library " +
		"is still the one running, so its security fixes don't protect you yet. Pick the moment yourself: " +
		"a planned reboot at a quiet time beats a surprise one."
	look := []string{"cat /run/reboot-required.pkgs   # what is waiting for the reboot",
		"# services that only need a restart, no reboot: sudo needrestart -r l (if installed)"}
	if !debian {
		look = []string{"sudo dnf needs-restarting -r   # what is waiting for the reboot"}
	}
	f.Fix = &check.Fix{
		// The reboot itself is a note, never a runnable step: argza's fix menu must not restart the server.
		Commands: append(look, "# when you're ready, at a quiet time: sudo systemctl reboot"),
		Verify:   "uname -r   # the new kernel, and: systemctl --failed",
		Warning: "Make sure your important services are enabled (systemctl is-enabled <name>) so " +
			"they come back, and that you have a second way in (your cloud console) if SSH doesn't. Behind a load " +
			"balancer, take the server out first. Can't reboot often? Ubuntu Livepatch or kpatch patch the " +
			"kernel live, and needrestart restarts only what uses old libraries.",
	}
	return f
}

// kernelTime is when a kernel image was installed, or zero if it can't be seen.
func kernelTime(h *host.Host, release string) time.Time {
	for _, p := range []string{"/boot/vmlinuz-" + release, "/lib/modules/" + release + "/vmlinuz"} {
		if st, err := h.Stat(p); err == nil {
			return st.ModTime()
		}
	}
	return time.Time{}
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
