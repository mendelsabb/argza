package checks

import (
	"fmt"
	"io/fs"
	"sort"
	"strings"

	"github.com/mendelsabb/argza/internal/check"
	"github.com/mendelsabb/argza/internal/host"
)

var sysRO = check.Check{ID: "SYS-0001", Title: "A disk was remounted read-only", Category: "ops", Judgment: true}
var dnsConf = check.Check{ID: "DNS-0001", Title: "DNS configuration is broken", Category: "ops"}
var usrRoot = check.Check{ID: "USR-0001", Title: "Extra accounts with root powers (UID 0)", Category: "security", Judgment: true}
var dockGroup = check.Check{ID: "DOCK-0002", Title: "Users in the docker group are effectively root", Category: "security"}
var fsWorld = check.Check{ID: "FS-0001", Title: "World-writable folders in web or app directories", Category: "security"}
var logSize = check.Check{ID: "LOG-0001", Title: "Logs are taking a lot of disk", Category: "ops"}

func init() {
	sysRO.Run, dnsConf.Run, usrRoot.Run = runReadOnly, runDNS, runUID0
	dockGroup.Run, fsWorld.Run, logSize.Run = runDockerGroup, runWorldWritable, runLogSize
	for _, c := range []check.Check{sysRO, dnsConf, usrRoot, dockGroup, fsWorld, logSize} {
		check.Register(c)
	}
}

// runReadOnly reads PID 1's mount table, not its own: the argza service runs with ProtectSystem=strict,
// so in its own mount namespace / looks read-only on purpose. Only the host's view tells the truth.
func runReadOnly(h *host.Host) []check.Finding {
	lines, err := h.Lines("/proc/1/mountinfo")
	if err != nil {
		return []check.Finding{sysRO.Unknown("cannot read the host's mount table (/proc/1/mountinfo)")}
	}
	var ro []string
	for _, l := range lines {
		// id parent major:minor root mountpoint options [optional...] - fstype source superoptions
		pre, post, ok := strings.Cut(l, " - ")
		f, g := strings.Fields(pre), strings.Fields(post)
		if !ok || len(f) < 6 || len(g) < 1 || !realFS[g[0]] {
			continue
		}
		dir := strings.ReplaceAll(f[4], `\040`, " ")
		important := dir == "/" || strings.HasPrefix(dir, "/var") || strings.HasPrefix(dir, "/home") ||
			strings.HasPrefix(dir, "/srv") || strings.HasPrefix(dir, "/data")
		if !important {
			continue
		}
		for _, o := range strings.Split(f[5], ",") {
			if o == "ro" {
				ro = append(ro, dir)
			}
		}
	}
	if len(ro) == 0 {
		return []check.Finding{sysRO.Ok("system and data filesystems are writable")}
	}
	f := sysRO.Base(check.Fail, check.Critical)
	f.Why = "Linux remounts a filesystem read-only when the disk reports errors, to stop further damage. " +
		"Databases and apps can no longer write, and the disk itself may be failing."
	f.Fix = &check.Fix{Commands: []string{
		"sudo journalctl -k -b | grep -Ei 'I/O error|EXT4-fs error|XFS|remount' | tail -20",
		"# take a snapshot or backup NOW, then run fsck from your provider's rescue mode and contact the provider",
	}, Warning: "Don't just remount it read-write: if the disk is failing that can destroy what's left."}
	return check.Split(f, uniq(ro), func(d string) string { return d + " is read-only" })
}
func runDNS(h *host.Host) []check.Finding {
	st, err := h.Stat("/etc/resolv.conf")
	if err != nil {
		f := dnsConf.Base(check.Fail, check.High)
		f.Summary = "/etc/resolv.conf is missing"
		f.Why = "Without DNS the server can't resolve any name: updates, certificate renewals, APIs and email all fail."
		f.Fix = &check.Fix{Investigate: true, Commands: []string{
			"# /etc/resolv.conf is gone, so nothing can look up names.",
			"ls -l /etc/resolv.conf   # confirm it's missing",
			"# on systemd-resolved systems, restart it to regenerate the file:",
			"sudo systemctl restart systemd-resolved",
			"# or set one by hand:  echo 'nameserver 1.1.1.1' | sudo tee /etc/resolv.conf",
			"# then re-run 'sudo argza scan' to confirm",
		}}
		return []check.Finding{f}
	}
	lines, err := h.SystemLines("/etc/resolv.conf")
	if err != nil {
		if st.Mode()&fs.ModeSymlink != 0 && !h.TargetExists("/etc/resolv.conf") {
			f := dnsConf.Base(check.Fail, check.High)
			f.Summary = "/etc/resolv.conf is a symlink to a file that doesn't exist"
			f.Why = "Without DNS the server can't resolve any name: updates, certificate renewals, APIs and email all fail."
			f.Fix = &check.Fix{Investigate: true, Commands: []string{
				"# /etc/resolv.conf points at a file that isn't there, so names can't resolve.",
				"ls -l /etc/resolv.conf   # see where it points",
				"# if it points into /run/systemd/resolve/, restart systemd-resolved to recreate the target:",
				"sudo systemctl restart systemd-resolved",
				"# then re-run 'sudo argza scan' to confirm",
			}, Verify: "getent hosts deb.debian.org"}
			return []check.Finding{f}
		}
		return []check.Finding{dnsConf.Unknown("cannot read /etc/resolv.conf")}
	}
	for _, l := range lines {
		if strings.HasPrefix(strings.TrimSpace(l), "nameserver") {
			return []check.Finding{dnsConf.Ok("a nameserver is configured")}
		}
	}
	f := dnsConf.Base(check.Fail, check.High)
	f.Summary = "/etc/resolv.conf has no nameserver line"
	f.Why = "Without DNS the server can't resolve any name: updates, certificate renewals, APIs and email all fail."
	f.Fix = &check.Fix{Investigate: true, Commands: []string{
		"# /etc/resolv.conf has no 'nameserver' line, so names can't resolve.",
		"# set a DNS server. On systemd-resolved systems:",
		"#   printf '[Resolve]\\nDNS=1.1.1.1\\n' | sudo tee /etc/systemd/resolved.conf.d/dns.conf",
		"#   sudo systemctl restart systemd-resolved",
		"# or add a line 'nameserver 1.1.1.1' to /etc/resolv.conf (or your network config).",
		"# then re-run 'sudo argza scan' to confirm",
	}, Verify: "getent hosts deb.debian.org"}
	return []check.Finding{f}
}

func runUID0(h *host.Host) []check.Finding {
	lines, err := h.Lines("/etc/passwd")
	if err != nil {
		return []check.Finding{usrRoot.Unknown("cannot read /etc/passwd")}
	}
	var extra []string
	for _, l := range lines {
		f := strings.Split(l, ":")
		if len(f) >= 4 && f[2] == "0" && f[0] != "root" {
			extra = append(extra, f[0])
		}
	}
	if len(extra) == 0 {
		return []check.Finding{usrRoot.Ok("only root has UID 0")}
	}
	f := usrRoot.Base(check.Fail, check.Critical)
	f.Why = "Every Linux account has a number (its UID); UID 0 is root, the all-powerful administrator. A second " +
		"account with UID 0 is root under another name. Attackers add one to keep access after a break-in."
	f.Fix = &check.Fix{Commands: []string{
		"awk -F: '$3==0 {print $1}' /etc/passwd   # every account with UID 0 — should be only 'root'",
		"# an account you created that should NOT be root: sudo usermod -u 1001 NAME   (NAME from the line above; pick an unused id: getent passwd | cut -d: -f3 | sort -n | tail -1 shows the highest in use), then fix its files: sudo find / -xdev -user NAME -exec chown NAME {} +",
		"# an account you did NOT create: treat the server as compromised — see 'argza explain USR-0001' for the steps",
	}}
	return check.Split(f, extra, func(u string) string { return "account " + u + " has UID 0 (root)" })
}

func runDockerGroup(h *host.Host) []check.Finding {
	if !h.Exists("/usr/bin/dockerd") && !h.Exists("/usr/sbin/dockerd") {
		return []check.Finding{dockGroup.Skip("Docker is not installed")}
	}
	lines, err := h.Lines("/etc/group")
	if err != nil {
		return []check.Finding{dockGroup.Unknown("cannot read /etc/group")}
	}
	for _, l := range lines {
		f := strings.Split(l, ":")
		if len(f) == 4 && f[0] == "docker" && strings.TrimSpace(f[3]) != "" {
			users := strings.Split(f[3], ",")
			x := dockGroup.Base(check.Warn, check.Low)
			x.Why = "Anyone who can talk to Docker can start a container that mounts / and become root. That's fine for " +
				"you, but every account or app in this group is a root account if it's compromised."
			x.Fix = &check.Fix{Investigate: true, Commands: []string{"sudo gpasswd -d <user> docker   # for accounts that don't need it",
				"# or use rootless Docker / Podman"}}
			return check.FillFixSubject(
				check.Split(x, users, func(u string) string { return u + " is in the docker group (root-equivalent)" }),
				"<user>")
		}
	}
	return []check.Finding{dockGroup.Ok("no users in the docker group")}
}

func runWorldWritable(h *host.Host) []check.Finding {
	var hits []string
	wr := h.WalkReport([]string{"/var/www", "/srv", "/opt", "/app"}, 5, 50000,
		func(name string) bool { return skipDirs[name] },
		func(p string, e fs.DirEntry) {
			if !e.IsDir() {
				return
			}
			if st, err := h.Stat(p); err == nil && st.Mode().Perm()&0o002 != 0 && st.Mode()&fs.ModeSticky == 0 {
				hits = append(hits, p)
			}
		})
	complete := wr.Complete
	if len(hits) == 0 {
		if b := blindSpot(fsWorld, "no world-writable folder found in the part scanned", wr.Denied, complete); b != nil {
			return []check.Finding{*b}
		}
		return []check.Finding{fsWorld.Ok("no world-writable folders in web or app directories")}
	}
	sort.Strings(hits)
	f := fsWorld.Base(check.Fail, check.Medium)
	f.Why = "chmod 777 \"fixes\" a permission error by letting every user and every compromised service write there. " +
		"In a web root that means an attacker can drop a web shell and run code as your web server."
	f.Fix = &check.Fix{Commands: []string{"sudo chmod 750 <folder>",
		"# then give the folder to the one user that needs to write it: sudo chown -R <app-user>:<group> <folder>"},
		Verify: "stat -c '%a %U %n' <folder>   # expect 750 or 755", Undo: "sudo chmod 777 <folder>"}
	return withBlindSpots(fsWorld, check.FillFix(check.Split(f, hits, func(p string) string { return p + " is writable by every user" }), "<folder>"), wr.Denied, complete)
}
func runLogSize(h *host.Host) []check.Finding {
	var total int64
	var big []string
	wr := h.WalkReport([]string{"/var/log"}, 4, 100000, nil, func(p string, e fs.DirEntry) {
		if info, err := e.Info(); err == nil && info.Mode().IsRegular() {
			total += info.Size()
			if info.Size() > 1<<30 {
				big = append(big, p)
			}
		}
	})
	const gb = 1 << 30
	if total < 2*gb && len(big) == 0 {
		msg := fmt.Sprintf("/var/log uses %.1f GB", float64(total)/gb)
		if len(wr.Denied) > 0 {
			msg += fmt.Sprintf(" (at least: %d folder(s) not readable here)", len(wr.Denied))
		}
		return []check.Finding{logSize.Ok(msg)}
	}
	f := logSize.Base(check.Warn, check.Medium)
	f.Summary = fmt.Sprintf("/var/log uses %.1f GB", float64(total)/gb)
	if len(big) > 0 {
		f.Summary += fmt.Sprintf("; %d file(s) over 1 GB", len(big))
		f.UntrustedHostText = big
	}
	f.Evidence = map[string]string{"var_log_gb": fmt.Sprintf("%.1f", float64(total)/gb)}
	f.Why = "Logs that never shrink end in a full disk. The usual suspects are the systemd journal with no size cap, " +
		"an app writing its own log file, and logrotate not running."
	f.Fix = &check.Fix{Commands: []string{
		"sudo du -xah /var/log 2>/dev/null | sort -rh | head -15   # biggest log folders and files",
		`printf '[Journal]\nSystemMaxUse=500M\n' | sudo tee /etc/systemd/journald.conf.d/size.conf && sudo systemctl restart systemd-journald`,
		"sudo journalctl --vacuum-size=500M",
	}, Verify: "journalctl --disk-usage", Undo: "sudo rm /etc/systemd/journald.conf.d/size.conf && sudo systemctl restart systemd-journald"}
	return []check.Finding{f}
}
