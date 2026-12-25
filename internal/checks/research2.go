package checks

import (
	"bytes"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mendelsabb/argza/internal/check"
	"github.com/mendelsabb/argza/internal/host"
)

// Checks added from a second round of research into real incidents and user reports.

var netDockerBypass = check.Check{ID: "NET-0005", Title: "Container ports bypass your firewall", Category: "security"}
var iocPersist = check.Check{ID: "IOC-0003", Title: "Signs of hidden persistence (preload, services run from temp)", Category: "security", Judgment: true}
var updBroken = check.Check{ID: "UPD-0003", Title: "Package system is half-broken (updates can't install)", Category: "security"}
var diskBoot = check.Check{ID: "DISK-0005", Title: "/boot is too small for the next kernel update", Category: "ops"}
var diskRAID = check.Check{ID: "DISK-0006", Title: "A RAID array is degraded", Category: "ops", Judgment: true}
var sysFSErr = check.Check{ID: "SYS-0002", Title: "The filesystem recorded disk errors", Category: "ops", Judgment: true}

func init() {
	netDockerBypass.Run, iocPersist.Run, updBroken.Run = runDockerBypass, runPersist, runDpkgBroken
	diskBoot.Run, diskRAID.Run, sysFSErr.Run = runBoot, runRAID, runFSErrors
	for _, c := range []check.Check{netDockerBypass, iocPersist, updBroken, diskBoot, diskRAID, sysFSErr} {
		check.Register(c)
	}
}

// --- NET-0005: Docker publishes ports with its own iptables rules, ahead of ufw/firewalld ---

func firewallName(h *host.Host) string {
	if b, err := h.ReadFile("/etc/ufw/ufw.conf"); err == nil && bytes.Contains(b, []byte("\nENABLED=yes")) ||
		err == nil && bytes.HasPrefix(b, []byte("ENABLED=yes")) {
		return "ufw"
	}
	if h.Exists("/etc/systemd/system/multi-user.target.wants/firewalld.service") {
		return "firewalld"
	}
	return ""
}

func runDockerBypass(h *host.Host) []check.Finding {
	if !dockerInstalled(h) {
		return []check.Finding{netDockerBypass.Skip("Docker is not installed")}
	}
	fw := firewallName(h)
	if fw == "" {
		return []check.Finding{netDockerBypass.Skip("no ufw/firewalld to bypass (see FW-0001)")}
	}
	ents, err := h.ReadDir("/proc")
	if err != nil {
		return []check.Finding{netDockerBypass.Unknown("cannot list /proc")}
	}
	type pub struct{ port, cport, cip string }
	var pubs []pub
	seen := map[string]bool{}
	for _, e := range ents {
		pid := e.Name()
		if pid[0] < '0' || pid[0] > '9' {
			continue
		}
		cl, err := h.ReadFile("/proc/" + pid + "/cmdline")
		if err != nil || !bytes.Contains(cl, []byte("docker-proxy")) {
			continue
		}
		args := strings.Split(string(bytes.TrimRight(cl, "\x00")), "\x00")
		get := func(k string) string {
			for i := 0; i+1 < len(args); i++ {
				if args[i] == k {
					return args[i+1]
				}
			}
			return ""
		}
		ip, port := get("-host-ip"), get("-host-port")
		if port == "" || (ip != "0.0.0.0" && ip != "::" && ip != "") || seen[port] {
			continue
		}
		seen[port] = true
		pubs = append(pubs, pub{port, get("-container-port"), get("-container-ip")})
	}
	if len(pubs) == 0 {
		return []check.Finding{netDockerBypass.Ok("no container port is published to all addresses")}
	}
	sort.Slice(pubs, func(i, j int) bool { return pubs[i].port < pubs[j].port })
	var out []check.Finding
	for _, p := range pubs {
		n, _ := strconv.Atoi(p.port)
		if _, db := riskyPorts[n]; db {
			continue // NET-0001 already reports databases on the network, with the Docker note
		}
		f := netDockerBypass.Base(check.Fail, check.High)
		f.Confidence = "medium"
		if n == 80 || n == 443 {
			f.Status, f.Severity = check.Warn, check.Low // a public website is usually the point
		}
		f.Subject = "port " + p.port
		f.Summary = fmt.Sprintf("container port %s is reachable from the internet on port %s, even though %s is on", p.cport, p.port, fw)
		f.Evidence = map[string]string{"host_port": p.port, "container_port": p.cport, "firewall": fw}
		f.Why = fmt.Sprintf("Docker adds its own firewall rules before %s's, so `%s deny` doesn't block published "+
			"ports. Many databases and admin panels were exposed this way while the firewall said 'active'.", fw, fw)
		f.Fix = &check.Fix{Commands: []string{
			fmt.Sprintf(`# in docker-compose.yml, publish to this machine only: "127.0.0.1:%s:%s" instead of "%s:%s"`, p.port, p.cport, p.port, p.cport),
			"docker compose up -d   # re-create the container with the new binding",
		}, Verify: "sudo ss -ltnp | grep " + p.port + "   # should show 127.0.0.1:" + p.port,
			Warning: "If a reverse proxy on this server serves it, 127.0.0.1 is all it needs. If other servers must reach it, allow only their IPs in the DOCKER-USER chain."}
		f.References = []string{"https://docs.docker.com/engine/network/packet-filtering-firewalls/"}
		out = append(out, f)
	}
	if len(out) == 0 {
		return []check.Finding{netDockerBypass.Ok("published container ports are reported by NET-0001")}
	}
	return out
}

// --- IOC-0003: ways malware keeps itself alive (perfctl and friends) ---

var tmpExec = []string{"/tmp/", "/var/tmp/", "/dev/shm/"}

func runPersist(h *host.Host) []check.Finding {
	var hits []string
	if b, err := h.ReadFile("/etc/ld.so.preload"); err == nil && len(bytes.TrimSpace(b)) > 0 {
		lines := strings.Fields(string(b))
		hits = append(hits, "/etc/ld.so.preload loads "+strings.Join(lines, ", ")+" into every program")
	}
	// every place a unit or an override can live: a drop-in (foo.service.d/override.conf) replacing ExecStart
	// of a trusted service is quieter than a new service, and /run units vanish at reboot after doing their job
	var units []string
	for _, d := range []string{"/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system",
		"/usr/lib/systemd/system", "/lib/systemd/system", "/etc/systemd/user", "/usr/lib/systemd/user"} {
		for _, g := range []string{"/*.service", "/*/*.service", "/*.service.d/*.conf", "/*.socket", "/*.path"} {
			units = append(units, h.Glob(d+g)...)
		}
	}
	seenUnit := map[string]bool{}
	for _, p := range units {
		if fi, err := h.Stat(p); err == nil {
			if id, _ := host.ChangeStamp(fi); seenUnit[id] {
				continue // /lib is often a link to /usr/lib: read each file once
			} else {
				seenUnit[id] = true
			}
		}
		lines, err := h.Lines(p)
		if err != nil {
			continue
		}
		for _, l := range lines {
			l = strings.TrimSpace(l)
			if !strings.HasPrefix(l, "Exec") { // ExecStart(Pre|Post), ExecStop, ExecReload, ExecCondition
				continue
			}
			_, cmd, _ := strings.Cut(l, "=")
			bin := strings.TrimLeft(strings.Fields(cmd + " x")[0], "-@:+!")
			hidden := strings.Contains(bin, "/.")
			for _, t := range tmpExec {
				if strings.HasPrefix(bin, t) {
					hidden = true
				}
			}
			if hidden {
				name := filepath.Base(p)
				if strings.HasSuffix(filepath.Dir(p), ".d") { // a drop-in: name the service it changes
					name = filepath.Base(filepath.Dir(p)) + " (override " + filepath.Base(p) + ")"
					name = strings.Replace(name, ".service.d", ".service", 1)
				}
				hits = append(hits, fmt.Sprintf("service %s runs %s", name, bin))
			}
		}
	}
	if len(hits) == 0 {
		return []check.Finding{iocPersist.Ok("no preload hooks and no services run from temp or hidden folders")}
	}
	f := iocPersist.Base(check.Fail, check.Critical)
	f.Confidence = "medium"
	f.Why = "Real software almost never does this. Malware such as perfctl uses ld.so.preload to hide itself from " +
		"tools like ps and top, and services in temp or hidden folders to come back after every reboot."
	f.Fix = &check.Fix{Commands: []string{
		"cat /etc/ld.so.preload; ls -la /etc/systemd/system/*.service | head -50",
		"# if you didn't put it there: assume the server is compromised: snapshot it for evidence, rotate every password and key it held, and rebuild",
	}, Warning: "Removing the file alone doesn't clean a compromised server."}
	return check.Split(f, uniq(hits), func(s string) string { return s })
}

// --- UPD-0003: an interrupted apt/dpkg run stops every later update, including security ones ---

func runDpkgBroken(h *host.Host) []check.Finding {
	b, err := h.ReadFile("/var/lib/dpkg/status")
	if err != nil {
		return []check.Finding{updBroken.Skip("not a dpkg-based system")}
	}
	if packageManagerBusy(h) { // mid-install, half-configured packages are normal: decide when it's done
		return []check.Finding{updBroken.Unknown("a package install is running right now")}
	}
	var broken []string
	for _, stanza := range strings.Split(string(b), "\n\n") {
		var name, status string
		for _, l := range strings.Split(stanza, "\n") {
			if strings.HasPrefix(l, "Package: ") {
				name = l[9:]
			} else if strings.HasPrefix(l, "Status: ") {
				status = l[8:]
			}
		}
		for _, bad := range []string{"half-configured", "half-installed", "unpacked", "reinst-required"} {
			if name != "" && strings.Contains(status, bad) {
				broken = append(broken, name+" ("+bad+")")
			}
		}
	}
	interrupted := false
	if ents, err := h.ReadDir("/var/lib/dpkg/updates"); err == nil && len(ents) > 0 {
		interrupted = true
	}
	if len(broken) == 0 && !interrupted {
		return []check.Finding{updBroken.Ok("all packages are fully installed")}
	}
	f := updBroken.Base(check.Fail, check.High)
	f.Summary = "an apt/dpkg run was interrupted"
	if len(broken) > 0 {
		sort.Strings(broken)
		if len(broken) > 8 {
			broken = append(broken[:8], fmt.Sprintf("and %d more", len(broken)-8))
		}
		f.Summary = "packages left half-installed: " + strings.Join(broken, ", ")
	}
	f.Why = "Until this is repaired, apt refuses to install anything, and automatic security updates silently " +
		"stop. It usually comes from a reboot, a full disk or a closed SSH session in the middle of an upgrade."
	f.Fix = &check.Fix{Commands: []string{"sudo dpkg --configure -a", "sudo apt-get -f install"},
		Verify: "sudo apt-get check", Warning: "If /boot or / is full, free space first (DISK-0001, DISK-0005)."}
	return []check.Finding{f}
}

// --- DISK-0005: a small separate /boot fills up with old kernels; the next upgrade then fails half-way ---

func runBoot(h *host.Host) []check.Finding {
	ms, err := mounts(h)
	if err != nil {
		return []check.Finding{diskBoot.Unknown("cannot read the mount table")}
	}
	for _, m := range ms {
		if m.dir != "/boot" {
			continue
		}
		st, err := h.Statfs("/boot")
		if err != nil {
			return []check.Finding{diskBoot.Unknown("cannot measure /boot")}
		}
		var largest int64
		for _, p := range append(h.Glob("/boot/initrd.img-*"), h.Glob("/boot/initramfs-*")...) {
			if fi, err := h.Stat(p); err == nil && fi.Size() > largest {
				largest = fi.Size()
			}
		}
		need := uint64(2 * largest) // a new kernel plus its initrd, roughly
		if largest == 0 || st.Avail >= need {
			return []check.Finding{diskBoot.Ok(fmt.Sprintf("/boot has %s free", human(float64(st.Avail))))}
		}
		f := diskBoot.Base(check.Fail, check.High)
		f.Summary = fmt.Sprintf("/boot has %s free, but a new kernel needs about %s", human(float64(st.Avail)), human(float64(need)))
		f.Evidence = map[string]string{"free_bytes": fmt.Sprint(st.Avail), "largest_initrd": fmt.Sprint(largest)}
		f.Why = "Old kernels pile up in /boot. When the next security update can't write its new kernel, the " +
			"upgrade stops half-way and the package system is left broken (UPD-0003)."
		f.Fix = &check.Fix{Commands: []string{"sudo apt autoremove --purge   # removes old kernels you no longer boot"},
			Verify: "df -h /boot"}
		if h.OS.Family() == "rhel" {
			f.Fix = &check.Fix{Commands: []string{"sudo dnf remove --oldinstallonly --setopt installonly_limit=2 kernel"}, Verify: "df -h /boot"}
		}
		return []check.Finding{f}
	}
	return []check.Finding{diskBoot.Skip("/boot is not a separate filesystem")}
}

// --- DISK-0006: Linux software RAID keeps running on one disk and says nothing ---

func runRAID(h *host.Host) []check.Finding {
	b, err := h.ReadFile("/proc/mdstat")
	if err != nil || !bytes.Contains(b, []byte(" : active")) && !bytes.Contains(b, []byte(" : inactive")) {
		return []check.Finding{diskRAID.Skip("no software RAID")}
	}
	var bad []string
	lines := strings.Split(string(b), "\n")
	for i, l := range lines {
		name, rest, ok := strings.Cut(l, " : ")
		if !ok || !strings.HasPrefix(name, "md") {
			continue
		}
		state := ""
		if strings.Contains(rest, "(F)") {
			state = "a disk has failed"
		}
		if strings.HasPrefix(rest, "inactive") {
			state = "the array is inactive"
		}
		if i+1 < len(lines) {
			if s := lines[i+1]; strings.Contains(s, "_") && strings.Contains(s, "[") {
				if j := strings.LastIndex(s, "["); j >= 0 && strings.Contains(s[j:], "_") {
					state = "running without all its disks " + strings.TrimSpace(s[j:])
				}
			}
		}
		if state != "" {
			bad = append(bad, strings.TrimSpace(name)+": "+state)
		}
	}
	if len(bad) == 0 {
		return []check.Finding{diskRAID.Ok("all RAID arrays have all their disks")}
	}
	f := diskRAID.Base(check.Fail, check.Critical)
	f.Why = "A degraded array keeps working, so nobody notices, sometimes for months. One more disk failure " +
		"and the data is gone."
	f.Fix = &check.Fix{Commands: []string{"cat /proc/mdstat", "sudo mdadm --detail /dev/md*   # which disk failed",
		"# replace the disk, then: sudo mdadm --manage /dev/mdX --add /dev/sdY1"}}
	return check.Split(f, bad, func(s string) string { return s })
}

// --- SYS-0002: ext4 counts every error it hits, even when the disk's own health check says PASSED ---

func runFSErrors(h *host.Host) []check.Finding {
	devs := h.Glob("/sys/fs/ext4/*/errors_count")
	if len(devs) == 0 {
		return []check.Finding{sysFSErr.Skip("no ext4 filesystems")}
	}
	var hits []string
	for _, p := range devs {
		b, err := h.ReadFile(p)
		if err != nil {
			continue
		}
		n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
		if n == 0 {
			continue
		}
		dev := filepath.Base(filepath.Dir(p))
		first := ""
		if t, err := h.ReadFile(filepath.Join(filepath.Dir(p), "first_error_time")); err == nil {
			if sec, _ := strconv.ParseInt(strings.TrimSpace(string(t)), 10, 64); sec > 0 {
				first = ", first on " + unixDate(sec)
			}
		}
		hits = append(hits, fmt.Sprintf("%s: %d error(s) recorded%s", dev, n, first))
	}
	if len(hits) == 0 {
		return []check.Finding{sysFSErr.Ok("no filesystem errors recorded")}
	}
	f := sysFSErr.Base(check.Warn, check.High)
	f.Why = "The filesystem saw read/write errors or corruption. That's often the first sign of a failing disk, " +
		"and it can turn into a read-only disk (SYS-0001) or lost files."
	f.Fix = &check.Fix{Commands: []string{
		"sudo journalctl -k | grep -Ei 'I/O error|EXT4-fs error|Medium Error' | tail -20",
		"sudo smartctl -a /dev/sdX   # package smartmontools; on cloud VMs ask the provider",
		"# make sure backups are current, then schedule a check: sudo touch /forcefsck (or tune2fs -C) and reboot",
	}}
	return check.Split(f, hits, func(s string) string { return s })
}

func unixDate(sec int64) string {
	return time.Unix(sec, 0).UTC().Format("2006-01-02")
}
