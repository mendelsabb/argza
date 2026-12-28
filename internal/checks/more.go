package checks

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mendelsabb/argza/internal/check"
	"github.com/mendelsabb/argza/internal/host"
)

var perfPressure = check.Check{ID: "PERF-0001", Title: "The server is choking (CPU, memory or disk pressure)", Category: "ops", Judgment: true}
var netConntrack = check.Check{ID: "NET-0003", Title: "Connection tracking table almost full", Category: "ops"}
var netIPv6 = check.Check{ID: "NET-0004", Title: "Services open on IPv6 while the firewall only covers IPv4", Category: "security"}
var usrSudo = check.Check{ID: "USR-0002", Title: "Users can become root without a password", Category: "security"}
var fsSUID = check.Check{ID: "FS-0002", Title: "SUID programs in temp or home folders", Category: "security", Judgment: true}
var fsSystem = check.Check{ID: "FS-0003", Title: "System files that other users can modify", Category: "security"}
var webLeak = check.Check{ID: "WEB-0001", Title: ".git or .env inside a public web folder", Category: "security"}
var svcSession = check.Check{ID: "SVC-0002", Title: "Apps running from a login session (will die on reboot)", Category: "ops", Judgment: true}

func init() {
	perfPressure.Run, netConntrack.Run, netIPv6.Run, usrSudo.Run = runPressure, runConntrack, runIPv6, runSudo
	fsSUID.Run, fsSystem.Run, webLeak.Run, svcSession.Run = runSUID, runSystemFiles, runWebLeak, runSessionApps
	for _, c := range []check.Check{perfPressure, netConntrack, netIPv6, usrSudo, fsSUID, fsSystem, webLeak, svcSession} {
		check.Register(c)
	}
}

// runPressure uses the kernel's pressure stall information (PSI): the share of time in the last minute
// that tasks were stalled waiting for CPU, memory or I/O. It needs no sampling and no root.
func runPressure(h *host.Host) []check.Finding {
	type res struct{ name, why string }
	var hits []string
	seen := false
	for _, r := range []res{{"cpu", "more work than CPUs"}, {"memory", "waiting for memory (swapping/reclaim)"}, {"io", "waiting for the disk"}} {
		lines, err := h.Lines("/proc/pressure/" + r.name)
		if err != nil {
			continue
		}
		seen = true
		for _, l := range lines {
			if !strings.HasPrefix(l, "some") {
				continue
			}
			for _, kv := range strings.Fields(l) {
				if v, ok := strings.CutPrefix(kv, "avg60="); ok {
					if p, err := strconv.ParseFloat(v, 64); err == nil && p >= 25 {
						hits = append(hits, fmt.Sprintf("%s %.0f%% (%s)", r.name, p, r.why))
					}
				}
			}
		}
	}
	if !seen {
		return []check.Finding{perfPressure.Skip("kernel has no pressure stall information (PSI)")}
	}
	if len(hits) == 0 {
		return []check.Finding{perfPressure.Ok("no CPU, memory or I/O pressure in the last minute")}
	}
	f := perfPressure.Base(check.Warn, check.Medium)
	f.Summary = "stalled in the last minute: " + strings.Join(hits, ", ")
	f.Why = "When tasks spend a quarter of their time waiting, everything gets slow: requests time out, health " +
		"checks fail and containers get restarted. This often comes before an OOM kill or a full outage."
	f.Fix = &check.Fix{Commands: []string{"ps -eo pid,user,pcpu,pmem,etime,comm --sort=-pcpu | head -8   # busiest processes (--sort=-pmem for memory)", "iostat -x 2 3   # disk (package sysstat)",
		"# then: stop the runaway process, add swap/RAM, move the busy disk work, or resize the VM"}}
	return []check.Finding{f}
}

func runConntrack(h *host.Host) []check.Finding {
	cnt, err1 := h.ReadFile("/proc/sys/net/netfilter/nf_conntrack_count")
	max, err2 := h.ReadFile("/proc/sys/net/netfilter/nf_conntrack_max")
	if err1 != nil || err2 != nil {
		return []check.Finding{netConntrack.Skip("connection tracking is not loaded")}
	}
	c, _ := strconv.ParseFloat(strings.TrimSpace(string(cnt)), 64)
	m, _ := strconv.ParseFloat(strings.TrimSpace(string(max)), 64)
	if m == 0 || c/m < 0.8 {
		return []check.Finding{netConntrack.Ok(fmt.Sprintf("connection table %.0f%% used", 100*c/max1(m)))}
	}
	f := netConntrack.Base(check.Fail, check.High)
	f.Summary = fmt.Sprintf("connection table %.0f%% full (%.0f of %.0f)", 100*c/m, c, m)
	f.Why = `When it fills, the kernel silently drops new connections ("nf_conntrack: table full, dropping packet"): ` +
		"the site looks down while the server looks idle. Common on busy Docker hosts and during attacks."
	f.Fix = &check.Fix{Commands: []string{
		"sudo sysctl -w net.netfilter.nf_conntrack_max=262144",
		"echo 'net.netfilter.nf_conntrack_max=262144' | sudo tee /etc/sysctl.d/90-conntrack.conf",
	}, Verify: "cat /proc/sys/net/netfilter/nf_conntrack_count /proc/sys/net/netfilter/nf_conntrack_max",
		Undo: "sudo rm /etc/sysctl.d/90-conntrack.conf && sudo sysctl --system"}
	return []check.Finding{f}
}

func max1(v float64) float64 {
	if v == 0 {
		return 1
	}
	return v
}

func runIPv6(h *host.Host) []check.Finding {
	ls, err := listeners(h)
	if err != nil {
		return []check.Finding{netIPv6.Unknown("cannot read listening ports")}
	}
	var v6 []string
	seen := map[int]bool{}
	for _, l := range ls {
		if l.ip.To4() == nil && exposure(l.ip) != "" && !seen[l.port] {
			seen[l.port] = true
			v6 = append(v6, strconv.Itoa(l.port))
		}
	}
	if len(v6) == 0 {
		return []check.Finding{netIPv6.Ok("nothing listens on public IPv6")}
	}
	b, err := h.ReadFile("/etc/default/ufw")
	if err != nil {
		return []check.Finding{netIPv6.Skip("ufw is not installed; check your firewall covers IPv6")}
	}
	if !strings.Contains(string(b), "\nIPV6=no") && !strings.HasPrefix(string(b), "IPV6=no") {
		return []check.Finding{netIPv6.Ok("ufw manages IPv6 too")}
	}
	sort.Strings(v6)
	f := netIPv6.Base(check.Fail, check.High)
	f.Summary = "ufw has IPV6=no, but ports " + strings.Join(v6, ", ") + " listen on IPv6"
	f.Why = "Your firewall rules only apply to IPv4. If the server has a public IPv6 address, those ports are open " +
		"to the internet over IPv6, and bots scan IPv6 too."
	f.Fix = &check.Fix{Commands: []string{"sudo sed -i 's/^IPV6=no/IPV6=yes/' /etc/default/ufw", "sudo ufw reload"},
		Verify: "sudo ip6tables -S | head", Undo: "set IPV6=no again and reload"}
	return []check.Finding{f}
}

var nopasswd = regexp.MustCompile(`^\s*([^#\s][^\s]*)\s+.*NOPASSWD\s*:\s*ALL\s*$`)

func runSudo(h *host.Host) []check.Finding {
	files := append([]string{"/etc/sudoers"}, h.Glob("/etc/sudoers.d/*")...)
	var hits []string
	where := map[string][2]string{} // subject -> user, file
	read := 0
	for _, p := range files {
		// sudo skips sudoers.d files whose name ends in ~ or contains a dot (backups, editor files): so do we
		if b := path.Base(p); p != "/etc/sudoers" && (strings.HasSuffix(b, "~") || strings.Contains(b, ".")) {
			continue
		}
		lines, err := h.Lines(p)
		if err != nil {
			continue
		}
		read++
		for _, l := range lines {
			if m := nopasswd.FindStringSubmatch(l); m != nil && m[1] != "root" && !strings.HasPrefix(m[1], "Defaults") &&
				(strings.HasPrefix(m[1], "%") || userExists(h, m[1])) { // a rule for an account that doesn't exist grants nothing
				hits = append(hits, fmt.Sprintf("%s (%s)", m[1], path.Base(p)))
				where[fmt.Sprintf("%s (%s)", m[1], path.Base(p))] = [2]string{m[1], p}
			}
		}
	}
	if read == 0 {
		return []check.Finding{usrSudo.Unknown("sudoers files are root-only; run with sudo or in deep mode")}
	}
	if len(hits) == 0 {
		return []check.Finding{usrSudo.Ok("sudo asks for a password")}
	}
	f := usrSudo.Base(check.Warn, check.Medium)
	f.Confidence = "medium"
	f.Why = "Anyone who gets a shell as these users (a stolen SSH key, a hacked app running as them) is root " +
		"instantly. Cloud images often ship this for the default user; it's convenient, not safe."
	out := check.Split(f, hits, func(s string) string { return s + " can become root without a password" })
	for i := range out {
		w := where[out[i].Subject]
		out[i].Fix = sudoFix(w[0], w[1])
		out[i].Evidence = map[string]string{"file": w[0]}
	}
	return out
}

// sudoFix gives the exact steps for one sudoers line: set a password, edit only that user's line (with a
// backup sudo ignores, since sudoers.d skips names with a dot), and put the backup back if the syntax check fails.
func sudoFix(who, file string) *check.Fix {
	re := regexp.QuoteMeta(who)
	bak := file + ".argza-bak"
	cmds := []string{}
	if strings.HasPrefix(who, "%") {
		cmds = append(cmds, "# "+who+" is a group: make sure every member has a password (sudo passwd <user>) before this")
	} else {
		cmds = append(cmds, "sudo passwd "+q(who)+"   # choose a password you will remember: sudo will ask for it from now on")
	}
	cmds = append(cmds,
		"sudo sed -i.argza-bak -E "+q(`/^`+re+`[[:space:]]/s/NOPASSWD:[[:space:]]*ALL/ALL/`)+" "+q(file),
		"sudo visudo -c || sudo mv "+q(bak)+" "+q(file)+"   # undo at once if the syntax is wrong",
	)
	return &check.Fix{Commands: cmds, Verify: "sudo -k; sudo -v   # should now ask for the password",
		Undo:    "sudo mv " + q(bak) + " " + q(file),
		Warning: "Do the password step first and keep this session open until sudo -v works, or you can lose sudo."}
}

func runSUID(h *host.Host) []check.Finding {
	var hits []string
	roots := []string{"/tmp", "/var/tmp", "/dev/shm", "/home", "/root", "/srv", "/var/www"}
	tempNote := ""
	if inService() {
		roots, tempNote = roots[3:], " (temp folders are private to the service: sudo argza scan checks them)"
	}
	wr := h.WalkReport(roots, 4, 50000,
		func(name string) bool { return skipDirs[name] },
		func(p string, e fs.DirEntry) {
			if e.IsDir() || len(hits) >= 100 {
				return
			}
			if st, err := h.Stat(p); err == nil && st.Mode().IsRegular() && st.Mode()&(fs.ModeSetuid|fs.ModeSetgid) != 0 {
				hits = append(hits, p)
			}
		})
	if len(hits) == 0 {
		if b := blindSpot(fsSUID, "no SUID/SGID programs found in the part scanned", wr.Denied, wr.Complete); b != nil {
			return []check.Finding{*b}
		}
		return []check.Finding{fsSUID.Ok("no SUID/SGID programs in temp, home or web folders" + tempNote)}
	}
	f := fsSUID.Base(check.Fail, check.Critical)
	f.Confidence = "medium"
	f.Why = "A SUID program runs as its owner. A root-owned SUID shell copied into /tmp or a home folder is a " +
		"classic backdoor for getting root back later."
	f.Fix = &check.Fix{Commands: []string{"ls -l <file>   # who owns it, when was it created?",
		"sudo chmod u-s,g-s <file>   # if it isn't yours", "# if you didn't create it: treat the server as compromised"}}
	return withBlindSpots(fsSUID, check.Split(f, hits, func(s string) string { return s + " is SUID/SGID" }), wr.Denied, wr.Complete && len(hits) < 100)
}

// runSystemFiles: files root runs or trusts must not be writable by anyone else.
func runSystemFiles(h *host.Host) []check.Finding {
	paths := []string{"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers", "/etc/crontab", "/etc/ssh/sshd_config",
		"/etc/environment", "/etc/profile", "/etc/ld.so.preload"}
	for _, g := range []string{"/etc/cron.d/*", "/etc/cron.daily/*", "/etc/cron.hourly/*", "/etc/sudoers.d/*", "/etc/systemd/system/*.service", "/etc/systemd/system/*.timer", "/etc/profile.d/*", "/etc/ssh/sshd_config.d/*"} {
		paths = append(paths, h.Glob(g)...)
	}
	var hits []string
	mode := map[string]string{}
	for _, p := range paths {
		st, err := h.Stat(p)
		if err != nil || st.Mode()&fs.ModeSymlink != 0 {
			continue
		}
		if st.Mode().Perm()&0o002 != 0 || (st.Mode().Perm()&0o020 != 0 && !host.RootGroup(st)) {
			hits = append(hits, p)
			mode[p] = fmt.Sprintf("%o", st.Mode().Perm())
		}
	}
	if len(hits) == 0 {
		return []check.Finding{fsSystem.Ok("system config, cron and service files are writable by root only")}
	}
	f := fsSystem.Base(check.Fail, check.Critical)
	f.Why = "root runs or trusts these files. Anyone who can edit a cron job, a systemd unit, sudoers or passwd " +
		"can make themselves root."
	f.Fix = &check.Fix{Commands: []string{"sudo chown root:root <file> && sudo chmod go-w <file>"},
		Verify: "stat -c '%a %U:%G %n' <file>"}
	return check.FillFix(check.Split(f, hits, func(s string) string {
		return fmt.Sprintf("%s (mode %s) is writable by non-root users", s, mode[s])
	}), "<file>")
}

var nginxRoot = regexp.MustCompile(`^\s*root\s+([^;]+);`)

// runWebLeak reads nginx/apache configs for document roots and checks (by stat only) for .git and .env
// inside them. It does not request any URL.
func runWebLeak(h *host.Host) []check.Finding {
	confs := append(h.Glob("/etc/nginx/sites-enabled/*"), h.Glob("/etc/nginx/conf.d/*.conf")...)
	confs = append(confs, h.Glob("/etc/apache2/sites-enabled/*")...)
	confs = append(confs, h.Glob("/etc/httpd/conf.d/*.conf")...)
	if len(confs) == 0 {
		return []check.Finding{webLeak.Skip("no nginx or apache site config found")}
	}
	roots := map[string]bool{}
	denyDot := false
	for _, c := range confs {
		lines, err := h.SystemLines(c)
		if err != nil {
			continue
		}
		for _, l := range lines {
			if m := nginxRoot.FindStringSubmatch(l); m != nil {
				roots[strings.Trim(strings.TrimSpace(m[1]), `"'`)] = true
			}
			if f := strings.Fields(l); len(f) == 2 && f[0] == "DocumentRoot" {
				roots[strings.Trim(f[1], `"'`)] = true
			}
			if strings.Contains(l, `location ~ /\.`) || strings.Contains(l, `location ~ /\.git`) {
				denyDot = true
			}
		}
	}
	var hits, webDenied []string
	for r := range roots {
		if !strings.HasPrefix(r, "/") || strings.Contains(r, "$") {
			continue
		}
		if _, err := h.Stat(path.Join(r, ".env")); errors.Is(err, fs.ErrPermission) {
			webDenied = append(webDenied, r)
			continue
		}
		for _, leak := range []string{".git", ".env", ".git/config", "wp-config.php.bak", ".DS_Store"} {
			if h.Exists(path.Join(r, leak)) && leak != ".git/config" {
				hits = append(hits, path.Join(r, leak))
			}
		}
	}
	if len(hits) == 0 {
		if b := blindSpot(webLeak, "no .git or .env found", webDenied, true); b != nil {
			return []check.Finding{*b}
		}
		return []check.Finding{webLeak.Ok(fmt.Sprintf("no .git or .env in %d web root(s)", len(roots)))}
	}
	sort.Strings(hits)
	st, sev := check.Fail, check.Critical
	if denyDot {
		st, sev = check.Warn, check.Medium // a deny rule exists; still better not to deploy these files
	}
	f := webLeak.Base(st, sev)
	f.Confidence = "medium"
	f.Why = "Anyone can download https://yoursite/.env (keys, database password) or rebuild your whole source code " +
		"from /.git/. Bots scan every site for exactly these paths."
	f.Fix = &check.Fix{Commands: []string{
		`# nginx, inside each server block:  location ~ /\.(?!well-known) { deny all; }`,
		"sudo nginx -t && sudo systemctl reload nginx",
		"# better: deploy without .git, keep .env outside the web root, and rotate any key that was exposed",
	}, Verify: "curl -sI https://<your-site>/.env   # expect 403 or 404"}
	return withBlindSpots(webLeak, check.Split(f, hits, func(s string) string { return s + " is inside a public web folder" }), webDenied, true)
}

var sessionScope = regexp.MustCompile(`session-[0-9]+\.scope`)

var interactive = map[string]bool{"bash": true, "sh": true, "zsh": true, "fish": true, "dash": true, "sshd": true,
	"sshd-session": true, "tmux": true, "tmux: server": true, "tmux: client": true, "screen": true, "SCREEN": true,
	"sudo": true, "su": true, "login": true, "ssh-agent": true, "sftp-server": true, "(sd-pam)": true, "systemd": true,
	"less": true, "vim": true, "vi": true, "nano": true, "top": true, "htop": true, "watch": true, "tail": true,
	"journalctl": true, "ssh": true, "argza": true, "ps": true, "sleep": true, "man": true, "pager": true, "byobu": true, "mosh-server": true}

// runSessionApps finds long-lived non-interactive processes that live inside an SSH/login session (started
// with nohup, &, screen or tmux): systemd kills or loses them on logout or reboot.
func runSessionApps(h *host.Host) []check.Finding {
	ents, err := h.ReadDir("/proc")
	if err != nil {
		return []check.Finding{svcSession.Unknown("cannot list /proc")}
	}
	var hits []string
	seen := map[string]bool{}
	ownCG := ""
	if b, err := h.ReadFile("/proc/self/cgroup"); err == nil {
		ownCG = string(b)
	}
	for _, e := range ents {
		pid := e.Name()
		if pid[0] < '0' || pid[0] > '9' || isSelf(h, pid) {
			continue
		}
		cg, err := h.ReadFile("/proc/" + pid + "/cgroup")
		if err != nil || !sessionScope.Match(cg) || (ownCG != "" && string(cg) == ownCG) {
			continue // not in a login session, or in the session argza itself was started from
		}
		if age, ok := processAge(h, pid); !ok || age < 10*time.Minute {
			continue // a forgotten nohup app has been running for a while; a command you just typed hasn't
		}
		comm, err := h.ReadFile("/proc/" + pid + "/comm")
		if err != nil {
			continue
		}
		name := strings.TrimSpace(string(comm))
		if interactive[name] || seen[name] {
			continue
		}
		seen[name] = true
		hits = append(hits, name)
	}
	if len(hits) == 0 {
		return []check.Finding{svcSession.Ok("no apps running from login sessions")}
	}
	sort.Strings(hits)
	f := svcSession.Base(check.Warn, check.Medium)
	f.Confidence = "medium"
	f.Why = "Apps started by hand (nohup, &, screen, tmux) don't come back after a reboot or a crash, and nothing " +
		"restarts them. You find out when a customer does."
	f.Fix = &check.Fix{Commands: []string{
		"# turn it into a systemd service, e.g. /etc/systemd/system/myapp.service:",
		"#   [Service]  ExecStart=/path/to/app  Restart=on-failure  User=myapp   [Install] WantedBy=multi-user.target",
		"sudo systemctl daemon-reload && sudo systemctl enable --now myapp",
	}, Verify: "systemctl status myapp"}
	return check.Split(f, hits, func(s string) string { return s + " is running from an SSH/login session" })
}

// isSelf reports whether pid is argza itself (only meaningful on the live machine).
func isSelf(h *host.Host, pid string) bool {
	return h.Root == "/" && pid == strconv.Itoa(os.Getpid())
}

// processAge reads a process's start time (field 22 of /proc/<pid>/stat, in clock ticks since boot) and the
// uptime. Linux uses 100 ticks per second on every architecture argza supports.
func processAge(h *host.Host, pid string) (time.Duration, bool) {
	st, err1 := h.ReadFile("/proc/" + pid + "/stat")
	up, err2 := h.ReadFile("/proc/uptime")
	if err1 != nil || err2 != nil {
		return 0, false
	}
	s := string(st)
	i := strings.LastIndexByte(s, ')') // the process name may contain spaces and parentheses
	if i < 0 {
		return 0, false
	}
	f := strings.Fields(s[i+1:])
	if len(f) < 20 {
		return 0, false
	}
	start, err := strconv.ParseFloat(f[19], 64)
	u, err2 := strconv.ParseFloat(strings.Fields(string(up))[0], 64)
	if err != nil || err2 != nil {
		return 0, false
	}
	return time.Duration((u - start/100) * float64(time.Second)), true
}
