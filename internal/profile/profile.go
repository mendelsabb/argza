// Package profile holds what the owner told argza about this server (its role, what protects it, how
// it's backed up, when alerts may wake them) and adjusts findings to fit. Every adjustment is visible:
// the finding keeps its ID and gets a note saying which answer changed it. Nothing is silently hidden.
package profile

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/mendelsabb/argza/internal/check"
	"github.com/mendelsabb/argza/internal/host"
	"github.com/mendelsabb/argza/internal/safefile"
)

const Path = "/etc/argza/profile.conf"

type Profile struct {
	Roles         []string          // web, database, docker, dev
	CloudFirewall bool              // a provider firewall/security group filters inbound traffic
	Backups       string            // provider-snapshots | tool | none | unknown
	WakeMe        string            // always | critical | never-at-night
	QuietFrom     string            // "23:00"
	QuietTo       string            // "07:00"
	DailyDigest   string            // "09:00" or "" (off)
	Ignore        map[string]string // check ID -> reason the owner gave
	Services      []string          // services that must always run (alert if one is down)
	LoginAlerts   string            // new (first login from an address) | all | off
	Exists        bool
}

func Default() Profile {
	return Profile{Backups: "unknown", WakeMe: "always", QuietFrom: "23:00", QuietTo: "07:00", DailyDigest: "09:00", Ignore: map[string]string{}, LoginAlerts: "new"}
}

// Load reads the profile; a missing file gives the defaults (argza works without setup).
func Load(h *host.Host) Profile {
	p := Default()
	lines, err := h.Lines(Path)
	if err != nil {
		return p
	}
	p.Exists = true
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		k, v, _ := strings.Cut(l, "=")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch k {
		case "role":
			for _, r := range strings.Split(v, ",") {
				if r = strings.TrimSpace(r); r != "" {
					p.Roles = append(p.Roles, r)
				}
			}
		case "cloud_firewall":
			p.CloudFirewall = v == "yes"
		case "backups":
			p.Backups = v
		case "wake_me":
			p.WakeMe = v
		case "quiet_hours":
			if a, b, ok := strings.Cut(v, "-"); ok {
				p.QuietFrom, p.QuietTo = strings.TrimSpace(a), strings.TrimSpace(b)
			}
		case "daily_digest":
			p.DailyDigest = v
		case "services":
			for _, s := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' }) {
				p.Services = append(p.Services, s)
			}
		case "login_alerts":
			if v == "all" || v == "off" || v == "new" {
				p.LoginAlerts = v
			}
		case "ignore":
			id, why, _ := strings.Cut(v, " ")
			p.Ignore[strings.ToUpper(strings.TrimSpace(id))] = strings.TrimSpace(why)
		}
	}
	return p
}

func (p Profile) Has(role string) bool {
	for _, r := range p.Roles {
		if r == role {
			return true
		}
	}
	return false
}

// String writes the profile file.
func (p Profile) String() string {
	var b strings.Builder
	b.WriteString("# What you told argza about this server (argza setup). Edit freely; argza re-reads it.\n")
	fmt.Fprintf(&b, "role = %s\n", strings.Join(p.Roles, ","))
	fmt.Fprintf(&b, "cloud_firewall = %s\n", yesno(p.CloudFirewall))
	fmt.Fprintf(&b, "backups = %s\n", p.Backups)
	fmt.Fprintf(&b, "wake_me = %s\n", p.WakeMe)
	fmt.Fprintf(&b, "quiet_hours = %s-%s\n", p.QuietFrom, p.QuietTo)
	fmt.Fprintf(&b, "daily_digest = %s\n", p.DailyDigest)
	fmt.Fprintf(&b, "# services that must always run: argza alerts at once if one stops\n")
	fmt.Fprintf(&b, "services = %s\n", strings.Join(p.Services, ", "))
	fmt.Fprintf(&b, "# login_alerts = new (first login from an address) | all | off\n")
	fmt.Fprintf(&b, "login_alerts = %s\n", p.LoginAlerts)
	ids := make([]string, 0, len(p.Ignore))
	for id := range p.Ignore {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	b.WriteString("# ignore = <CHECK-ID> <reason>   (one per line; the finding stays visible as 'ignored')\n")
	for _, id := range ids {
		fmt.Fprintf(&b, "ignore = %s %s\n", id, p.Ignore[id])
	}
	return b.String()
}

func yesno(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func note(f *check.Finding, why string) {
	if f.Reason != "" {
		f.Reason += " "
	}
	f.Reason += "Adjusted to your setup: " + why
}

// Apply adapts findings to this server. It only ever lowers severity or turns a problem into a noted
// pass; it never hides a finding and never raises one above what the check itself said.
func (p Profile) Apply(fs []check.Finding) []check.Finding {
	for i := range fs {
		f := &fs[i]
		if f.Status != check.Fail && f.Status != check.Warn {
			continue
		}
		if why, ok := p.Ignore[f.ID]; ok {
			f.Status, f.Severity = check.Pass, check.Info
			note(f, "you chose to ignore this ("+why+").")
			continue
		}
		switch {
		case f.ID == "FW-0001" && p.CloudFirewall:
			f.Status, f.Severity = check.Pass, check.Info
			note(f, "you said a cloud firewall protects this server. Make sure it only allows the ports you need.")
		case (f.ID == "NET-0001" || f.ID == "NET-0004" || f.ID == "NET-0005") && p.CloudFirewall && f.Severity.Rank() > check.Medium.Rank():
			f.Severity = check.Medium
			note(f, "you said a cloud firewall protects this server: check that this port is closed there, then bind the service to 127.0.0.1 anyway.")
		case f.ID == "BAK-0001" && p.Backups == "provider-snapshots":
			f.Status, f.Severity = check.Pass, check.Info
			note(f, "you said your provider snapshots this server. Restore one once to be sure it works.")
		case f.ID == "BAK-0001" && p.Backups == "tool":
			f.Status, f.Severity = check.Pass, check.Info
			note(f, "you said a backup tool runs here.")
		case p.Has("dev") && (f.ID == "UPD-0002" || f.ID == "MEM-0002" || f.ID == "USR-0002" || f.ID == "SVC-0002") && f.Severity.Rank() > check.Low.Rank():
			f.Severity = check.Low
			note(f, "this is a dev/test server.")
		}
	}
	return fs
}

// Wake reports whether an alert of this severity may be sent right now, or should wait for the morning
// digest. Critical problems always go out unless the owner chose otherwise explicitly.
func (p Profile) Wake(sev check.Severity, now time.Time) bool {
	switch p.WakeMe {
	case "critical":
		return sev == check.Critical
	case "never-at-night":
		return !p.quiet(now) || sev == check.Critical
	}
	return true
}

func (p Profile) quiet(now time.Time) bool {
	from, err1 := time.Parse("15:04", p.QuietFrom)
	to, err2 := time.Parse("15:04", p.QuietTo)
	if err1 != nil || err2 != nil {
		return false
	}
	m := now.Hour()*60 + now.Minute()
	a, b := from.Hour()*60+from.Minute(), to.Hour()*60+to.Minute()
	if a <= b {
		return m >= a && m < b
	}
	return m >= a || m < b // crosses midnight
}

// Detect suggests answers from what's on the machine.
func Detect(h *host.Host) Profile {
	p := Default()
	if h.Exists("/usr/bin/dockerd") || h.Exists("/usr/sbin/dockerd") {
		p.Roles = append(p.Roles, "docker")
	}
	if h.Exists("/etc/nginx") || h.Exists("/etc/apache2") || h.Exists("/etc/httpd") || h.Exists("/etc/caddy") {
		p.Roles = append(p.Roles, "web")
	}
	for _, d := range []string{"/var/lib/postgresql", "/var/lib/mysql", "/var/lib/mongodb", "/var/lib/redis"} {
		if h.Exists(d) {
			p.Roles = append(p.Roles, "database")
			break
		}
	}
	return p
}

// Cloud guesses the provider from DMI data (no network call), for friendlier questions.
func Cloud(h *host.Host) string {
	b, _ := h.ReadFile("/sys/class/dmi/id/sys_vendor")
	v := strings.ToLower(string(b))
	c, _ := h.ReadFile("/sys/class/dmi/id/chassis_asset_tag")
	switch {
	case strings.Contains(v, "amazon"):
		return "AWS"
	case strings.Contains(v, "google"):
		return "Google Cloud"
	case strings.Contains(v, "microsoft"):
		return "Azure"
	case strings.Contains(v, "hetzner"):
		return "Hetzner"
	case strings.Contains(v, "digitalocean"):
		return "DigitalOcean"
	case strings.Contains(strings.ToLower(string(c)), "oraclecloud"):
		return "Oracle Cloud"
	}
	return ""
}

// Write saves the profile atomically (root only; the file isn't secret, so it is world-readable for the
// unprivileged service).
func Write(p Profile) error {
	if err := os.MkdirAll("/etc/argza", 0o755); err != nil {
		return err
	}
	return safefile.WriteAtomic(filepath.Dir(Path), filepath.Base(Path), []byte(p.String()), 0o644)
}

// Ask is a tiny line-based prompt reader for setup.
type Ask struct {
	r *bufio.Reader
	F *os.File // the terminal, for the arrow-key menu (nil in tests)
}

func NewAsk(f *os.File) *Ask { return &Ask{r: bufio.NewReader(f), F: f} }

// Byte reads one key press (the terminal must be in raw mode). It shares the buffer with Line.
func (a *Ask) Byte() (byte, error) { return a.r.ReadByte() }

// Buffered reports whether more bytes of the same key press are already waiting.
func (a *Ask) Buffered() int { return a.r.Buffered() }

func (a *Ask) Line() string {
	s, _ := a.r.ReadString('\n')
	return strings.TrimSpace(s)
}

// base system services: never suggested as "must always run" (the owner's own apps are)
var baseServices = map[string]bool{"cron": true, "crond": true, "dbus": true, "dbus-broker": true, "polkit": true,
	"rsyslog": true, "multipathd": true, "udisks2": true, "ModemManager": true, "unattended-upgrades": true,
	"cloud-config": true, "lima-guestagent": true, "argza": true, "getty@tty1": true, "serial-getty@ttyS0": true,
	"chronyd": true, "chrony": true, "irqbalance": true, "packagekit": true, "fwupd": true, "snapd": true,
	"networkd-dispatcher": true, "qemu-guest-agent": true, "open-vm-tools": true, "atd": true, "auditd": true,
	"tuned": true, "NetworkManager": true, "firewalld": true, "sssd": true, "upower": true, "accounts-daemon": true}

// RunningApps suggests the services worth guarding: what runs now, minus the operating system's own.
func RunningApps(h *host.Host) []string {
	var out []string
	for _, p := range h.Glob("/sys/fs/cgroup/system.slice/*.service") {
		n := strings.TrimSuffix(filepath.Base(p), ".service")
		if baseServices[n] || strings.HasPrefix(n, "systemd-") || strings.HasPrefix(n, "user@") ||
			strings.HasPrefix(n, "run-") || strings.HasPrefix(n, "session-") {
			continue
		}
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}
