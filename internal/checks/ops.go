package checks

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mendelsabb/argza/internal/check"
	"github.com/mendelsabb/argza/internal/host"
)

var tlsExpiry = check.Check{ID: "TLS-0001", Title: "TLS certificate expires soon", Category: "ops"}
var fwActive = check.Check{ID: "FW-0001", Title: "No host firewall is enabled", Category: "security"}
var bakNone = check.Check{ID: "BAK-0001", Title: "Database with no sign of backups", Category: "ops", Judgment: true}
var timeSync = check.Check{ID: "TIME-0001", Title: "Clock is not synchronised", Category: "ops"}

func init() {
	tlsExpiry.Run, fwActive.Run, bakNone.Run, timeSync.Run = runTLS, runFirewall, runBackups, runTimeSync
	for _, c := range []check.Check{tlsExpiry, fwActive, bakNone, timeSync} {
		check.Register(c)
	}
}

// certFiles lists certificate files argza may parse. Only public certificates: never privkey files.
func certFiles(h *host.Host) []string {
	var out []string
	out = append(out, h.Glob("/etc/letsencrypt/live/*/cert.pem")...)
	for _, g := range []string{"/etc/nginx/ssl/*.crt", "/etc/ssl/certs/*.crt.local", "/etc/caddy/certs/*.crt"} {
		out = append(out, h.Glob(g)...)
	}
	return out
}

func runTLS(h *host.Host) []check.Finding {
	if h.Exists("/etc/letsencrypt") && len(h.Glob("/etc/letsencrypt/live/*")) == 0 {
		if _, err := h.ReadDir("/etc/letsencrypt/live"); err != nil {
			return []check.Finding{tlsExpiry.Unknown("/etc/letsencrypt/live is root-only; run with sudo or in deep mode")}
		}
	}
	files := certFiles(h)
	if len(files) == 0 {
		return []check.Finding{tlsExpiry.Skip("no certificate files found in the usual places")}
	}
	var out []check.Finding
	parsed, unreadable := 0, 0
	for _, p := range files {
		b, err := h.ReadSystemFile(p)
		if err != nil {
			unreadable++
			continue
		}
		blk, _ := pem.Decode(b)
		if blk == nil || blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			continue
		}
		parsed++
		days := int(c.NotAfter.Sub(Now()).Hours() / 24)
		name := c.Subject.CommonName
		if name == "" && len(c.DNSNames) > 0 {
			name = c.DNSNames[0]
		}
		if days >= 21 {
			continue
		}
		st, sev := check.Warn, check.Medium
		if days < 7 {
			st, sev = check.Fail, check.High
		}
		if days < 0 {
			st, sev = check.Fail, check.Critical
		}
		f := tlsExpiry.Base(st, sev)
		f.Subject = p
		f.Summary = fmt.Sprintf("certificate for %s expires %s (%d days)", name, c.NotAfter.Format("2006-01-02"), days)
		if days < 0 {
			f.Summary = fmt.Sprintf("certificate for %s EXPIRED on %s", name, c.NotAfter.Format("2006-01-02"))
		}
		f.UntrustedHostText = []string{name, p}
		f.Evidence = map[string]string{"not_after": c.NotAfter.Format(time.RFC3339), "days_left": fmt.Sprint(days)}
		f.Why = "When it expires, browsers and API clients refuse to connect. Let's Encrypt certificates should renew " +
			"automatically 30 days before: if this one is close, renewal is failing. Let's Encrypt stopped its expiry " +
			"reminder emails on 4 June 2025, so nothing else will warn you."
		f.Fix = &check.Fix{Commands: []string{
			"sudo certbot renew --dry-run   # shows why renewal fails (often port 80 blocked)",
			"systemctl list-timers | grep -i certbot",
			`# make the web server load the new cert after renewal:`,
			`printf '#!/bin/sh\nsystemctl reload nginx\n' | sudo tee /etc/letsencrypt/renewal-hooks/deploy/reload.sh && sudo chmod +x /etc/letsencrypt/renewal-hooks/deploy/reload.sh`,
		}, Verify: "sudo certbot certificates"}
		f.References = []string{"https://letsencrypt.org/2025/01/22/ending-expiration-emails/"}
		out = append(out, f)
	}
	if len(out) == 0 {
		// never "pass" for certificates we didn't read: that's how a 4-day certificate looked fine
		if parsed == 0 {
			return []check.Finding{tlsExpiry.Unknown(fmt.Sprintf("found %d certificate files but could read none (%d not readable; run with sudo or in deep mode)", len(files), unreadable))}
		}
		msg := fmt.Sprintf("%d certificates checked, none expires in the next 21 days", parsed)
		if unreadable > 0 {
			msg += fmt.Sprintf(" (%d more not readable: run with sudo or in deep mode)", unreadable)
		}
		return []check.Finding{tlsExpiry.Ok(msg)}
	}
	return out
}

func runFirewall(h *host.Host) []check.Finding {
	if b, err := h.ReadFile("/etc/ufw/ufw.conf"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if strings.TrimSpace(l) == "ENABLED=yes" {
				return []check.Finding{fwActive.Ok("ufw is enabled")}
			}
		}
	}
	for _, s := range []string{"firewalld.service", "nftables.service", "netfilter-persistent.service", "iptables.service", "shorewall.service"} {
		if h.Exists("/etc/systemd/system/multi-user.target.wants/"+s) || h.Exists("/etc/systemd/system/sysinit.target.wants/"+s) {
			return []check.Finding{fwActive.Ok(s + " is enabled")}
		}
	}
	if h.Exists("/etc/runlevels/default/iptables") || h.Exists("/etc/runlevels/default/nftables") || h.Exists("/etc/runlevels/default/awall") {
		return []check.Finding{fwActive.Ok("an OpenRC firewall service is enabled")}
	}
	ls, err := listeners(h)
	if err != nil {
		return []check.Finding{fwActive.Unknown("cannot read listening ports")}
	}
	var public []string
	seen := map[int]bool{}
	for _, l := range ls {
		if exposure(l.ip) != "" && !seen[l.port] {
			seen[l.port] = true
			public = append(public, fmt.Sprint(l.port))
		}
	}
	if len(public) == 0 {
		return []check.Finding{fwActive.Ok("no firewall service, but nothing listens beyond localhost")}
	}
	sort.Strings(public)
	f := fwActive.Base(check.Warn, check.Medium)
	f.Confidence = "medium"
	f.Summary = "no firewall service is enabled; listening beyond localhost on ports " + strings.Join(public, ", ")
	f.Why = "Every service you start, even by mistake or for a test, is open to the internet. A cloud provider " +
		"firewall also works, but argza can't see it from inside the server: if you use one, ignore this."
	switch {
	case kubeNode(h):
		// a default-deny host firewall breaks pod-to-API and DNS traffic on a node: this needs a person
		f.Severity, f.Status = check.Low, check.Warn
		f.Why = "This is a Kubernetes node. A host firewall with \"deny incoming\" breaks pod networking unless it " +
			"allows the cluster's ports and pod/service ranges, so most clusters rely on the cloud's security groups."
		f.Fix = &check.Fix{Investigate: true, Commands: []string{
			"# make sure the cloud firewall / security group only allows what must reach this node (SSH, 6443 on servers, your ingress)",
			"# if you want a host firewall anyway, allow 6443/tcp, 10250/tcp and the pod and service ranges (k3s: 10.42.0.0/16, 10.43.0.0/16) first",
		}}
		f.References = []string{"https://docs.k3s.io/installation/requirements#inbound-rules-for-k3s-nodes"}
	case h.OS.Family() == "rhel":
		f.Fix = &check.Fix{Commands: []string{
			"sudo dnf install -y firewalld",
			"sudo systemctl enable --now firewalld   # its default zone already allows SSH",
			"sudo firewall-cmd --permanent --add-service=http --add-service=https && sudo firewall-cmd --reload   # if this is a web server",
		}, Verify: "sudo firewall-cmd --list-all", Undo: "sudo systemctl disable --now firewalld",
			Warning: "If SSH runs on a non-standard port, add it first (sudo firewall-cmd --permanent --add-port=PORT/tcp) and keep your session open. Docker-published ports bypass firewalld (see NET-0001)."}
	default:
		cmds := []string{}
		if !h.Exists("/usr/sbin/ufw") && !h.Exists("/sbin/ufw") {
			cmds = append(cmds, "sudo apt install -y ufw")
		}
		// the port itself, not the "OpenSSH" app profile: the profile is missing on some images
		port := "22"
		if c, err := sshdConfig(h); err == nil {
			if n, err := strconv.Atoi(c["port"].value); err == nil && n > 0 && n < 65536 {
				port = strconv.Itoa(n)
			}
		}
		f.Fix = &check.Fix{Commands: append(cmds,
			"sudo ufw allow "+port+"/tcp     # SSH, FIRST, or you lock yourself out",
			"sudo ufw allow 80,443/tcp       # if this is a web server",
			"sudo ufw default deny incoming",
			"sudo ufw enable",
		), Verify: "sudo ufw status verbose", Undo: "sudo ufw disable",
			Warning: "Allow your SSH port before enabling, and keep your session open. Note: Docker-published ports bypass ufw (see NET-0001)."}
	}
	return []check.Finding{f}
}

var dbProcs = map[string]string{"postgres": "PostgreSQL", "mysqld": "MySQL/MariaDB", "mariadbd": "MySQL/MariaDB", "mongod": "MongoDB"}

func runBackups(h *host.Host) []check.Finding {
	var dbs []string
	for p, name := range map[string]string{"/var/lib/mysql": "MySQL/MariaDB", "/var/lib/postgresql": "PostgreSQL",
		"/var/lib/pgsql": "PostgreSQL", "/var/lib/mongodb": "MongoDB", "/var/lib/redis": "Redis"} {
		if h.Exists(p) {
			dbs = append(dbs, name)
		}
	}
	// a database in a container keeps its data in a Docker volume, not these folders, but its server
	// process still shows in /proc (readable without sudo)
	if ps, err := allProcs(h); err == nil {
		for _, p := range ps {
			if name, ok := dbProcs[p.comm]; ok {
				dbs = append(dbs, name)
			}
		}
	}
	if len(dbs) == 0 {
		return []check.Finding{bakNone.Skip("no database found (no data folder, no database server running)")}
	}
	for _, b := range []string{"restic", "borg", "pgbackrest", "rsnapshot", "duplicity", "kopia", "rclone", "barman", "xtrabackup", "mariabackup", "autopostgresqlbackup", "automysqlbackup"} {
		if h.Exists("/usr/bin/"+b) || h.Exists("/usr/local/bin/"+b) || h.Exists("/usr/sbin/"+b) {
			return []check.Finding{bakNone.Ok(b + " is installed")}
		}
	}
	jobs := append(h.Glob("/etc/cron.d/*"), h.Glob("/etc/cron.daily/*")...)
	jobs = append(jobs, "/etc/crontab")
	jobs = append(jobs, h.Glob("/etc/systemd/system/*.service")...)
	for _, j := range jobs {
		b, err := h.ReadFile(j)
		if err != nil {
			continue
		}
		s := strings.ToLower(string(b))
		if strings.Contains(s, "pg_dump") || strings.Contains(s, "mysqldump") || strings.Contains(s, "mongodump") ||
			strings.Contains(s, "mariadb-dump") || strings.Contains(s, "backup") {
			return []check.Finding{bakNone.Ok("a backup job was found in " + path.Base(j))}
		}
	}
	sort.Strings(dbs)
	f := bakNone.Base(check.Warn, check.High)
	f.Confidence = "low"
	f.Summary = strings.Join(uniq(dbs), ", ") + " data found, but no backup tool or backup job"
	f.Why = "Most \"we lost everything\" stories start with no backup, or a backup nobody tested. Provider " +
		"snapshots are invisible from inside the server: if you use them, check they include this disk and that " +
		"you have restored one at least once."
	f.Fix = &check.Fix{Commands: []string{
		"# minimum: a nightly dump to another machine or bucket, e.g.",
		"#   pg_dump -Fc mydb > /backup/mydb-$(date +%F).dump   then copy it off the server (restic/borg/rclone)",
		"# then test a restore into a scratch database once a month",
	}}
	return []check.Finding{f}
}
