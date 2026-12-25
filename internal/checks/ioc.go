package checks

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/mendelsabb/argza/internal/check"
	"github.com/mendelsabb/argza/internal/host"
)

var iocProc = check.Check{ID: "IOC-0001", Title: "Signs of a crypto-miner or malware process", Category: "security", Judgment: true}
var iocCron = check.Check{ID: "IOC-0002", Title: "Scheduled job downloads and runs a script", Category: "security", Judgment: true}

// Names used by miners and the botnets that drop them (Kinsing, XMRig and friends). Matching a name is
// a lead, not proof, so confidence is medium.
var minerNames = map[string]bool{"xmrig": true, "kdevtmpfsi": true, "kinsing": true, "xmr-stak": true,
	"minerd": true, "cpuminer": true, "ccminer": true, "nbminer": true, "t-rex": true, "lolminer": true,
	"kthreaddi": true, "dbused": true, "sysupdate": true, "networkservice": true, "watchbog": true}

var tmpExe = regexp.MustCompile(`^/(tmp|var/tmp|dev/shm)/`)

// Normal developer tools build and run binaries from /tmp; don't call those malware.
var buildTmp = regexp.MustCompile(`^/tmp/(go-build|go-link|cargo|rustc|pip-|npm-|node-compile|bazel|jdk|hsperfdata|tmp\.[A-Za-z0-9]+/go-build)`)

func init() {
	iocProc.Run, iocCron.Run = runIOCProc, runIOCCron
	check.Register(iocProc)
	check.Register(iocCron)
}

// runIOCProc reads only each process's short name (comm) and argv[0]. It never keeps arguments, which
// can hold passwords, and never reads environ.
func runIOCProc(h *host.Host) []check.Finding {
	ents, err := h.ReadDir("/proc")
	if err != nil {
		return []check.Finding{iocProc.Unknown("cannot list /proc")}
	}
	var hits, tmp []string
	for _, e := range ents {
		pid := e.Name()
		if pid[0] < '0' || pid[0] > '9' || isSelf(h, pid) {
			continue
		}
		comm, err := h.ReadFile("/proc/" + pid + "/comm")
		if err != nil {
			continue
		}
		name := strings.TrimSpace(string(comm))
		arg0 := ""
		if cl, err := h.ReadFile("/proc/" + pid + "/cmdline"); err == nil {
			if i := bytes.IndexByte(cl, 0); i >= 0 {
				cl = cl[:i]
			}
			arg0 = string(cl) // argv[0] only
		}
		switch {
		case minerNames[strings.ToLower(name)] || minerNames[strings.ToLower(path.Base(arg0))]:
			hits = append(hits, "process named "+name)
		case tmpExe.MatchString(arg0) && !buildTmp.MatchString(arg0):
			if len(arg0) > 120 {
				arg0 = arg0[:120]
			}
			tmp = append(tmp, "process running from "+arg0)
		}
	}
	if len(hits) == 0 && len(tmp) == 0 {
		return []check.Finding{iocProc.Ok("no known miner names and no processes running from /tmp or /dev/shm")}
	}
	var out []check.Finding
	if len(tmp) > 0 {
		// Running from /tmp is how most miners start, but also how people test things: worth a look, not panic.
		tmp = uniq(tmp)
		sort.Strings(tmp)
		t := iocProc.Base(check.Warn, check.High)
		t.Confidence = "low"
		t.Why = "Programs rarely need to run from /tmp, /var/tmp or /dev/shm. If you started it yourself (a test, " +
			"a download you're trying out), it's fine. If you don't recognise it, treat it seriously: malware " +
			"and crypto-miners usually run from exactly these folders."
		t.Fix = &check.Fix{Commands: []string{
			"ps -o pid,user,etime,%cpu,cmd -p $(pgrep -d, -f '^/(tmp|var/tmp|dev/shm)/')   # who started it, how long ago",
			"# yours? stop it, and move real tools to /usr/local/bin. Not yours? follow the steps in: argza explain IOC-0001",
		}}
		out = append(out, check.Split(t, tmp, func(s string) string { return "unusual " + s })...)
	}
	if len(hits) == 0 {
		return out
	}
	hits = uniq(hits)
	sort.Strings(hits)
	f := iocProc.Base(check.Fail, check.Critical)
	f.Confidence = "medium"
	f.Why = "Miners usually get in through an exposed database, Docker API or weak SSH password, run from /tmp or " +
		"/dev/shm, and re-install themselves from cron. Killing the process is not enough."
	f.Fix = &check.Fix{Commands: []string{
		"ps -eo pid,user,%cpu,cmd --sort=-%cpu | head",
		"sudo crontab -l; sudo ls /etc/cron.d; ls -la /tmp /dev/shm /var/tmp",
		"# if confirmed: snapshot for evidence, rotate every password and key used on this server, and rebuild it from clean",
	}, Warning: "Assume anything on the server may be compromised, including SSH keys and .env files."}
	return append(out, check.Split(f, hits, func(s string) string { return "suspicious " + s })...)
}

// curlPipe: download-and-run in one line. Either piped into a shell, or saved into a temp folder and then
// made executable or run (curl -o /tmp/x URL; chmod +x /tmp/x; /tmp/x). Saving elsewhere, as a backup job
// does, is not flagged.
var curlPipe = regexp.MustCompile(`(?i)(curl|wget)\b[^|;\n]*\|\s*(ba|da|z)?sh\b|` +
	`(curl|wget)\b[^;&|\n]*(/tmp|/var/tmp|/dev/shm)/[^\n]*?[;&|]+\s*((ba|da|z)?sh\s|python3?\s|perl\s|chmod\s+(\+x|[0-7]*[1357]\b)|(/tmp|/var/tmp|/dev/shm)/)`)

func runIOCCron(h *host.Host) []check.Finding {
	files := append(h.Glob("/etc/cron.d/*"), "/etc/crontab")
	files = append(files, h.Glob("/var/spool/cron/crontabs/*")...)
	files = append(files, h.Glob("/var/spool/cron/*")...)
	for _, d := range []string{"hourly", "daily", "weekly", "monthly"} { // scripts run by run-parts (perfctl, Migo)
		files = append(files, h.Glob("/etc/cron."+d+"/*")...)
	}
	var hits []string
	for _, p := range h.Glob("/etc/cron.d/.*") { // a dot-file in cron.d is hidden from ls; packages ship only .placeholder
		if b := path.Base(p); b != ".placeholder" && b != "." && b != ".." {
			hits = append(hits, "hidden cron file "+p)
		}
	}
	readable, unreadable := 0, 0
	var hiddenSpool []string // user crontab folders we can't even list (root-only without deep mode)
	for _, d := range []string{"/var/spool/cron/crontabs", "/var/spool/cron"} {
		if _, err := h.ReadDir(d); errors.Is(err, fs.ErrPermission) {
			hiddenSpool = append(hiddenSpool, d)
		}
	}
	for _, p := range files {
		b, err := h.ReadFile(p)
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				unreadable++
			}
			continue
		}
		readable++
		for i, l := range strings.Split(string(b), "\n") {
			t := strings.TrimSpace(l)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			if curlPipe.MatchString(t) {
				hits = append(hits, fmt.Sprintf("a cron job downloads code and runs it: %s line %d", p, i+1))
			}
		}
	}
	if readable == 0 {
		return []check.Finding{iocCron.Unknown("no crontab was readable")}
	}
	if len(hits) == 0 {
		// say what wasn't read: user crontabs are where miners re-install themselves
		msg := fmt.Sprintf("no cron job downloads and runs a script (%d cron files read)", readable)
		if len(hiddenSpool) > 0 || unreadable > 0 {
			msg += "; user crontabs not checked without sudo or deep mode"
		}
		return []check.Finding{iocCron.Ok(msg)}
	}
	f := iocCron.Base(check.Fail, check.High)
	f.Confidence = "medium"
	f.Why = "\"curl ... | sh\" in cron is how most miners re-install themselves every few minutes. Even when it's " +
		"yours, whoever controls that URL controls this server."
	f.Fix = &check.Fix{Commands: []string{"sudo cat <file>   # read the line yourself",
		"# if you didn't add it: treat the server as compromised (see IOC-0001)"}}
	return check.Split(f, hits, func(s string) string { return s })
}
