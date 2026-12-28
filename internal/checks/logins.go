package checks

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/mendelsabb/argza/internal/check"
	"github.com/mendelsabb/argza/internal/host"
	"github.com/mendelsabb/argza/internal/profile"
	"github.com/mendelsabb/argza/internal/safefile"
)

// Logins come from /run/utmp: the kernel-independent record sshd and login write for every session with
// a terminal. It is world-readable, holds no secrets, and is tiny, so the watcher reads it every 2 s.

var authLogin = check.Check{ID: "AUTH-0001", Title: "Someone logged in from a new address", Category: "security",
	Judgment: true, Event: true}
var usrNew = check.Check{ID: "USR-0003", Title: "A new user account was created", Category: "security",
	Judgment: true, Event: true}

func init() {
	authLogin.Run, authLogin.Learn = runLogins, learnLogins
	usrNew.Run, usrNew.Learn = runNewUsers, learnUsers
	check.Register(authLogin)
	check.Register(usrNew)
}

type session struct {
	User, Line, Host string
	At               time.Time
}

// utmp record layout (glibc): 384 bytes on x86_64 (32-bit time fields kept for compatibility),
// 400 bytes on 64-bit ARM and most other 64-bit platforms (64-bit session and time fields).
func utmpLayout() (size, tvOff int, tv64 bool) {
	if runtime.GOARCH == "amd64" || runtime.GOARCH == "386" {
		return 384, 340, false
	}
	return 400, 344, true
}

func cstr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return strings.ToValidUTF8(string(b), "?")
}

func parseUtmp(b []byte) []session {
	size, tvOff, tv64 := utmpLayout()
	var out []session
	for off := 0; off+size <= len(b); off += size {
		r := b[off : off+size]
		if binary.LittleEndian.Uint16(r[0:2]) != 7 { // USER_PROCESS: a real login session
			continue
		}
		var sec int64
		if tv64 {
			sec = int64(binary.LittleEndian.Uint64(r[tvOff:]))
		} else {
			sec = int64(int32(binary.LittleEndian.Uint32(r[tvOff:])))
		}
		s := session{User: cstr(r[44:76]), Line: cstr(r[8:40]), Host: cstr(r[76:332]), At: time.Unix(sec, 0)}
		if s.User == "" {
			continue
		}
		if s.Host == "" {
			s.Host = "this machine's console"
		}
		out = append(out, s)
	}
	return out
}

func readKnown(name string) (map[string]bool, error) { return readKnownN(name, 1<<20) }

func readKnownN(name string, maxBytes int64) (map[string]bool, error) {
	b, err := safefile.Read(filepath.Join(check.StateDir, name), maxBytes)
	if err != nil {
		return nil, err
	}
	m := map[string]bool{}
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			m[l] = true
		}
	}
	return m, nil
}

func writeKnown(name string, m map[string]bool) { writeKnownN(name, m, 2000) }

// writeKnownN keeps at most max lines.
func writeKnownN(name string, m map[string]bool, max int) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) > max { // bounded: never grows without limit
		keys = keys[len(keys)-max:]
	}
	_ = safefile.WriteAtomic(check.StateDir, name, []byte(strings.Join(keys, "\n")+"\n"), 0o600)
}

// stateReadable says whether this run can see what the watcher learned (the watcher, or root).
func stateReadable() (bool, string) {
	if _, err := os.Stat(check.StateDir); err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return false, "needs sudo to read what the watcher has learned"
		}
		return false, "login and account alerts run in the background watcher (sudo argza, option 4)"
	}
	return true, ""
}

func loginKey(s session) string { return s.User + "|" + s.Host }

// loginSkip / newUserSkip return the skipped finding with a full explanation attached, so that
// `argza explain AUTH-0001` / `USR-0003` — which an alert points a developer to — teaches what the
// watch does and how to react, instead of a bare "skipped" line. The scan one-liner uses only Reason,
// so this adds nothing there.
func loginSkip(reason string) check.Finding {
	f := authLogin.Skip(reason)
	f.Summary = "This runs in the background watcher, not a one-off scan. The watcher learns the addresses you log in from and alerts you only when a login comes from a new one."
	f.Why = "A login from an address argza hasn't seen is usually you or a teammate on a new network — but it is also exactly what a stolen SSH key or a guessed password looks like, so each new one is worth a glance."
	f.Fix = &check.Fix{Investigate: true, Commands: []string{
		"who -a; last -n 20   # who is logged in now, and recent logins",
		"# if a login wasn't you or your team, end it and close the way in:",
		"#   sudo pkill -KILL -t <tty>   (the tty shown by 'who')",
		"#   remove unknown keys from ~/.ssh/authorized_keys, then change passwords",
		"sudo argza start   # turn the watcher on so new logins alert you",
	}}
	return f
}

func newUserSkip(reason string) check.Finding {
	f := usrNew.Skip(reason)
	f.Summary = "This runs in the background watcher, not a one-off scan. The watcher remembers the accounts that exist and alerts you when a new one appears."
	f.Why = "Installing a package or adding a teammate creates accounts, which is normal — but attackers also add an account to get back in later, so every new one deserves a look."
	f.Fix = &check.Fix{Investigate: true, Commands: []string{
		"id <name>; sudo grep -h <name> /var/log/auth.log* /var/log/secure* 2>/dev/null | tail   # who created it, when",
		"# if nobody on your team created it, remove it:",
		"#   sudo userdel -r <name>",
		"sudo argza start   # turn the watcher on so new accounts alert you",
	}}
	return f
}

func runLogins(h *host.Host) []check.Finding {
	mode := profile.Load(h).LoginAlerts
	if mode == "off" {
		return []check.Finding{loginSkip("login alerts are off (login_alerts = off in profile.conf)")}
	}
	if ok, why := stateReadable(); !ok {
		return []check.Finding{loginSkip(why)}
	}
	b, err := h.ReadFile("/run/utmp")
	if err != nil {
		return []check.Finding{loginSkip("no login records on this system (/run/utmp)")}
	}
	known, err := readKnown("known-logins")
	if errors.Is(err, fs.ErrPermission) {
		return []check.Finding{loginSkip("needs sudo to read the addresses the watcher already knows")}
	}
	var out []check.Finding
	for _, s := range parseUtmp(b) {
		isNew := !known[loginKey(s)]
		if mode == "new" && !isNew {
			continue
		}
		f := authLogin.Base(check.Warn, check.Medium)
		f.Subject = fmt.Sprintf("%s from %s (%s, %s)", s.User, s.Host, s.Line, s.At.UTC().Format("2006-01-02 15:04 UTC"))
		f.Summary = fmt.Sprintf("%s logged in from %s on %s at %s", s.User, s.Host, s.Line, s.At.UTC().Format("15:04 UTC"))
		if isNew {
			f.Severity = check.High
			f.Summary += ": the first login argza has seen from this address"
		}
		if s.User == "root" {
			f.Severity = check.High
		}
		f.UntrustedHostText = []string{s.User, s.Host}
		f.Evidence = map[string]string{"user": s.User, "from": s.Host, "terminal": s.Line}
		f.Why = "If this was you (or someone on your team), there's nothing to do: argza won't alert again for " +
			"this person and address. If it wasn't, someone has a password or SSH key that works on this server."
		f.Fix = &check.Fix{Investigate: true, Commands: []string{
			"who -a; last -n 20   # who is on now, and recent logins",
			"sudo pkill -KILL -t " + q(s.Line) + "   # only if it's NOT you: ends that session",
			"# not you? remove unknown keys from ~/.ssh/authorized_keys, change passwords, and read: argza explain SSH-0001",
		}}
		out = append(out, f)
	}
	if len(out) == 0 {
		return []check.Finding{authLogin.Ok("no logins from new addresses")}
	}
	return out
}

func learnLogins(h *host.Host) {
	b, err := h.ReadFile("/run/utmp")
	if err != nil {
		return
	}
	known, err := readKnown("known-logins")
	if err != nil {
		known = map[string]bool{}
	}
	for _, s := range parseUtmp(b) {
		known[loginKey(s)] = true
	}
	writeKnown("known-logins", known)
}

type account struct {
	Name  string
	UID   int
	Shell string
}

func accounts(h *host.Host) ([]account, error) {
	lines, err := h.Lines("/etc/passwd")
	if err != nil {
		return nil, err
	}
	var out []account
	for _, l := range lines {
		f := strings.Split(l, ":")
		if len(f) < 7 || strings.HasPrefix(f[0], "#") {
			continue
		}
		uid := -1
		fmt.Sscan(f[2], &uid)
		out = append(out, account{f[0], uid, f[6]})
	}
	return out, nil
}

func canLogin(a account) bool {
	return !strings.HasSuffix(a.Shell, "nologin") && !strings.HasSuffix(a.Shell, "/false") && a.Shell != "" &&
		!strings.HasSuffix(a.Shell, "/sync")
}

func runNewUsers(h *host.Host) []check.Finding {
	if ok, why := stateReadable(); !ok {
		return []check.Finding{newUserSkip(why)}
	}
	as, err := accounts(h)
	if err != nil {
		return []check.Finding{usrNew.Unknown("cannot read /etc/passwd")}
	}
	known, err := readKnown("known-users")
	if errors.Is(err, fs.ErrPermission) {
		return []check.Finding{newUserSkip("needs sudo to read the accounts the watcher already knows")}
	}
	if err != nil {
		return []check.Finding{usrNew.Ok("recording the accounts that exist now; new ones will be reported")}
	}
	var out []check.Finding
	for _, a := range as {
		if known[a.Name] || a.Name == "argza" { // our own service user, created at install
			continue
		}
		f := usrNew.Base(check.Warn, check.Low) // a package added a system account: worth a note, not a page
		kind := "a system account (no login shell)"
		if canLogin(a) || a.UID >= 1000 {
			f.Severity = check.High
			kind = "an account that can log in (shell " + a.Shell + ")"
		}
		f.Subject = a.Name
		f.Summary = fmt.Sprintf("new account %s (UID %d): %s", a.Name, a.UID, kind)
		f.UntrustedHostText = []string{a.Name, a.Shell}
		f.Evidence = map[string]string{"uid": fmt.Sprint(a.UID), "shell": a.Shell}
		f.Why = "Installing a package or adding a teammate creates accounts, and that's fine. Attackers also add " +
			"an account so they can come back later, so every new one deserves a look."
		f.Fix = &check.Fix{Investigate: true, Commands: []string{
			"id " + q(a.Name) + "; sudo grep -h " + q(a.Name) + " /var/log/auth.log* /var/log/secure* 2>/dev/null | tail   # who created it, when",
			"sudo userdel -r " + q(a.Name) + "   # only if nobody on your team created it",
		}}
		out = append(out, f)
	}
	if len(out) == 0 {
		return []check.Finding{usrNew.Ok(fmt.Sprintf("no new accounts (%d known)", len(known)))}
	}
	return out
}

func learnUsers(h *host.Host) {
	as, err := accounts(h)
	if err != nil {
		return
	}
	m := map[string]bool{}
	for _, a := range as {
		m[a.Name] = true
	}
	writeKnown("known-users", m)
}
