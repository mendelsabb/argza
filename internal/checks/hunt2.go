package checks

// Account and access detections from the security study: system accounts turned into logins (perfctl
// reused "news" with a "nologin " shell, TeamTNT backdoored "games"), password changes (the provider
// console path: reboot to rescue, reset the root password), and SSH keys planted in any account's home
// (perfctl used /var/spool/news/.ssh; 6 of the incidents we read planted keys).

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"

	"github.com/mendelsabb/argza/internal/check"
	"github.com/mendelsabb/argza/internal/host"
)

var (
	usrSysShell = check.Check{ID: "USR-0004", Title: "A system account can log in", Category: "security", Judgment: true}
	authPass    = check.Check{ID: "AUTH-0002", Title: "A password was changed", Category: "security", Judgment: true, Event: true}
	sshKeyNew   = check.Check{ID: "SSH-0003", Title: "An SSH key was added to an account", Category: "security", Judgment: true, Event: true}
)

func init() {
	usrSysShell.Run = runSysShell
	authPass.Run, authPass.Learn = runPassChanged, learnPassChanged
	sshKeyNew.Run, sshKeyNew.Learn = runSSHKeys, learnSSHKeys
	for _, c := range []check.Check{usrSysShell, authPass, sshKeyNew} {
		check.Register(c)
	}
}

// --- USR-0004 -----------------------------------------------------------------------------------------

// Accounts that exist for services or history and should never have a working shell.
var neverLogin = map[string]bool{"daemon": true, "bin": true, "sys": true, "games": true, "man": true, "lp": true,
	"mail": true, "news": true, "uucp": true, "proxy": true, "www-data": true, "backup": true, "list": true,
	"irc": true, "gnats": true, "nobody": true, "operator": true, "ftp": true, "adm": true, "systemd-network": true,
	"systemd-resolve": true, "messagebus": true, "sshd": true, "_apt": true, "nfsnobody": true, "games-data": true}

func runSysShell(h *host.Host) []check.Finding {
	as, err := accounts(h)
	if err != nil {
		return []check.Finding{usrSysShell.Unknown("cannot read /etc/passwd")}
	}
	var out []check.Finding
	for _, a := range as {
		disguised := a.Shell != strings.TrimSpace(a.Shell) // "nologin " looks like nologin and isn't
		if !disguised && !(neverLogin[a.Name] && canLogin(a)) {
			continue
		}
		f := usrSysShell.Base(check.Warn, check.High)
		f.Confidence = "medium"
		f.Subject = a.Name
		f.Summary = fmt.Sprintf("the service account %s can log in — its login shell is %q", a.Name, a.Shell)
		if disguised {
			f.Status, f.Severity, f.Confidence = check.Fail, check.Critical, "high"
			f.Summary = fmt.Sprintf("the service account %s has a trailing space in its shell (%q): it looks disabled (\"nologin\") but still lets someone log in", a.Name, a.Shell)
		}
		f.UntrustedHostText = []string{a.Name, a.Shell}
		f.Why = "Service accounts are background users that run a program, not people — www-data (the user a web " +
			"server runs as), news, games and the like. They should not be able to log in at all (their shell is " +
			"normally \"nologin\"). Attackers hand one a working login shell — sometimes disguised, like \"nologin \" " +
			"with a trailing space — as a quiet way back in that nobody checks."
		f.Fix = &check.Fix{Commands: []string{
			"getent passwd " + q(a.Name) + "; sudo ls -la ~" + a.Name + "/.ssh 2>/dev/null   # its shell and any keys",
			"sudo usermod -s /usr/sbin/nologin " + q(a.Name) + "   # only if nobody on your team set this on purpose",
		}}
		out = append(out, f)
	}
	if len(out) == 0 {
		return []check.Finding{usrSysShell.Ok("system accounts have no login shell")}
	}
	return out
}

// --- AUTH-0002 ----------------------------------------------------------------------------------------
//
// /etc/shadow can't be read without root, but anyone can see when it last changed. If it changed and no
// account was added or removed, someone changed a password (or password settings).

func shadowStamp(h *host.Host) (string, bool) {
	st, err := h.Stat("/etc/shadow")
	if err != nil {
		return "", false
	}
	return fmt.Sprint(st.ModTime().Unix()), true
}

func accountNames(h *host.Host) string {
	as, _ := accounts(h)
	var n []string
	for _, a := range as {
		n = append(n, a.Name)
	}
	sort.Strings(n)
	return strings.Join(n, ",")
}

func runPassChanged(h *host.Host) []check.Finding {
	if ok, why := stateReadable(); !ok {
		return []check.Finding{authPass.Skip(why)}
	}
	stamp, ok := shadowStamp(h)
	if !ok {
		return []check.Finding{authPass.Unknown("cannot see /etc/shadow")}
	}
	known, err := readKnown("shadow-seen")
	if err != nil {
		return []check.Finding{authPass.Ok("recording when passwords last changed; changes will be reported")}
	}
	if known["stamp:"+stamp] {
		return []check.Finding{authPass.Ok("no password changes")}
	}
	if !known["users:"+accountNames(h)] {
		return []check.Finding{authPass.Ok("accounts changed (reported by USR-0003), not just a password")}
	}
	f := authPass.Base(check.Warn, check.Medium)
	f.Confidence = "medium"
	f.Subject = stamp
	when := "just now"
	if st, err := h.Stat("/etc/shadow"); err == nil {
		when = "at " + st.ModTime().Format("15:04")
	}
	f.Summary = "a password (or password setting) was changed " + when + loggedIn(h)
	f.Why = "Changing a password is normal. It is also exactly what someone does after getting in through the " +
		"provider's web console or a rescue boot: they reset root's password and never touch SSH."
	f.Fix = &check.Fix{Commands: []string{
		"sudo grep -h 'password changed\\|chpasswd\\|passwd\\[' /var/log/auth.log /var/log/secure 2>/dev/null | tail   # which account, by whom",
		"last -x | head   # recent logins and reboots",
	}}
	return []check.Finding{f}
}

func learnPassChanged(h *host.Host) {
	if stamp, ok := shadowStamp(h); ok {
		writeKnown("shadow-seen", map[string]bool{"stamp:" + stamp: true, "users:" + accountNames(h): true})
	}
}

// loggedIn lists who is logged in right now, for "who could have done this".
func loggedIn(h *host.Host) string {
	b, err := h.ReadFile("/run/utmp")
	if err != nil {
		return ""
	}
	var who []string
	for _, s := range parseUtmp(b) {
		who = append(who, s.User+" from "+s.Host)
	}
	if len(who) == 0 {
		return " (no terminal session was open; SSH commands without a terminal and provider consoles don't show here)"
	}
	return " (logged in: " + strings.Join(uniq(who), ", ") + ")"
}

// --- SSH-0003 -----------------------------------------------------------------------------------------

// keyFiles lists every authorized_keys file of every account in /etc/passwd (service accounts too).
func keyFiles(h *host.Host) (files []string, owner map[string]string, denied bool) {
	as, err := accounts(h)
	if err != nil {
		return nil, nil, false
	}
	homes := map[string]string{}
	if lines, err := h.Lines("/etc/passwd"); err == nil {
		for _, l := range lines {
			if f := strings.Split(l, ":"); len(f) >= 7 && f[5] != "" && f[5] != "/" && f[5] != "/nonexistent" {
				homes[f[0]] = f[5]
			}
		}
	}
	owner = map[string]string{}
	for _, a := range as {
		home := homes[a.Name]
		if home == "" {
			continue
		}
		for _, name := range []string{"authorized_keys", "authorized_keys2"} {
			p := path.Join(home, ".ssh", name)
			if _, err := h.ReadFile(p); err == nil {
				files = append(files, p)
				owner[p] = a.Name
			} else if errors.Is(err, fs.ErrPermission) {
				denied = true
			}
		}
	}
	return files, owner, denied
}

// fingerprint is what `ssh-keygen -lf` prints: SHA256 of the key blob. The key comment is the
// attacker's text, so we show the fingerprint and type, not the comment.
func fingerprint(line string) (string, bool) {
	f := strings.Fields(line)
	for i, x := range f {
		if strings.HasPrefix(x, "ssh-") || strings.HasPrefix(x, "ecdsa-") || strings.HasPrefix(x, "sk-") {
			if i+1 < len(f) {
				if blob, err := base64.StdEncoding.DecodeString(f[i+1]); err == nil {
					sum := sha256.Sum256(blob)
					return x + " SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]), true
				}
			}
		}
	}
	return "", false
}

func currentKeys(h *host.Host) (map[string]string, bool, bool) {
	files, owner, denied := keyFiles(h)
	keys := map[string]string{} // "user|fingerprint" -> file
	for _, p := range files {
		b, err := h.ReadFile(p)
		if err != nil {
			continue
		}
		for _, l := range strings.Split(string(b), "\n") {
			if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") {
				if fp, ok := fingerprint(t); ok {
					keys[owner[p]+"|"+fp] = p
				}
			}
		}
	}
	return keys, len(files) > 0, denied
}

func runSSHKeys(h *host.Host) []check.Finding {
	if ok, why := stateReadable(); !ok {
		return []check.Finding{sshKeyNew.Skip(why)}
	}
	keys, _, denied := currentKeys(h)
	if denied && len(keys) == 0 {
		return []check.Finding{sshKeyNew.Unknown("SSH key files are private to each account; deep mode lets the watcher read them")}
	}
	known, err := readKnown("known-keys")
	if err != nil {
		return []check.Finding{sshKeyNew.Ok(fmt.Sprintf("recording the %d SSH keys that exist now; new ones will be reported", len(keys)))}
	}
	var out []check.Finding
	for k, p := range keys {
		if known[k] {
			continue
		}
		user, fp, _ := strings.Cut(k, "|")
		f := sshKeyNew.Base(check.Warn, check.High)
		f.Confidence = "high"
		f.Subject = k
		f.Summary = fmt.Sprintf("new SSH key for %s in %s (%s)%s", user, p, fp, loggedIn(h))
		if neverLogin[user] {
			f.Status, f.Severity = check.Fail, check.Critical
			f.Summary = fmt.Sprintf("SSH key added to service account %s (%s): nobody should log in as it", user, p)
		}
		f.UntrustedHostText = []string{p}
		f.Why = "A new key means someone can now log in as this account without a password, from anywhere, for as " +
			"long as the key stays. It's how a teammate gets access, and how an attacker keeps it."
		f.Fix = &check.Fix{Commands: []string{
			"sudo ssh-keygen -lf " + q(p) + "   # every key in the file, with its comment",
			"# not added by your team? remove that line, then look at how they got in: argza explain SSH-0003",
		}}
		out = append(out, f)
	}
	if len(out) == 0 {
		return []check.Finding{sshKeyNew.Ok(fmt.Sprintf("no new SSH keys (%d known)", len(keys)))}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Subject < out[j].Subject })
	return out
}

func learnSSHKeys(h *host.Host) {
	keys, _, denied := currentKeys(h)
	if denied && len(keys) == 0 {
		return // can't see them: don't record an empty list that would make every key look new later
	}
	m := map[string]bool{}
	for k := range keys {
		m[k] = true
	}
	writeKnown("known-keys", m)
}
