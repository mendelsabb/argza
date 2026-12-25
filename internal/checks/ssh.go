package checks

import (
	"errors"
	"io/fs"
	"path"
	"strings"

	"github.com/mendelsabb/argza/internal/check"
	"github.com/mendelsabb/argza/internal/host"
)

var sshPassword = check.Check{ID: "SSH-0001", Title: "SSH accepts passwords", Category: "security"}
var sshRoot = check.Check{ID: "SSH-0002", Title: "SSH allows root to log in with a password", Category: "security"}

func init() {
	sshPassword.Run = runSSHPassword
	sshRoot.Run = runSSHRoot
	check.Register(sshPassword)
	check.Register(sshRoot)
}

type sshVal struct{ value, file string }

// sshdConfig resolves global settings the way sshd does: Include is expanded in place, the first value
// seen for a keyword wins, and settings inside Match blocks are conditional so they are ignored here.
func sshdConfig(h *host.Host) (map[string]sshVal, error) {
	out := map[string]sshVal{}
	var walk func(file string, depth int) error
	walk = func(file string, depth int) error {
		if depth > 8 {
			return nil
		}
		lines, err := h.SystemLines(file)
		if err != nil {
			return err
		}
		inMatch := false
		for _, l := range lines {
			l = strings.TrimSpace(l)
			if l == "" || strings.HasPrefix(l, "#") {
				continue
			}
			f := strings.Fields(strings.Replace(l, "=", " ", 1))
			if len(f) < 2 {
				continue
			}
			key := strings.ToLower(f[0])
			if key == "match" {
				inMatch = !(len(f) == 2 && strings.EqualFold(f[1], "all"))
				continue
			}
			if key == "include" {
				for _, pat := range f[1:] {
					if !path.IsAbs(pat) {
						pat = "/etc/ssh/" + pat
					}
					for _, inc := range h.Glob(pat) {
						// An unreadable drop-in may hold the setting that wins: never guess past it.
						if err := walk(inc, depth+1); err != nil {
							return err
						}
					}
				}
				continue
			}
			if inMatch {
				continue
			}
			if _, set := out[key]; !set {
				out[key] = sshVal{strings.ToLower(strings.Trim(f[1], `"`)), file}
			}
		}
		return nil
	}
	err := walk("/etc/ssh/sshd_config", 0)
	return out, err
}

func sshPrecheck(h *host.Host, c check.Check) (map[string]sshVal, *check.Finding) {
	if !h.Exists("/etc/ssh/sshd_config") && !h.Exists("/usr/sbin/sshd") {
		f := c.Skip("OpenSSH server is not installed")
		return nil, &f
	}
	cfg, err := sshdConfig(h)
	if err != nil {
		var f check.Finding
		if errors.Is(err, fs.ErrPermission) {
			f = c.Unknown("sshd_config is not readable by this user; run in deep mode or with sudo")
		} else if errors.Is(err, fs.ErrNotExist) {
			f = c.Skip("no /etc/ssh/sshd_config")
		} else {
			f = c.Unknown("cannot read sshd_config")
		}
		return nil, &f
	}
	return cfg, nil
}

const sshLockout = "Keep your current SSH session open and test a new login from a second terminal " +
	"before closing it. Make sure your key login works first."

func sshReload(h *host.Host) string {
	if h.OS.Family() == "debian" {
		return "sudo sshd -t && sudo systemctl reload ssh"
	}
	return "sudo sshd -t && sudo systemctl reload sshd"
}

func runSSHPassword(h *host.Host) []check.Finding {
	cfg, skip := sshPrecheck(h, sshPassword)
	if skip != nil {
		return []check.Finding{*skip}
	}
	v, set := cfg["passwordauthentication"]
	if set && v.value == "no" {
		return []check.Finding{sshPassword.Ok("password login is off (" + v.file + ")")}
	}
	f := sshPassword.Base(check.Fail, check.High)
	if set {
		f.Summary = "PasswordAuthentication is yes, set in " + v.file
		f.UntrustedHostText = []string{v.file}
		f.Evidence = map[string]string{"setting": "PasswordAuthentication yes", "file": v.file}
		if strings.Contains(v.file, "sshd_config.d/") {
			f.Why = "A drop-in file is overriding your main config: sshd uses the first value it reads and drop-ins " +
				"are read first. Cloud images often ship 50-cloud-init.conf with this exact line. "
		}
	} else {
		f.Summary = "PasswordAuthentication is not set, and the OpenSSH default is yes"
		f.Evidence = map[string]string{"setting": "PasswordAuthentication (default yes)"}
	}
	f.Why += "Bots try passwords against every public SSH server all day. With keys only, guessing is impossible."
	f.Fix = &check.Fix{
		Commands: []string{
			`printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\n' | sudo tee /etc/ssh/sshd_config.d/00-hardening.conf`,
			sshReload(h),
		},
		Verify:  `sudo sshd -T | grep -Ei '^(passwordauthentication|kbdinteractiveauthentication) '`,
		Undo:    "sudo rm /etc/ssh/sshd_config.d/00-hardening.conf && " + strings.TrimPrefix(sshReload(h), "sudo sshd -t && "),
		Warning: sshLockout + " The 00- prefix makes this file win over 50-cloud-init.conf.",
	}
	return []check.Finding{f}
}

func runSSHRoot(h *host.Host) []check.Finding {
	cfg, skip := sshPrecheck(h, sshRoot)
	if skip != nil {
		return []check.Finding{*skip}
	}
	v, set := cfg["permitrootlogin"]
	pw := cfg["passwordauthentication"]
	if !set || v.value != "yes" {
		return []check.Finding{sshRoot.Ok("root cannot log in with a password")}
	}
	sev := check.High
	if pw.value == "no" {
		sev = check.Low // root allowed, but only with keys since passwords are off globally
	}
	f := sshRoot.Base(check.Fail, sev)
	f.Summary = "PermitRootLogin is yes, set in " + v.file
	f.UntrustedHostText = []string{v.file}
	f.Evidence = map[string]string{"setting": "PermitRootLogin yes", "file": v.file}
	f.Why = "root is the one username every attacker knows. If it can log in with a password, a single guessed " +
		"password owns the whole server."
	f.Fix = &check.Fix{
		Commands: []string{
			`echo 'PermitRootLogin prohibit-password' | sudo tee /etc/ssh/sshd_config.d/01-root.conf`,
			sshReload(h),
		},
		Verify:  `sudo sshd -T | grep -i '^permitrootlogin'`,
		Undo:    "sudo rm /etc/ssh/sshd_config.d/01-root.conf and reload sshd",
		Warning: sshLockout + " If you log in as root today, create a sudo user with your key first.",
	}
	return []check.Finding{f}
}
