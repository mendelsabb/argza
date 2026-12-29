package checks

import (
	"io/fs"
	"regexp"
	"sort"
	"strings"

	"github.com/mendelsabb/argza/internal/check"
	"github.com/mendelsabb/argza/internal/host"
)

var secReadable = check.Check{ID: "SEC-0001", Title: "Secret files readable by every user", Category: "security"}

func init() {
	secReadable.Run = runSecReadable
	check.Register(secReadable)
}

func looksSecret(name string) bool {
	return strings.HasPrefix(name, ".env") && !strings.HasSuffix(name, ".example") && !strings.HasSuffix(name, ".sample") ||
		strings.HasSuffix(name, ".pem") && !strings.Contains(name, "cert") && !strings.Contains(name, "chain") ||
		strings.HasSuffix(name, ".key") || strings.HasPrefix(name, "ssh_host_") && strings.HasSuffix(name, "_key") ||
		strings.HasPrefix(name, "id_") && !strings.HasSuffix(name, ".pub") ||
		name == ".git-credentials" || name == ".pgpass" || name == ".netrc" ||
		// crypto wallets and keystores: a readable one of these on a cloud box is a drained wallet
		name == "wallet.dat" || strings.HasSuffix(name, ".keystore") || strings.HasSuffix(name, ".mnemonic") ||
		strings.HasSuffix(name, ".seed") || gethKeystore.MatchString(name) ||
		// cloud / registry / IaC credentials
		name == ".npmrc" || name == ".pypirc" || name == ".dockercfg" || name == ".terraformrc"
}

// gethKeystore matches an Ethereum (geth) keystore file: UTC--<timestamp>--<40 hex address>.
var gethKeystore = regexp.MustCompile(`^UTC--.*--[0-9a-fA-F]{40}$`)

// secretPath flags files that are only secret because of where they sit: a bare name like "credentials"
// or "config" is matched only under the tool's own dot-directory, so a random config file isn't flagged.
func secretPath(p string) bool {
	for _, suf := range []string{
		"/.aws/credentials", "/.kube/config", "/.docker/config.json",
		"/.config/gcloud/application_default_credentials.json",
	} {
		if strings.HasSuffix(p, suf) {
			return true
		}
	}
	return strings.HasSuffix(p, ".kubeconfig")
}

var skipDirs = map[string]bool{"node_modules": true, ".git": true, "vendor": true, "proc": true, "sys": true,
	".cache": true, "site-packages": true, "__pycache__": true}

// runSecReadable only looks at metadata (stat). It never opens these files.
func runSecReadable(h *host.Host) []check.Finding {
	var hits []string
	wr := h.WalkReport([]string{"/var/www", "/srv", "/opt", "/home", "/root", "/etc/ssl/private", "/etc/ssh", "/app"}, 5, 50000,
		func(name string) bool { return skipDirs[name] },
		func(p string, e fs.DirEntry) {
			if e.IsDir() || !(looksSecret(e.Name()) || secretPath(p)) {
				return
			}
			if st, err := h.Stat(p); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o004 != 0 {
				hits = append(hits, p)
			}
		})
	complete := wr.Complete
	if len(hits) == 0 {
		if b := blindSpot(secReadable, "no readable secret found in the part scanned", wr.Denied, complete); b != nil {
			return []check.Finding{*b}
		}
		return []check.Finding{secReadable.Ok("no world-readable .env files or private keys in the usual app folders")}
	}
	sort.Strings(hits)
	f := secReadable.Base(check.Fail, check.High)
	f.Why = "Any compromised service or user account can read these: database passwords, API keys, private keys, " +
		"crypto wallets, cloud credentials. If one sits under a web root, the whole internet may be able to " +
		"download it. argza only checked the permissions; it did not open the files."
	f.Fix = &check.Fix{Commands: []string{"sudo chmod 600 <file>",
		"# then give it to the account the app runs as (not root), so only the app can read it. That user is the User= line of its service (systemctl cat <service>), or whoever owns the app's other files (stat -c '%U' the app folder). Then: sudo chown THATUSER <file>",
		"# if a file was ever web-reachable or committed to git, rotate the secrets inside it — chmod doesn't un-leak what already leaked"},
		Verify: "stat -c '%a %U %n' <file>   # expect 600 or 640", Undo: "sudo chmod 644 <file>"}
	return withBlindSpots(secReadable, check.FillFix(check.Split(f, hits, func(p string) string { return p + " can be read by any user on this server" }), "<file>"), wr.Denied, complete)
}
