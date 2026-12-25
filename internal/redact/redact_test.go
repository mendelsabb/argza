package redact

import (
	"strings"
	"testing"
)

// Planted secrets: none of these values may survive redaction. All are fake; token-shaped ones are
// split with + so secret scanners (GitHub push protection, gitleaks) never see a token in the source. The same corpus is used by
// test/run.sh against every real output format.
var corpus = map[string]string{
	"aws":         "key AKIAIOSFODNN7EXAMPLE here",
	"github":      "token gh" + "p_0123456789abcdefghijABCDEFGHIJ0123456789",
	"slack":       "xox" + "b-123456789012-abcdefghijklmn",
	"stripe":      "sk_" + "live_51HxxxxABCDEFGHIJKLMNOP",
	"jwt":         "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
	"pem":         "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----",
	"url":         "postgres://app:hunter2-super-secret@db:5432/app",
	"kv":          "DB_PASSWORD=hunter2-super-secret",
	"kvquoted":    `api_key: "zz9-plural-z-alpha"`,
	"mysql":       "mysql -u root -phunter2-super-secret mydb",
	"highentropy": "token Zx9Qm2Lp7Rv4Tn8Ws1Yk6Hd3Gf5Jb0Ca",
	"slackhook":   "curl -d x https://hooks.slack" + ".com/services/T0AAAAAAA/B0BBBBBBB/supersecretslackpath42",
	"discordhook": "https://discord" + ".com/api/webhooks/123456789012345678/discordsecretpartXYZ_-abc",
	"telegram":    "https://api.telegram" + ".org/bot123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw/sendMessage",
	"hex":         "X-Api-Key 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b",
	"jsonpw":      `{"password": "hunter2-super-secret", "user": "app"}`,
	"sshpass":     "sshpass -p hunter2-super-secret ssh deploy@10.0.0.5",
	"rediscli":    "redis-cli -h 10.0.0.7 -a hunter2-super-secret ping",
	"mysqlpw":     "mysql -u root --password hunter2-super-secret -e 'show databases'",
	"curlu":       "curl -u admin:hunter2-super-secret https://grafana.local/api",
	"htpasswd":    "htpasswd -b /etc/nginx/.htpasswd admin hunter2-super-secret",
	"chpasswd":    "sh -c 'echo dev:hunter2-super-secret | chpasswd'",
	"wgetpw":      "wget --http-password=hunter2-super-secret https://x.local/f",
}

var secretValues = []string{"AKIAIOSFODNN7EXAMPLE", "ghp_0123456789", "xoxb-1234", "sk_live_51", "eyJhbGci",
	"MIIEowIBAAKCAQEA", "hunter2-super-secret", "zz9-plural-z-alpha", "Zx9Qm2Lp7Rv4Tn8Ws1Yk6Hd3Gf5Jb0Ca",
	"supersecretslackpath42", "discordsecretpartXYZ", "AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw", "9f86d081884c7d659a2feaa0c55ad015"}

func TestCorpusIsRedacted(t *testing.T) {
	for name, in := range corpus {
		out := String(in)
		for _, s := range secretValues {
			if strings.Contains(out, s) {
				t.Errorf("%s: %q leaked in %q", name, s, out)
			}
		}
	}
}

// Ordinary text argza itself prints must not be mangled.
func TestNoFalsePositives(t *testing.T) {
	keep := []string{
		"sudo dpkg-reconfigure -plow unattended-upgrades",
		"ssh -p 2222 deploy@10.0.0.5", "curl -u admin https://x.local", "redis-cli -h 10.0.0.7 ping",
		"change NOPASSWD: ALL to ALL", "ubuntu ALL=(ALL) NOPASSWD:ALL", "passwd: files systemd", "PasswordAuthentication no",
		"sudo du -xh --max-depth=2 /var/lib/docker/overlay2 2>/dev/null | sort -h",
		"PasswordAuthentication is yes, set in /etc/ssh/sshd_config.d/50-cloud-init.conf",
		"sudo chmod 600 /var/www/app/.env",
		"unattended-upgrades is installed and enabled",
	}
	for _, s := range keep {
		if got := String(s); got != s {
			t.Errorf("changed %q -> %q", s, got)
		}
	}
}

func TestStripsTerminalAndAIInjection(t *testing.T) {
	got := String("evil\x1b[31mred\x1b[0m\x07name")
	if strings.ContainsAny(got, "\x1b\x07") {
		t.Fatalf("control chars kept: %q", got)
	}
}

func TestStripInvisibleText(t *testing.T) {
	in := "miner\u200b.sh\u202e\U000E0049\U000E0047\U000E004E\u2028ok"
	if got := StripControl(in); got != "miner.shok" {
		t.Fatalf("got %q", got)
	}
}

// Text is masked when it's read and again before it's sent: a second pass must change nothing.
func TestRedactTwiceIsSameAsOnce(t *testing.T) {
	for name, in := range corpus {
		once := String(in)
		if twice := String(once); twice != once {
			t.Errorf("%s: once %q, twice %q", name, once, twice)
		}
	}
}
