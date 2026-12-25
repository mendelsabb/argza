// Package redact is the safety net every outgoing string passes through. Checks are built to never
// collect secrets in the first place; this catches anything that slips through anyway.
package redact

import (
	"fmt"
	"math"
	"regexp"
	"strings"
	"unicode"
)

var patterns = []*regexp.Regexp{
	regexp.MustCompile(`(?:AKIA|ASIA)[0-9A-Z]{16}`),
	regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{30,}`),
	regexp.MustCompile(`github_pat_[A-Za-z0-9_]{40,}`),
	regexp.MustCompile(`xox[abposr]-[A-Za-z0-9-]{10,}`),
	regexp.MustCompile(`(?:sk|rk)_live_[A-Za-z0-9]{16,}`),
	regexp.MustCompile(`sk-[A-Za-z0-9_-]{20,}`),
	regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`),
	regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)`),
	regexp.MustCompile(`AIza[0-9A-Za-z_-]{35}`),
	// alert webhooks and bot tokens: the token is in the URL path, which the generic rules skip
	regexp.MustCompile(`hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9/_-]+`),
	regexp.MustCompile(`discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+`),
	regexp.MustCompile(`bot[0-9]{6,}:[A-Za-z0-9_-]{30,}`),
	regexp.MustCompile(`(?i)\b[0-9a-f]{32,}\b`), // hex API keys / tokens (also hides long hashes; acceptable)
}

// user:pass@ in URLs
var urlCreds = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^:/\s@]+:)([^@\s/]+)(@)`)

// key=value / key: value where the key looks sensitive
var kv = regexp.MustCompile(`(?i)\b([a-z0-9_.-]*(?:pass(?:word|wd)?|secret|token|api[_-]?key|auth|cred|cookie|session)[a-z0-9_.-]*"?\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s,}]+)`)

// -pSECRET, only after a MySQL/MariaDB client (plain -p is a common flag elsewhere, e.g. -plow)
var dashP = regexp.MustCompile(`((?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump)\b[^\n]*?\s-p)(\S{3,})`)

// Passwords on other command lines (sudo commands now reach alerts): sshpass -p X, redis-cli -a X,
// mysql --password X, curl -u user:X, htpasswd -b file user X, and "user:X" piped into chpasswd.
var cmdSecrets = []*regexp.Regexp{
	regexp.MustCompile(`(\bsshpass\b[^\n]*?\s-p\s*)(\S+)`),
	regexp.MustCompile(`(\b(?:redis-cli|keydb-cli|valkey-cli)\b[^\n]*?\s(?:-a|--pass)\s+)(\S+)`),
	regexp.MustCompile(`(\b(?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump)\b[^\n]*?\s--password\s+)(\S+)`),
	regexp.MustCompile(`(\b(?:curl|wget)\b[^\n]*?\s(?:-u|--user)[\s=]+[^\s:]+:)([^\s]+)`),
	regexp.MustCompile(`(\bwget\b[^\n]*?\s--(?:http-)?password[\s=]+)(\S+)`),
	regexp.MustCompile(`(\bhtpasswd\b[^\n]*?\s-\w*b\w*\s+\S+\s+\S+\s+)(\S+)`),
	regexp.MustCompile(`(\becho\s+['"]?[a-z_][a-z0-9_-]*:)([^\s'"|]+)(['"]?\s*\|\s*(?:sudo\s+)?chpasswd)`),
}

var longToken = regexp.MustCompile(`[A-Za-z0-9+/_=-]{24,}`)

func mask(s string) string { return fmt.Sprintf("[REDACTED len=%d]", len(s)) }

// String redacts secrets and strips control characters.
func String(s string) string {
	s = StripControl(s)
	for _, p := range patterns {
		s = p.ReplaceAllStringFunc(s, mask)
	}
	s = urlCreds.ReplaceAllStringFunc(s, func(m string) string {
		g := urlCreds.FindStringSubmatch(m)
		return g[1] + mask(g[2]) + g[3]
	})
	s = kv.ReplaceAllStringFunc(s, func(m string) string {
		g := kv.FindStringSubmatch(m)
		if strings.HasPrefix(g[2], "[REDACTED") || notSecretKey(g[1], g[2]) {
			return m
		}
		return g[1] + mask(strings.Trim(g[2], `"'`))
	})
	s = dashP.ReplaceAllStringFunc(s, func(m string) string {
		g := dashP.FindStringSubmatch(m)
		if strings.HasPrefix(g[2], "[REDACTED") {
			return m // already masked: String must give the same result however many times it runs
		}
		return g[1] + mask(g[2])
	})
	for _, re := range cmdSecrets {
		s = re.ReplaceAllStringFunc(s, func(m string) string {
			g := re.FindStringSubmatch(m)
			if strings.HasPrefix(g[2], "[REDACTED") {
				return m
			}
			tail := ""
			if len(g) > 3 {
				tail = g[3]
			}
			return g[1] + mask(g[2]) + tail
		})
	}
	s = longToken.ReplaceAllStringFunc(s, func(m string) string {
		if strings.Contains(m, "/") && !strings.ContainsAny(m, "+=") {
			return m // paths
		}
		if entropy(m) >= 4.0 {
			return mask(m)
		}
		return m
	})
	return s
}

// StripControl removes ANSI escapes and control characters (keeps newline and tab).
var ansi = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07`)

func StripControl(s string) string {
	s = ansi.ReplaceAllString(s, "")
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return -1
		}
		// invisible text an AI model still reads, or that reorders what a person sees: zero-width and bidi
		// controls, Unicode tag characters (U+E0000 block), line/paragraph separators
		if unicode.Is(unicode.Cf, r) || r == 0x2028 || r == 0x2029 {
			return -1
		}
		return r
	}, s)
}

func entropy(s string) float64 {
	if s == "" {
		return 0
	}
	counts := map[rune]float64{}
	for _, r := range s {
		counts[r]++
	}
	var e float64
	n := float64(len([]rune(s)))
	for _, c := range counts {
		p := c / n
		e -= p * math.Log2(p)
	}
	return e
}

// notSecretKey spots well-known config words that look like "password: value" but hold no secret:
// sudoers "NOPASSWD: ALL", nsswitch "passwd: files systemd", PAM's "auth required", "PasswordAuthentication no".
func notSecretKey(key, val string) bool {
	k := strings.ToLower(strings.TrimRight(strings.TrimSpace(key), `"=: `))
	v := strings.ToLower(strings.Trim(val, `"'`))
	if k == "nopasswd" {
		return true
	}
	switch v {
	case "all", "none", "files", "compat", "systemd", "sss", "required", "true", "false", "yes", "no":
		return true
	}
	return false
}
