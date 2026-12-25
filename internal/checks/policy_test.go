package checks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mendelsabb/argza/internal/check"
	"github.com/mendelsabb/argza/internal/host"
)

const polPasswd = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n" +
	"deploy:x:1000:1000::/home/deploy:/bin/bash\nalice:x:1001:1001::/home/alice:/bin/bash\n"

// 0.0.0.0:22 (root) and 0.0.0.0:8080 (uid 1001) listening, 127.0.0.1:5432 local only
const polTCP = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
	"   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 100 1\n" +
	"   1: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1001        0 101 1\n" +
	"   2: 0100007F:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000   113        0 102 1\n"

func polHost(t *testing.T, conf string) []check.Finding {
	t.Helper()
	h := fixture(t, map[string]string{"/etc/os-release": ubuntu, "/etc/passwd": polPasswd,
		"/proc/net/tcp": polTCP, "/etc/argza/rules.conf": conf})
	return runPolicy(h)
}

func TestRulePortsNamesTheOwner(t *testing.T) {
	fs := polHost(t, "group = web\nports = 22\n")
	if len(fs) != 1 || fs[0].Status != check.Warn || fs[0].Subject != "ports:8080" {
		t.Fatalf("got %+v", fs)
	}
	if s := fs[0].Summary; !strings.Contains(s, "[web]") || !strings.Contains(s, "alice") || strings.Contains(s, "5432") {
		t.Fatalf("summary %q", s)
	}
}

func TestRuleUsersAndQuietWhenKept(t *testing.T) {
	fs := polHost(t, "users = deploy\n")
	if len(fs) != 1 || fs[0].Subject != "users:alice" {
		t.Fatalf("got %+v", fs)
	}
	if fs := polHost(t, "users = deploy alice\nports = 22 8080\n"); len(fs) != 1 || fs[0].Status != check.Pass {
		t.Fatalf("kept rules must be one quiet OK, got %+v", fs)
	}
}

func TestRuleExceptionAcceptsThenExpires(t *testing.T) {
	old := nowFn
	defer func() { nowFn = old }()
	conf := "ports = 22\nexcept = ports 8080 until 2027-01-10 load test\n"
	nowFn = func() time.Time { return time.Date(2027, 1, 5, 12, 0, 0, 0, time.Local) }
	if fs := polHost(t, conf); fs[0].Status != check.Pass {
		t.Fatalf("an active exception must keep it quiet, got %+v", fs)
	}
	nowFn = func() time.Time { return time.Date(2027, 1, 12, 12, 0, 0, 0, time.Local) }
	if fs := polHost(t, conf); fs[0].Status != check.Warn {
		t.Fatalf("after the end date it must alert again, got %+v", fs)
	}
}

func TestNoRulesFileIsSkipped(t *testing.T) {
	h := fixture(t, map[string]string{"/etc/os-release": ubuntu})
	if got := statuses(runPolicy(h)); got != "skipped" {
		t.Fatalf("got %s", got)
	}
}

func TestBadRulesLineIsShown(t *testing.T) {
	fs := polHost(t, "ports = 22 8080\nfirewal = required\n")
	if len(fs) != 1 || fs[0].Severity != check.Medium || !strings.Contains(fs[0].Summary, "firewal") {
		t.Fatalf("got %+v", fs)
	}
}

func TestRuleBreakWhoIsDecidedOnceAtFirstSight(t *testing.T) {
	old := nowFn
	defer func() { nowFn = old }()
	root, state := t.TempDir(), t.TempDir()
	check.StateDir = state
	now := time.Now()
	nowFn = func() time.Time { return now }
	files := map[string]string{"/etc/os-release": ubuntu, "/etc/passwd": polPasswd, "/proc/net/tcp": polTCP,
		"/etc/argza/rules.conf": "ports = 22\n",
		"/var/log/auth.log":     now.Add(-time.Minute).Format(time.RFC3339Nano) + " h sudo: alice : TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/python3 -m http.server 8080\n"}
	h := fixtureAt(t, root, files)
	// first watcher round: 8080 was already open, so nobody is named
	if fs := runPolicy(h); strings.Contains(fs[0].Summary, "auth.log shows") {
		t.Fatalf("a break present at start must not name anyone: %s", fs[0].Summary)
	}
	learnPolicy(h)
	if fs := runPolicy(h); strings.Contains(fs[0].Summary, "auth.log shows") {
		t.Fatalf("still the old break: %s", fs[0].Summary)
	}
	// a new break appears: users = deploy, and alice can log in; useradd ran just before
	writeAt(t, root, "/etc/argza/rules.conf", "ports = 22 8080\nusers = deploy\n")
	writeAt(t, root, "/var/log/auth.log", now.Add(-30*time.Second).Format(time.RFC3339Nano)+" h sudo: bob : TTY=pts/2 ; PWD=/ ; USER=root ; COMMAND=/usr/sbin/useradd -m -s /bin/bash alice\n")
	fs := runPolicy(h)
	if len(fs) != 1 || !strings.Contains(fs[0].Summary, "auth.log shows bob ran sudo /usr/sbin/useradd") {
		t.Fatalf("new break should name bob: %+v", fs)
	}
	learnPolicy(h)
	// later, someone else runs sudo: the remembered name stays
	writeAt(t, root, "/var/log/auth.log", now.Format(time.RFC3339Nano)+" h sudo: carol : TTY=pts/3 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/usermod -aG adm alice\n")
	if fs := runPolicy(h); !strings.Contains(fs[0].Summary, "bob") || strings.Contains(fs[0].Summary, "carol") {
		t.Fatalf("who must not change after first sight: %s", fs[0].Summary)
	}
}

func fixtureAt(t *testing.T, root string, files map[string]string) *host.Host {
	t.Helper()
	for p, c := range files {
		writeAt(t, root, p, c)
	}
	return host.New(root, filepath.Join(root, "proc"))
}

func writeAt(t *testing.T, root, p, c string) {
	t.Helper()
	full := filepath.Join(root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
		t.Fatal(err)
	}
}
