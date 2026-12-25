package checks

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mendelsabb/argza/internal/check"
	"github.com/mendelsabb/argza/internal/host"
)

func TestParseSudoLines(t *testing.T) {
	now := time.Date(2026, 12, 24, 18, 0, 0, 0, time.Local)
	good := []string{
		"2026-12-24T17:13:08.123456+02:00 web-3 sudo:      dev : TTY=pts/0 ; PWD=/home/dev ; USER=root ; COMMAND=/usr/bin/vim /etc/nginx/nginx.conf",
		"Dec 24 17:13:08 web-3 sudo:      dev : TTY=pts/0 ; PWD=/home/dev ; USER=root ; COMMAND=/usr/bin/vim /etc/nginx/nginx.conf",
		"Dec 24 17:14:00 web-3 sudo:      dev : TTY=pts/0 ; PWD=/home/dev ; USER=postgres ; COMMAND=/usr/bin/psql -c select 1 ; drop table x",
		"Dec 24 17:15:00 web-3 sudo:   deploy : PWD=/home/deploy ; USER=root ; COMMAND=/bin/sh -c echo BECOME-SUCCESS-abcdefgh ; /usr/bin/python3 /tmp/ansible-tmp/x.py",
		"Dec 24 17:16:00 web-3 sudo:      dev : TTY=pts/0 ; PWD=/home/dev ; USER=root ; COMMAND=/usr/bin/mysql -uroot -pS3cretPassw0rd -e show databases",
	}
	var cs []sudoCmd
	for _, l := range good {
		c, ok := parseSudoLine(l, now)
		if !ok {
			t.Fatalf("not parsed: %s", l)
		}
		cs = append(cs, c)
	}
	if cs[0].User != "dev" || cs[0].Cmd != "/usr/bin/vim /etc/nginx/nginx.conf" || cs[1].When.Hour() != 17 {
		t.Fatalf("got %+v / %+v", cs[0], cs[1])
	}
	if cs[2].As != "postgres" || !strings.Contains(cs[2].Cmd, "drop table x") {
		t.Fatalf("COMMAND with ' ; ' inside must be kept whole: %+v", cs[2])
	}
	if !cs[3].Ansible || !strings.Contains(cs[3].String(), "Ansible task") {
		t.Fatalf("ansible: %+v", cs[3])
	}
	if strings.Contains(cs[4].String(), "S3cretPassw0rd") {
		t.Fatalf("password leaked: %s", cs[4].String())
	}
	if _, ok := parseSudoLine("Dec 24 17:40:00 web-3 sudo: mendelsabb : TTY=pts/0 ; PWD=/home/m ; USER=root ; COMMAND=/usr/local/bin/argza scan --json", now); ok {
		t.Fatal("argza's own runs must not be counted")
	}
	for _, l := range []string{
		"Dec 24 17:13:08 web-3 sudo:      dev : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/dev ; USER=root ; COMMAND=/bin/bash",
		"Dec 24 17:13:08 web-3 sudo:      eve : user NOT in sudoers ; TTY=pts/0 ; PWD=/home/eve ; USER=root ; COMMAND=/bin/bash",
		"Dec 24 17:13:08 web-3 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by dev(uid=1000)",
		"Dec 24 17:13:08 web-3 sshd[812]: Accepted publickey for dev",
	} {
		if _, ok := parseSudoLine(l, now); ok {
			t.Fatalf("must not count as a command that ran: %s", l)
		}
	}
}

func TestWhoDidPrefersAMatchAndWholeWords(t *testing.T) {
	at := time.Date(2026, 12, 24, 17, 20, 0, 0, time.Local)
	c := func(min int, cmd string) sudoCmd {
		return sudoCmd{When: at.Add(time.Duration(min) * time.Minute), User: "u", Cmd: cmd}
	}
	cmds := []sudoCmd{c(-10, "python3 -m http.server 8080"), c(-1, "cat /dev/null"), c(0, "ls /tmp")}
	if a := whoDid(cmds, at, []string{"8080"}, true); !a.Matched || !strings.Contains(a.Cmd.Cmd, "8080") {
		t.Fatalf("got %+v", a)
	}
	if a := whoDid(cmds, at, []string{"dev"}, true); a.Matched || a.Cmd == nil || a.Cmd.Cmd != "ls /tmp" {
		t.Fatalf("'dev' must not match /dev/null; want the closest command, got %+v", a)
	}
	if a := whoDid([]sudoCmd{c(-1, "nc -l 18080")}, at, []string{"8080"}, true); a.Matched {
		t.Fatal("8080 must not match 18080")
	}
	if a := whoDid(cmds, at.Add(time.Hour), []string{"8080"}, true); a.Cmd != nil {
		t.Fatal("commands an hour old explain nothing")
	}
	if a := whoDid(cmds, at, []string{"dev"}, false); a.Cmd != nil {
		t.Fatal("without a match, rule breaks get no name")
	}
	if !mentions("vim /etc/nginx/sites-enabled/shop", "/etc/nginx/") || !mentions("useradd -m dev", "dev") {
		t.Fatal("folder and account matches")
	}
}

func TestManagedFileHandEditNamesTheSudoCommand(t *testing.T) {
	old := nowFn
	defer func() { nowFn = old }()
	root, state := t.TempDir(), t.TempDir()
	check.StateDir = state
	w := func(p, c string) {
		os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755)
		os.WriteFile(filepath.Join(root, p), []byte(c), 0o644)
	}
	w("/etc/argza/rules.conf", "group = web\nmanaged = /etc/nginx/ /etc/ssh/sshd_config\nmanaged_by = deploy\n")
	w("/etc/nginx/nginx.conf", "worker_processes 2;\n")
	w("/etc/nginx/sites-enabled/shop", "server {}\n")
	w("/etc/ssh/sshd_config", "PasswordAuthentication no\n")
	h := host.New(root, filepath.Join(root, "proc"))
	if fs := runManaged(h); fs[0].Status != check.Pass || !strings.Contains(fs[0].Summary, "recording 3") {
		t.Fatalf("first run records: %+v", fs)
	}
	learnManaged(h)
	if fs := runManaged(h); fs[0].Status != check.Pass {
		t.Fatalf("unchanged: %+v", fs)
	}
	// dev edits nginx.conf by hand; deploy (Ansible) changes sshd_config; someone adds a site
	time.Sleep(10 * time.Millisecond)
	w("/etc/nginx/nginx.conf", "worker_processes 8;\n")
	w("/etc/ssh/sshd_config", "PasswordAuthentication no\nMaxAuthTries 3\n")
	w("/etc/nginx/sites-enabled/new", "server {}\n")
	now := time.Now()
	nowFn = func() time.Time { return now }
	ts := now.Add(-30 * time.Second).Format(time.RFC3339Nano)
	w("/var/log/auth.log", ts+" web-3 sudo:      dev : TTY=pts/0 ; PWD=/home/dev ; USER=root ; COMMAND=/usr/bin/vim /etc/nginx/nginx.conf\n"+
		ts+" web-3 sudo:   deploy : PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/cp /tmp/x /etc/ssh/sshd_config\n")
	fs := runManaged(h)
	got := map[string]string{}
	for _, f := range fs {
		got[f.Subject] = f.Summary
	}
	if len(got) != 2 {
		t.Fatalf("want nginx.conf and the new site (sshd_config was deploy's), got %v", got)
	}
	if s := got["/etc/nginx/nginx.conf"]; !strings.Contains(s, "dev ran sudo /usr/bin/vim /etc/nginx/nginx.conf") || !strings.Contains(s, "[web]") {
		t.Fatalf("nginx.conf: %q", s)
	}
	if s := got["/etc/nginx/sites-enabled/new"]; !strings.Contains(s, "was created") {
		t.Fatalf("new site: %q", s)
	}
	learnManaged(h)
	os.Remove(filepath.Join(root, "/etc/nginx/sites-enabled/new"))
	if fs := runManaged(h); len(fs) != 1 || !strings.Contains(fs[0].Summary, "was deleted") {
		t.Fatalf("deleted: %+v", fs)
	}
}

func TestRealAnsibleIsExpectedButAHandEditBesideItIsNot(t *testing.T) {
	at := time.Date(2026, 12, 24, 17, 20, 0, 0, time.Local)
	become := sudoCmd{When: at.Add(-3 * time.Second), User: "deploy", Ansible: true,
		Cmd: "/bin/sh -c echo BECOME-SUCCESS-abc ; /usr/bin/python3 /home/deploy/.ansible/tmp/x/AnsiballZ_lineinfile.py"}
	exp := map[string]bool{"deploy": true}
	if !byConfigManagement([]sudoCmd{become}, at, "/etc/nginx/nginx.conf", exp) {
		t.Fatal("an Ansible run by deploy just before the change is expected")
	}
	hand := sudoCmd{When: at.Add(-10 * time.Second), User: "dev", Cmd: "/usr/bin/vim /etc/nginx/nginx.conf"}
	if byConfigManagement([]sudoCmd{hand, become}, at, "/etc/nginx/nginx.conf", exp) {
		t.Fatal("dev's hand edit next to an Ansible run must still alert")
	}
	if byConfigManagement(nil, at, "/etc/nginx/nginx.conf", exp) {
		t.Fatal("no sudo at all is not proof it was config management")
	}
}

func TestAddingAManagedFolderIsNotABurstOfCreated(t *testing.T) {
	root, state := t.TempDir(), t.TempDir()
	check.StateDir = state
	w := func(p, c string) {
		os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755)
		os.WriteFile(filepath.Join(root, p), []byte(c), 0o644)
	}
	w("/etc/argza/rules.conf", "managed = /etc/nginx/\n")
	w("/etc/nginx/nginx.conf", "x\n")
	for _, f := range []string{"a", "b", "c", "d"} {
		w("/etc/ssh/sshd_config.d/"+f+".conf", "x\n")
	}
	h := host.New(root, filepath.Join(root, "proc"))
	runManaged(h)
	learnManaged(h)
	w("/etc/argza/rules.conf", "managed = /etc/nginx/ /etc/ssh/\n")
	fs := runManaged(h)
	if len(fs) != 1 || fs[0].Subject != "managed list" || !strings.Contains(fs[0].Summary, "added /etc/ssh/") {
		t.Fatalf("want one 'managed list changed', got %+v", fs)
	}
	learnManaged(h)
	if fs := runManaged(h); fs[0].Status != check.Pass {
		t.Fatalf("after the new baseline: %+v", fs)
	}
	w("/etc/argza/rules.conf", "managed = /etc/ssh/\n")
	if fs := runManaged(h); len(fs) != 1 || !strings.Contains(fs[0].Summary, "removed /etc/nginx/") {
		t.Fatalf("removing a folder is not 'deleted' files: %+v", fs)
	}
}

func TestJournalOnlySystemsSaySo(t *testing.T) {
	h := fixture(t, map[string]string{"/etc/os-release": ubuntu})
	if _, _, missing := sudoLogWhere(h, time.Now()); !missing {
		t.Fatal("no journal, no auth.log, no secure: should report missing")
	}
	if w := (attribution{Journal: true}).words(); !strings.Contains(w, "no sudo history") {
		t.Fatalf("got %q", w)
	}
}

func TestSudoFromTheJournalIgnoresForgedLines(t *testing.T) {
	gz, err := os.ReadFile("../journal/testdata/compact.journal.gz")
	if err != nil {
		t.Fatal(err)
	}
	z, _ := gzip.NewReader(bytes.NewReader(gz))
	raw, _ := io.ReadAll(z)
	root := t.TempDir()
	dir := filepath.Join(root, "var/log/journal/0123456789abcdef0123456789abcdef")
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "system.journal"), raw, 0o640)
	// auth.log has the forged line too: the journal must win
	os.MkdirAll(filepath.Join(root, "var/log"), 0o755)
	os.WriteFile(filepath.Join(root, "var/log/auth.log"), []byte("2026-12-24T18:40:30Z web-3 sudo:    alice : TTY=pts/9 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/vim /etc/nginx/nginx.conf\n"), 0o644)
	h := host.New(root, filepath.Join(root, "proc"))
	now := time.UnixMicro(1798128000_000000 + 60_000000)
	cmds, denied, missing := sudoLogWhere(h, now)
	// alice: sent by logger; carol: by a copy named sudo (/home/eve/sudo); the refusal ran nothing
	if denied || missing || len(cmds) != 2 || cmds[0].User != "dev" || !cmds[1].Unreadable {
		t.Fatalf("want dev's sudo and one unreadable (long) one, got %+v denied=%v missing=%v", cmds, denied, missing)
	}
	if !strings.Contains(cmds[1].String(), "too long to read") {
		t.Fatalf("unreadable wording: %s", cmds[1].String())
	}
	a := whoDid(cmds, now, []string{"/etc/nginx/nginx.conf"}, false)
	if !a.Matched || !strings.Contains(a.words(), "the journal shows dev ran sudo /usr/bin/vim /etc/nginx/nginx.conf") {
		t.Fatalf("got %q", a.words())
	}
}

func TestSudoInAUserJournalAndNoAuthLog(t *testing.T) {
	gz, _ := os.ReadFile("../journal/testdata/regular.journal.gz")
	z, _ := gzip.NewReader(bytes.NewReader(gz))
	raw, _ := io.ReadAll(z)
	root := t.TempDir()
	dir := filepath.Join(root, "var/log/journal/0123456789abcdef0123456789abcdef")
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "user-1001.journal"), raw, 0o640) // journald's SplitMode=uid
	h := host.New(root, filepath.Join(root, "proc"))
	now := time.UnixMicro(1798128000_000000 + 60_000000)
	cmds, _, missing := sudoLogWhere(h, now)
	if missing || len(cmds) == 0 || cmds[0].User != "dev" {
		t.Fatalf("sudo lines in user-1001.journal must be found: %+v missing=%v", cmds, missing)
	}
	// an hour later: the journal is readable, nobody ran sudo: not "no sudo history"
	cmds, denied, missing := sudoLogWhere(h, now.Add(time.Hour))
	if len(cmds) != 0 || denied || missing {
		t.Fatalf("got %+v denied=%v missing=%v", cmds, denied, missing)
	}
}

func TestUnreadableSudoBreaksTheOnlyManagedByRule(t *testing.T) {
	at := time.Date(2026, 12, 24, 17, 20, 0, 0, time.Local)
	become := sudoCmd{When: at.Add(-3 * time.Second), User: "deploy", Ansible: true, Cmd: "/bin/sh -c echo BECOME-SUCCESS-x ; python3 x.py"}
	hidden := sudoCmd{When: at.Add(-5 * time.Second), User: "dev", Unreadable: true}
	if byConfigManagement([]sudoCmd{hidden, become}, at, "/etc/nginx/nginx.conf", map[string]bool{"deploy": true}) {
		t.Fatal("a long, unreadable sudo command by dev next to Ansible must not be called config management")
	}
}
