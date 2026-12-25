package checks

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mendelsabb/argza/internal/check"
	"github.com/mendelsabb/argza/internal/host"
)

func utmpRecord(typ uint16, user, line, from string, sec int64) []byte {
	size, tvOff, tv64 := utmpLayout()
	r := make([]byte, size)
	binary.LittleEndian.PutUint16(r[0:], typ)
	copy(r[8:40], line)
	copy(r[44:76], user)
	copy(r[76:332], from)
	if tv64 {
		binary.LittleEndian.PutUint64(r[tvOff:], uint64(sec))
	} else {
		binary.LittleEndian.PutUint32(r[tvOff:], uint32(sec))
	}
	return r
}

func TestLoginsNewAddressOnce(t *testing.T) {
	root, state := t.TempDir(), t.TempDir()
	check.StateDir = state
	os.MkdirAll(filepath.Join(root, "run"), 0o755)
	var b []byte
	b = append(b, utmpRecord(2, "reboot", "~", "6.8.0", 1)...) // boot record: ignored
	b = append(b, utmpRecord(7, "alice", "pts/0", "203.0.113.9", 1798000000)...)
	os.WriteFile(filepath.Join(root, "run/utmp"), b, 0o644)
	h := host.New(root, filepath.Join(root, "proc"))

	fs := runLogins(h)
	if len(fs) != 1 || fs[0].Status != check.Warn || fs[0].Severity != check.High {
		t.Fatalf("first login from a new address should be one high warning, got %+v", fs)
	}
	learnLogins(h)
	if fs := runLogins(h); fs[0].Status != check.Pass {
		t.Fatalf("a known address must not alert again, got %+v", fs)
	}
}

func TestNewUserAfterBaseline(t *testing.T) {
	root, state := t.TempDir(), t.TempDir()
	check.StateDir = state
	os.MkdirAll(filepath.Join(root, "etc"), 0o755)
	pw := "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n"
	os.WriteFile(filepath.Join(root, "etc/passwd"), []byte(pw), 0o644)
	h := host.New(root, filepath.Join(root, "proc"))
	if fs := runNewUsers(h); fs[0].Status != check.Pass {
		t.Fatalf("no baseline yet: should record, not alert: %+v", fs)
	}
	learnUsers(h)
	os.WriteFile(filepath.Join(root, "etc/passwd"), []byte(pw+"mallory:x:1001:1001::/home/m:/bin/bash\n"), 0o644)
	fs := runNewUsers(h)
	if len(fs) != 1 || fs[0].Subject != "mallory" || fs[0].Severity != check.High {
		t.Fatalf("new login-capable account should be high: %+v", fs)
	}
}

func TestSlope(t *testing.T) {
	t0 := time.Unix(0, 0)
	var ss []sample
	for i := 0; i < 10; i++ {
		ss = append(ss, sample{t0.Add(time.Duration(i) * 30 * time.Second), float64(i) * 30 * 1000}) // 1000 B/s
	}
	if s := slope(ss); s < 999 || s > 1001 {
		t.Fatalf("slope = %v, want 1000", s)
	}
}

func mkFixture(t *testing.T, files map[string]string) *host.Host {
	root := t.TempDir()
	for p, c := range files {
		full := filepath.Join(root, p)
		os.MkdirAll(filepath.Dir(full), 0o755)
		os.WriteFile(full, []byte(c), 0o644)
	}
	return host.New(root, filepath.Join(root, "proc"))
}

func TestResearch2Checks(t *testing.T) {
	h := mkFixture(t, map[string]string{
		"var/lib/dpkg/status":               "Package: a\nStatus: install ok installed\nVersion: 1\n\nPackage: linux-image-6.8\nStatus: install ok half-configured\nVersion: 2\n",
		"proc/mdstat":                       "Personalities : [raid1]\nmd0 : active raid1 sdb1[1] sda1[0](F)\n      1046528 blocks super 1.2 [2/1] [U_]\n\nunused devices: <none>\n",
		"sys/fs/ext4/vda1/errors_count":     "3\n",
		"sys/fs/ext4/vda1/first_error_time": "1797000000\n",
		"sys/fs/ext4/vdb1/errors_count":     "0\n",
		"etc/ld.so.preload":                 "/usr/lib/libhide.so\n",
		"etc/systemd/system/evil.service":   "[Service]\nExecStart=/dev/shm/.x/run --quiet\n",
		"etc/systemd/system/good.service":   "[Service]\nExecStart=/usr/bin/nginx\n",
	})
	if f := runDpkgBroken(h); f[0].Status != check.Fail || !strings.Contains(f[0].Summary, "linux-image-6.8 (half-configured)") {
		t.Errorf("dpkg: %+v", f)
	}
	if f := runRAID(h); len(f) != 1 || f[0].Severity != check.Critical || !strings.Contains(f[0].Summary, "[U_]") {
		t.Errorf("raid: %+v", f)
	}
	if f := runFSErrors(h); len(f) != 1 || !strings.Contains(f[0].Summary, "vda1: 3 error(s)") {
		t.Errorf("ext4: %+v", f)
	}
	f := runPersist(h)
	if len(f) != 2 {
		t.Fatalf("persistence: want preload + evil service, got %+v", f)
	}
	for _, x := range f {
		if strings.Contains(x.Summary, "good.service") {
			t.Errorf("normal service flagged: %s", x.Summary)
		}
	}
	clean := mkFixture(t, map[string]string{"var/lib/dpkg/status": "Package: a\nStatus: install ok installed\n", "proc/mdstat": "Personalities :\nunused devices: <none>\n"})
	if runDpkgBroken(clean)[0].Status != check.Pass || runRAID(clean)[0].Status != check.Skipped || runPersist(clean)[0].Status != check.Pass {
		t.Error("clean system must pass")
	}
}

func TestLoginsUnreadableBaselineIsNotNew(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read everything")
	}
	root, state := t.TempDir(), t.TempDir()
	check.StateDir = state
	os.MkdirAll(filepath.Join(root, "run"), 0o755)
	os.WriteFile(filepath.Join(root, "run/utmp"), utmpRecord(7, "alice", "pts/0", "203.0.113.9", 1798000000), 0o644)
	os.WriteFile(filepath.Join(state, "known-logins"), []byte("alice|203.0.113.9\n"), 0o000)
	f := runLogins(host.New(root, filepath.Join(root, "proc")))
	if len(f) != 1 || f[0].Status != check.Skipped {
		t.Fatalf("an unreadable baseline must not turn every login into a 'new address': %+v", f)
	}
}
