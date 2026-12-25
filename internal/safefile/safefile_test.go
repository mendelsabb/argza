//go:build unix

package safefile

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteReplacesSymlinkInsteadOfFollowingIt(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(t.TempDir(), "passwd")
	os.WriteFile(victim, []byte("root:x:0:0\n"), 0o644)
	os.Symlink(victim, filepath.Join(dir, "state.json"))
	os.Symlink(victim, filepath.Join(dir, ".state.json.tmp")) // the old fixed temp name trick
	if err := WriteAtomic(dir, "state.json", []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "root:x:0:0\n" {
		t.Fatalf("followed the symlink: victim now %q", b)
	}
	if st, _ := os.Lstat(filepath.Join(dir, "state.json")); st.Mode()&os.ModeSymlink != 0 {
		t.Fatal("target is still a symlink")
	}
}

func TestAppendRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(t.TempDir(), "x")
	os.WriteFile(victim, nil, 0o644)
	os.Symlink(victim, filepath.Join(dir, "alerts.log"))
	if Append(dir, "alerts.log", []byte("hi\n"), 0o600) == nil {
		t.Fatal("appended through a symlink")
	}
}

func TestUnsafeFolders(t *testing.T) {
	open := t.TempDir()
	os.Chmod(open, 0o777)
	if err := WriteAtomic(open, "a", nil, 0o600); !errors.Is(err, ErrUnsafeDir) {
		t.Fatalf("world-writable folder: %v", err)
	}
	real := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	os.Symlink(real, link)
	if err := WriteAtomic(link, "a", nil, 0o600); !errors.Is(err, ErrUnsafeDir) {
		t.Fatalf("symlinked folder: %v", err)
	}
}

func TestReadRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(t.TempDir(), "shadow")
	os.WriteFile(victim, []byte("secret"), 0o600)
	os.Symlink(victim, filepath.Join(dir, "heartbeat"))
	if _, err := Read(filepath.Join(dir, "heartbeat"), 1<<20); err == nil {
		t.Fatal("read through a symlink")
	}
	os.WriteFile(filepath.Join(dir, "ok"), []byte("hi"), 0o600)
	if b, err := Read(filepath.Join(dir, "ok"), 1<<20); err != nil || string(b) != "hi" {
		t.Fatalf("%q %v", b, err)
	}
}
