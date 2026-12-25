//go:build linux

package host

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"
)

func openNoFollow(p string) (*os.File, error) {
	return os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
}

func statfs(p string) (StatFS, error) {
	var s syscall.Statfs_t
	if err := syscall.Statfs(p, &s); err != nil {
		return StatFS{}, err
	}
	bs := uint64(s.Bsize)
	return StatFS{Total: s.Blocks * bs, Free: s.Bfree * bs, Avail: s.Bavail * bs, Files: s.Files, FilesFree: s.Ffree}, nil
}

func isLoop(err error) bool { return errors.Is(err, syscall.ELOOP) }

// ownedByRoot checks the owner of p (the link itself when lstat is true). Fixture trees in tests are
// not owned by root, so the root tree must be "/" for this to matter; tests set AllowAnyOwner.
func ownedByRoot(p string, lstat bool) bool {
	if AllowAnyOwner {
		return true
	}
	var st os.FileInfo
	var err error
	if lstat {
		st, err = os.Lstat(p)
	} else {
		st, err = os.Stat(p)
	}
	if err != nil {
		return false
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	return ok && s.Uid == 0
}

// RootGroup reports whether a file's group is root (gid 0).
func RootGroup(st os.FileInfo) bool {
	s, ok := st.Sys().(*syscall.Stat_t)
	return ok && s.Gid == 0
}

// ownedBySystem reports whether p belongs to root or a system account (uid < 1000).
func ownedBySystem(p string) bool {
	if AllowAnyOwner {
		return true
	}
	st, err := os.Stat(p)
	if err != nil {
		return false
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	return ok && s.Uid < 1000
}

// ChangeStamp identifies a file's current version without reading it: inode, size and ctime. ctime moves on
// every write, chmod, chown or rename-over, and unlike mtime it can't be set back with touch.
func ChangeStamp(fi os.FileInfo) (stamp string, changed time.Time) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		ct := time.Unix(int64(st.Ctim.Sec), int64(st.Ctim.Nsec))
		return fmt.Sprintf("%d:%d:%d", st.Ino, st.Size, ct.UnixNano()), ct
	}
	return fmt.Sprintf("%d:%d", fi.Size(), fi.ModTime().UnixNano()), fi.ModTime()
}
