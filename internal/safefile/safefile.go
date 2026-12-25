//go:build unix

// Package safefile writes argza's own files safely as root. A root process that writes to a fixed
// path can be tricked into overwriting any file through a symlink (CWE-59), so every write here:
//   - refuses a folder that is a symlink, belongs to another user, or that others can write to;
//   - writes a fresh, randomly named temp file (O_EXCL, never an existing path), syncs it, then renames
//     it over the target (rename replaces a symlink, it never follows one);
//   - appends only with O_NOFOLLOW.
package safefile

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// ErrUnsafeDir means the folder could let another user redirect our writes.
var ErrUnsafeDir = errors.New("unsafe folder")

// DirOK checks that dir is a real folder owned by us (or root) that nobody else can write to.
func DirOK(dir string) error {
	st, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
		return fmt.Errorf("%w: %s is not a real folder", ErrUnsafeDir, dir)
	}
	if st.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%w: others can write to %s", ErrUnsafeDir, dir)
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		if uid := uint32(os.Geteuid()); sys.Uid != uid && sys.Uid != 0 {
			return fmt.Errorf("%w: %s belongs to another user", ErrUnsafeDir, dir)
		}
	}
	return nil
}

// WriteAtomic replaces dir/name with b. Readers see the old file or the new one, never half of it.
func WriteAtomic(dir, name string, b []byte, perm os.FileMode) error {
	if err := DirOK(dir); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+name+"-*")
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmp.Name())
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, name)); err != nil {
		return err
	}
	ok = true
	return nil
}

// Append adds b to dir/name without following a symlink planted there.
func Append(dir, name string, b []byte, perm os.FileMode) error {
	if err := DirOK(dir); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_APPEND|os.O_CREATE|os.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, perm)
	if err != nil {
		return err
	}
	_, werr := f.Write(b)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	return werr
}

// Read returns the contents of a regular file without following a symlink at the last path element,
// and refuses anything over max bytes. Used for argza's own state, which another user may own.
func Read(path string, max int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if st.Size() > max {
		return nil, fmt.Errorf("%s is too large", path)
	}
	return io.ReadAll(io.LimitReader(f, max))
}
