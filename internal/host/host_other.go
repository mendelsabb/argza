//go:build !linux

package host

import (
	"errors"
	"fmt"
	"os"
	"time"
)

func openNoFollow(p string) (*os.File, error) { return os.Open(p) }

func statfs(string) (StatFS, error) { return StatFS{}, errors.New("statfs: linux only") }

func isLoop(error) bool { return false }

func ownedByRoot(string, bool) bool { return AllowAnyOwner }

func RootGroup(os.FileInfo) bool { return true }

func ownedBySystem(string) bool { return AllowAnyOwner }

// ChangeStamp: size and mtime off Linux (tests on other systems only).
func ChangeStamp(fi os.FileInfo) (string, time.Time) {
	return fmt.Sprintf("%d:%d", fi.Size(), fi.ModTime().UnixNano()), fi.ModTime()
}
