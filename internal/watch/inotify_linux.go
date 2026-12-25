//go:build linux

package watch

import (
	"path/filepath"
	"sync"
	"syscall"
	"unsafe"

	"github.com/mendelsabb/argza/internal/host"
)

// Directories whose changes can open or close a gap. Watching a directory (not files) survives editors
// that replace files on save.
var watchDirs = []string{"/etc/ssh", "/etc/ssh/sshd_config.d", "/etc/docker", "/etc/apt/apt.conf.d", "/etc/cron.d",
	"/etc/ufw", "/etc/systemd/system/multi-user.target.wants", "/etc/systemd/system/timers.target.wants",
	"/etc/systemd/journald.conf.d", "/etc/letsencrypt/live", "/etc/dnf", "/etc/sudoers.d", "/etc/default",
	"/etc/nginx/sites-enabled", "/etc/nginx/conf.d", "/etc/systemd/system", "/root/.ssh", "/etc"}

// Inside /etc itself only these names matter; everything else there is noise.
var etcNames = map[string]bool{"passwd": true, "group": true, "crontab": true, "resolv.conf": true, "os-release": true,
	"sudoers": true, "shadow": true, "ld.so.preload": true}

type fileWatch struct {
	h      *host.Host
	fd     int
	mu     sync.Mutex
	dirs   map[int]string  // watch descriptor -> directory
	active map[string]bool // directories currently watched
	events chan string
}

func newFileWatch(h *host.Host) *fileWatch {
	w := &fileWatch{h: h, fd: -1, dirs: map[int]string{}, active: map[string]bool{}, events: make(chan string, 16)}
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC)
	if err != nil {
		logf("inotify unavailable; config changes are picked up by the periodic scan")
		return w
	}
	w.fd = fd
	w.ensure()
	go w.read()
	return w
}

// ensure adds a watch for every directory that exists and isn't watched yet: folders created after
// start (e.g. sshd_config.d) and folders deleted and recreated are picked up at the next full scan.
func (w *fileWatch) ensure() {
	if w.fd < 0 {
		return
	}
	mask := uint32(syscall.IN_CLOSE_WRITE | syscall.IN_MOVED_TO | syscall.IN_CREATE | syscall.IN_DELETE |
		syscall.IN_ATTRIB | syscall.IN_MOVED_FROM | syscall.IN_DELETE_SELF)
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, d := range watchDirs {
		if w.active[d] {
			continue
		}
		wd, err := syscall.InotifyAddWatch(w.fd, filepath.Join(w.h.Root, d), mask)
		if err == nil {
			w.dirs[wd] = d
			w.active[d] = true
		}
	}
}

func (w *fileWatch) read() {
	buf := make([]byte, 16*1024)
	for {
		n, err := syscall.Read(w.fd, buf)
		if err != nil || n <= 0 {
			return
		}
		for off := 0; off+syscall.SizeofInotifyEvent <= n; {
			ev := (*syscall.InotifyEvent)(unsafe.Pointer(&buf[off]))
			name := ""
			if ev.Len > 0 {
				raw := buf[off+syscall.SizeofInotifyEvent : off+syscall.SizeofInotifyEvent+int(ev.Len)]
				for i, c := range raw {
					if c == 0 {
						raw = raw[:i]
						break
					}
				}
				name = string(raw)
			}
			off += syscall.SizeofInotifyEvent + int(ev.Len)
			w.mu.Lock()
			d := w.dirs[int(ev.Wd)]
			if ev.Mask&syscall.IN_IGNORED != 0 { // the folder is gone: forget it, ensure() re-adds it later
				delete(w.dirs, int(ev.Wd))
				delete(w.active, d)
			}
			w.mu.Unlock()
			if d == "" || (d == "/etc" && !etcNames[name]) {
				continue
			}
			select {
			case w.events <- filepath.Join(d, name):
			default:
			}
		}
	}
}

func lowerPriority() { _ = syscall.Setpriority(syscall.PRIO_PROCESS, 0, 10) }
