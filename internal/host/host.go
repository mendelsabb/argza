// Package host is the only way checks touch the machine. It never executes programs and never opens
// files on the secret list: for those only metadata (stat) is available. All paths are resolved under
// Root/Proc so every check can run against a fixture tree in tests.
package host

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// AllowAnyOwner lets fixture tests (not owned by root) exercise symlink following.
var AllowAnyOwner = false

// MaxRead caps how much of any one file a check may read.
const MaxRead = 1 << 20

// ErrSecret is returned when a check tries to read a file whose contents must never be read.
var ErrSecret = errors.New("refused: secret file, metadata only")

// StatFS is the subset of statfs the disk checks need.
type StatFS struct {
	Total, Free, Avail uint64 // bytes
	Files, FilesFree   uint64 // inodes
}

// Host gives read-only, root-prefixed access to the machine.
type Host struct {
	Root   string // "/" in production, a fixture dir in tests
	Proc   string // "/proc" in production
	Statfs func(p string) (StatFS, error)
	OS     OSRelease
}

// New returns a Host for the real machine or a fixture tree.
func New(root, proc string) *Host {
	h := &Host{Root: root, Proc: proc, Statfs: statfs}
	h.OS = h.readOSRelease()
	return h
}

// Path is the real path of p on this host (the fixture path in tests). Use it only for /proc magic links.
func (h *Host) Path(p string) string { return h.abs(p) }

func (h *Host) abs(p string) string {
	if strings.HasPrefix(p, "/proc/") || p == "/proc" {
		return filepath.Join(h.Proc, strings.TrimPrefix(p, "/proc"))
	}
	return filepath.Join(h.Root, p)
}

// publicPEM: certificates and chains are public (every TLS client receives them). Let's Encrypt names them
// cert.pem, chain.pem, fullchain.pem (archive: cert1.pem...). A name that also says key or priv stays secret,
// and so does any other .pem, since it may hold a private key.
func publicPEM(b string) bool {
	l := strings.ToLower(b)
	if strings.Contains(l, "key") || strings.Contains(l, "priv") {
		return false
	}
	return strings.Contains(l, "cert") || strings.Contains(l, "chain")
}

// IsSecretPath reports whether the contents of p must never be read.
func IsSecretPath(p string) bool {
	b := path.Base(p)
	switch {
	case b == "shadow" || b == "gshadow" || strings.HasPrefix(b, ".env"),
		strings.HasSuffix(b, ".pem") && !publicPEM(b), strings.HasSuffix(b, ".key"), strings.HasPrefix(b, "ssh_host_") && strings.HasSuffix(b, "_key"), strings.HasSuffix(b, ".kdbx"),
		strings.HasPrefix(b, "id_") && !strings.HasSuffix(b, ".pub"),
		strings.HasSuffix(b, "_history"), b == ".netrc", b == ".pgpass", b == ".git-credentials",
		strings.Contains(b, "credentials"), b == "environ":
		return true
	}
	return strings.Contains(p, "/.docker/config.json") || strings.Contains(p, "/.kube/config") ||
		strings.Contains(p, "/etc/letsencrypt/") && strings.Contains(b, "privkey")
}

// ReadFile reads at most MaxRead bytes of a regular, non-secret file without following symlinks at
// the last path element.
func (h *Host) ReadFile(p string) ([]byte, error) {
	if IsSecretPath(p) {
		return nil, ErrSecret
	}
	f, err := openNoFollow(h.abs(p))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() && !strings.HasPrefix(p, "/proc/") && !strings.HasPrefix(p, "/sys/") {
		return nil, errors.New("not a regular file")
	}
	return io.ReadAll(io.LimitReader(f, MaxRead))
}

// ReadTail reads the last n bytes (at most MaxRead) of a regular, non-secret file, without following symlinks,
// starting at the first full line. For logs that grow large (auth.log), where only recent lines matter.
func (h *Host) ReadTail(p string, n int64) ([]byte, error) {
	if IsSecretPath(p) {
		return nil, ErrSecret
	}
	if n > MaxRead {
		n = MaxRead
	}
	f, err := openNoFollow(h.abs(p))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	off := st.Size() - n
	if off < 0 {
		off = 0
	}
	b, err := io.ReadAll(io.NewSectionReader(f, off, st.Size()-off))
	if err != nil {
		return nil, err
	}
	if off > 0 { // drop the partial first line
		if i := bytes.IndexByte(b, '\n'); i >= 0 {
			b = b[i+1:]
		}
	}
	return b, nil
}

// OpenRegular opens a regular, non-secret file for random-access reads (journal files are too big to read
// whole). It doesn't follow a symlink at the last element. The caller closes it.
func (h *Host) OpenRegular(p string) (*os.File, error) {
	if IsSecretPath(p) {
		return nil, ErrSecret
	}
	f, err := openNoFollow(h.abs(p))
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		f.Close()
		return nil, errors.New("not a regular file")
	}
	return f, nil
}

// ReadSystemFile is ReadFile that may follow symlinks, but only when the link is owned by root (ordinary
// users can't create one in /etc) and its target belongs to a system account (uid < 1000), e.g. RHEL's
// crypto-policies include, or Ubuntu's resolv.conf owned by systemd-resolve. A link planted by an
// ordinary user is refused, so it can't be used to make argza read something it shouldn't.
func (h *Host) ReadSystemFile(p string) ([]byte, error) {
	b, err := h.ReadFile(p)
	if err == nil || !isLoop(err) {
		return b, err
	}
	if !ownedByRoot(h.abs(p), true) {
		return nil, errors.New("refused: symlink not owned by root")
	}
	real, err := filepath.EvalSymlinks(h.abs(p))
	if err != nil {
		return nil, err
	}
	rel, err := filepath.Rel(h.Root, real)
	if err != nil || strings.HasPrefix(rel, "..") {
		return nil, errors.New("refused: symlink leaves the root")
	}
	if !ownedBySystem(real) {
		return nil, errors.New("refused: symlink target not owned by a system account")
	}
	return h.ReadFile("/" + filepath.ToSlash(rel))
}

// SystemLines is Lines via ReadSystemFile.
func (h *Host) SystemLines(p string) ([]string, error) {
	b, err := h.ReadSystemFile(p)
	if err != nil {
		return nil, err
	}
	return strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n"), nil
}

// Lines returns the lines of a file.
func (h *Host) Lines(p string) ([]string, error) {
	b, err := h.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var out []string
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	sc.Buffer(make([]byte, 0, 64*1024), MaxRead)
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	return out, nil
}

// Stat returns metadata without following symlinks. Allowed for secret files.
func (h *Host) Stat(p string) (fs.FileInfo, error) { return os.Lstat(h.abs(p)) }

// TargetExists reports whether p exists after following symlinks.
func (h *Host) TargetExists(p string) bool {
	real, err := filepath.EvalSymlinks(h.abs(p))
	if err != nil {
		return false
	}
	_, err = os.Stat(real)
	return err == nil
}

// Exists reports whether p exists (symlinks count).
func (h *Host) Exists(p string) bool { _, err := h.Stat(p); return err == nil }

// Glob matches a pattern under the root and returns host-absolute paths.
func (h *Host) Glob(pattern string) []string {
	m, _ := filepath.Glob(h.abs(pattern))
	out := make([]string, 0, len(m))
	for _, x := range m {
		rel, err := filepath.Rel(h.Root, x)
		if err == nil {
			out = append(out, "/"+filepath.ToSlash(rel))
		}
	}
	return out
}

// MaxDirEntries caps how many entries ReadDir returns from one directory, so a folder with millions of
// files can't push argza over its memory limit.
const MaxDirEntries = 20000

// ReadDir lists a directory, reading in batches and stopping at MaxDirEntries.
func (h *Host) ReadDir(p string) ([]fs.DirEntry, error) {
	f, err := os.Open(h.abs(p))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []fs.DirEntry
	for len(out) < MaxDirEntries {
		batch, err := f.ReadDir(256)
		out = append(out, batch...)
		if err != nil {
			break // io.EOF or a read error: return what we have
		}
	}
	return out, nil
}

// Walk visits entries under each root without following symlinks, up to maxDepth, with a budget of
// entries per root. It reads directories in batches, so memory stays small however big the tree is.
// It reports false if any root ran out of budget (the result is partial).
func (h *Host) Walk(roots []string, maxDepth, budget int, skip func(name string) bool, visit func(p string, d fs.DirEntry)) bool {
	return h.WalkReport(roots, maxDepth, budget, skip, visit).Complete
}

// Walked says how much of a walk happened: Complete is false if a budget ran out; Denied lists folders that
// exist but could not be opened (a 0750 home seen by the unprivileged watcher). A check must not report
// "nothing found" for folders in Denied: it never looked.
type Walked struct {
	Complete bool
	Denied   []string
}

// WalkReport is Walk that also reports the folders it couldn't open.
func (h *Host) WalkReport(roots []string, maxDepth, budget int, skip func(name string) bool, visit func(p string, d fs.DirEntry)) Walked {
	complete := true
	var denied []string
	for _, r := range roots {
		left := budget
		var walk func(dir string, depth int)
		walk = func(dir string, depth int) {
			if depth > maxDepth || left <= 0 {
				return
			}
			f, err := os.Open(h.abs(dir))
			if err != nil {
				if errors.Is(err, fs.ErrPermission) {
					denied = append(denied, dir)
				}
				return
			}
			defer f.Close()
			for left > 0 {
				batch, err := f.ReadDir(256)
				for _, e := range batch {
					left--
					if left <= 0 {
						complete = false
						return
					}
					p := path.Join(dir, e.Name())
					if e.Type()&fs.ModeSymlink != 0 {
						continue
					}
					visit(p, e)
					if e.IsDir() && (skip == nil || !skip(e.Name())) {
						walk(p, depth+1)
					}
				}
				if err != nil {
					return
				}
			}
		}
		walk(r, 0)
	}
	return Walked{Complete: complete, Denied: denied}
}

// InContainer reports whether argza runs inside a container, where some things (clock, kernel, disks)
// belong to the host and checking them would only produce noise.
func (h *Host) InContainer() bool {
	if h.Exists("/.dockerenv") || h.Exists("/run/.containerenv") {
		return true
	}
	if b, err := h.ReadFile("/proc/1/cgroup"); err == nil {
		s := string(b)
		return strings.Contains(s, "docker") || strings.Contains(s, "kubepods") || strings.Contains(s, "containerd")
	}
	return false
}

// OSRelease holds the fields of /etc/os-release we use.
type OSRelease struct {
	ID, VersionID, Pretty string
	IDLike                []string
}

// Family groups distros by package manager: "debian", "rhel", "alpine" or "".
func (o OSRelease) Family() string {
	all := append([]string{o.ID}, o.IDLike...)
	for _, id := range all {
		switch id {
		case "debian", "ubuntu":
			return "debian"
		case "rhel", "fedora", "centos", "rocky", "almalinux", "amzn":
			return "rhel"
		case "alpine":
			return "alpine"
		}
	}
	return ""
}

func (h *Host) readOSRelease() OSRelease {
	var o OSRelease
	lines, err := h.Lines("/etc/os-release")
	if err != nil {
		lines, _ = h.Lines("/usr/lib/os-release")
	}
	for _, l := range lines {
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			o.ID = v
		case "VERSION_ID":
			o.VersionID = v
		case "PRETTY_NAME":
			o.Pretty = v
		case "ID_LIKE":
			o.IDLike = strings.Fields(v)
		}
	}
	return o
}
