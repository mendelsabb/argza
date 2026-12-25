package checks

import (
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mendelsabb/argza/internal/check"
	"github.com/mendelsabb/argza/internal/host"
)

var diskGrow = check.Check{ID: "DISK-0003", Title: "A disk will be full soon at the current rate", Category: "ops", Judgment: true}
var diskDeleted = check.Check{ID: "DISK-0004", Title: "Deleted files still take disk space", Category: "ops", Judgment: true}

func init() {
	diskGrow.Run, diskDeleted.Run = runDiskGrow, runDiskDeleted
	check.Register(diskGrow)
	check.Register(diskDeleted)
}

// --- prediction: the watcher calls this every 2 s; one sample is kept every 30 s for an hour per disk ---

type sample struct {
	t    time.Time
	used float64 // bytes
}

var growth struct {
	sync.Mutex
	m map[string][]sample
}

const (
	sampleEvery = 30 * time.Second
	keepSamples = 120 // one hour
	minSamples  = 10  // five minutes of history before predicting anything
)

var nowFn = time.Now // tests replace it

// slope returns bytes per second by least squares over the samples.
func slope(ss []sample) float64 {
	n := float64(len(ss))
	var sx, sy, sxx, sxy float64
	t0 := ss[0].t
	for _, s := range ss {
		x := s.t.Sub(t0).Seconds()
		sx += x
		sy += s.used
		sxx += x * x
		sxy += x * s.used
	}
	d := n*sxx - sx*sx
	if d == 0 {
		return 0
	}
	return (n*sxy - sx*sy) / d
}

// sustained: most 30-second steps grew (6 of 9) and the disk is still growing now. A single 1.2 GB write
// or a fallocate is one step and gives a steep slope over a few minutes, but isn't going to fill the disk.
func sustained(ss []sample) bool {
	const grew = 1 << 20 // 1 MiB per step
	n := 0
	for i := 1; i < len(ss); i++ {
		if ss[i].used-ss[i-1].used > grew {
			n++
		}
	}
	last := len(ss) - 1
	return last > 0 && n*3 >= last*2 && ss[last].used-ss[last-1].used > grew
}

func runDiskGrow(h *host.Host) []check.Finding {
	ms, err := mounts(h)
	if err != nil || len(ms) == 0 {
		return []check.Finding{diskGrow.Skip("no disk-backed filesystems visible")}
	}
	now := nowFn()
	growth.Lock()
	defer growth.Unlock()
	if packageManagerBusy(h) {
		// an update downloads hundreds of MB in a minute: that's not a trend. Start the trend again after it.
		growth.m = nil
		return []check.Finding{diskGrow.Unknown("a package install is running right now")}
	}
	if growth.m == nil {
		growth.m = map[string][]sample{}
	}
	var out []check.Finding
	enough := false
	for _, m := range ms {
		st, err := h.Statfs(m.dir)
		if err != nil || st.Total == 0 {
			continue
		}
		used := float64(st.Total - st.Free)
		ss := growth.m[m.dir]
		if len(ss) == 0 || now.Sub(ss[len(ss)-1].t) >= sampleEvery {
			ss = append(ss, sample{now, used})
			if len(ss) > keepSamples {
				ss = ss[len(ss)-keepSamples:]
			}
			growth.m[m.dir] = ss
		}
		if len(ss) < minSamples {
			continue
		}
		enough = true
		if !sustained(ss[len(ss)-minSamples:]) { // one big file written once is a step, not a trend (found by the lab)
			continue
		}
		// both the last ~5 minutes and the whole window must point to "full soon": one burst doesn't count
		recent := slope(ss[len(ss)-minSamples:])
		whole := slope(ss)
		rate := recent
		if whole < rate {
			rate = whole
		}
		if rate <= 0 {
			continue
		}
		left := time.Duration(float64(st.Avail) / rate * float64(time.Second))
		if left > 24*time.Hour {
			continue
		}
		f := diskGrow.Base(check.Warn, check.Medium)
		switch {
		case left < time.Hour:
			f.Status, f.Severity = check.Fail, check.Critical
		case left < 6*time.Hour:
			f.Status, f.Severity = check.Fail, check.High
		}
		f.Subject = m.dir
		f.Summary = fmt.Sprintf("%s is growing %s/min and will be full in about %s", m.dir, human(rate*60), roundLeft(left))
		f.Evidence = map[string]string{"mount": m.dir, "bytes_per_min": fmt.Sprintf("%.0f", rate*60),
			"free_bytes": fmt.Sprint(st.Avail), "minutes_left": fmt.Sprintf("%.0f", left.Minutes())}
		f.Why = "Something is writing fast: a log in a loop, a runaway export, a container, a backup filling the " +
			"same disk. A % alarm only fires when it's almost too late; this fires while there's still time."
		f.Fix = &check.Fix{Commands: []string{
			fmt.Sprintf("sudo find %s -xdev -type f -mmin -10 -size +1M -printf '%%s %%p\\n' 2>/dev/null | sort -rn | head   # big files written in the last 10 min", q(m.dir)),
			"sudo du -xah " + q(m.dir) + " 2>/dev/null | sort -rh | head -15   # biggest folders and files",
		}}
		out = append(out, f)
	}
	if len(out) == 0 {
		if !enough {
			return []check.Finding{diskGrow.Skip("prediction needs a few minutes of watching (the background watcher does this)")}
		}
		return []check.Finding{diskGrow.Ok("no disk is on course to fill up within a day")}
	}
	return out
}

func roundLeft(d time.Duration) string {
	if d < time.Hour {
		return fmt.Sprintf("%d min", int(d.Minutes())+1)
	}
	return fmt.Sprintf("%.1f hours", d.Hours())
}

func human(b float64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.1f GB", b/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.0f MB", b/(1<<20))
	default:
		return fmt.Sprintf("%.0f KB", b/(1<<10))
	}
}

// --- deleted but still open: the classic "I deleted the 20 GB log and df didn't move" ---

func runDiskDeleted(h *host.Host) []check.Finding {
	ents, err := h.ReadDir("/proc")
	if err != nil {
		return []check.Finding{diskDeleted.Unknown("cannot list /proc")}
	}
	type hit struct {
		pid, comm, path, unit string
		fd                    string
		size                  int64
	}
	var hits []hit
	denied, readable := 0, 0
	for _, e := range ents {
		pid := e.Name()
		if pid[0] < '0' || pid[0] > '9' {
			continue
		}
		fds, err := h.ReadDir("/proc/" + pid + "/fd")
		if err != nil {
			if errorsIsPerm(err) {
				denied++
			}
			continue
		}
		readable++
		for _, fd := range fds {
			p := "/proc/" + pid + "/fd/" + fd.Name()
			target, err := os.Readlink(h.Path(p))
			if err != nil || !strings.HasSuffix(target, " (deleted)") || strings.HasPrefix(target, "/memfd:") ||
				strings.HasPrefix(target, "/dev/") {
				continue
			}
			st, err := os.Stat(h.Path(p)) // follows the magic link to the deleted inode
			if err != nil || !st.Mode().IsRegular() || st.Size() < 100<<20 {
				continue
			}
			comm, _ := h.ReadFile("/proc/" + pid + "/comm")
			hits = append(hits, hit{pid: pid, comm: strings.TrimSpace(string(comm)), fd: fd.Name(),
				path: strings.TrimSuffix(target, " (deleted)"), size: st.Size(), unit: unitOf(h, pid)})
		}
	}
	if len(hits) == 0 {
		if denied > 0 && os.Geteuid() != 0 {
			return []check.Finding{diskDeleted.Unknown("other users' open files need sudo: sudo argza scan")}
		}
		return []check.Finding{diskDeleted.Ok("no large deleted files held open")}
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].size > hits[j].size })
	var out []check.Finding
	for i, x := range hits {
		if i == 10 {
			break
		}
		f := diskDeleted.Base(check.Warn, check.Medium)
		if x.size >= 1<<30 {
			f.Severity = check.High
		}
		f.Subject = x.path
		f.Summary = fmt.Sprintf("%s (deleted) still uses %s: %s (pid %s) keeps it open", x.path, human(float64(x.size)), x.comm, x.pid)
		f.UntrustedHostText = []string{x.path, x.comm}
		f.Evidence = map[string]string{"pid": x.pid, "bytes": fmt.Sprint(x.size)}
		f.Why = "Deleting a file only removes its name. While a program keeps it open, the space stays used, so " +
			"df says the disk is full and du can't find why."
		// The pid comes from a scan that may be minutes old: by the time someone acts, it can belong to another
		// program. Restarting the owning service is safe; signalling or truncating by pid is for a person to do
		// after checking.
		if x.unit != "" {
			f.Fix = &check.Fix{Commands: []string{"sudo systemctl restart " + q(x.unit) + "   # releases the space"},
				Verify:  "df -h",
				Warning: "This briefly restarts " + x.unit + "."}
		} else {
			f.Fix = &check.Fix{Investigate: true, Commands: []string{
				"sudo ls -l /proc/" + x.pid + "/fd/" + x.fd + "   # first check it still points to the deleted file",
				"sudo kill -HUP " + x.pid + "   # then: many programs reopen their log on HUP; otherwise restart the program",
				": | sudo tee /proc/" + x.pid + "/fd/" + x.fd + "   # or empty the deleted file without restarting",
			}, Verify: "df -h"}
		}
		out = append(out, f)
	}
	return out
}

// unitOf returns the systemd service a process belongs to, from its cgroup.
func unitOf(h *host.Host, pid string) string {
	b, err := h.ReadFile("/proc/" + pid + "/cgroup")
	if err != nil {
		return ""
	}
	for _, part := range strings.Split(strings.TrimSpace(string(b)), "/") {
		if strings.HasSuffix(part, ".service") && !strings.HasPrefix(part, "user@") {
			return part
		}
	}
	return ""
}

func errorsIsPerm(err error) bool {
	pe, ok := err.(*fs.PathError)
	return (ok && pe.Err != nil && os.IsPermission(pe.Err)) || os.IsPermission(err)
}
