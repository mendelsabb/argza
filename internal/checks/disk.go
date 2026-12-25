package checks

import (
	"fmt"
	"strings"

	"github.com/mendelsabb/argza/internal/check"
	"github.com/mendelsabb/argza/internal/host"
)

var realFS = map[string]bool{"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true,
	"zfs": true, "f2fs": true, "jfs": true, "reiserfs": true, "bcachefs": true}

type mount struct{ dev, dir, typ, opts string }

func mounts(h *host.Host) ([]mount, error) {
	lines, err := h.Lines("/proc/self/mounts")
	if err != nil {
		lines, err = h.Lines("/proc/mounts")
	}
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []mount
	for _, l := range lines {
		f := strings.Fields(l)
		if len(f) < 4 || !realFS[f[2]] || seen[f[0]] || strings.HasPrefix(f[1], "/snap/") {
			continue
		}
		seen[f[0]] = true
		out = append(out, mount{f[0], strings.ReplaceAll(f[1], `\040`, " "), f[2], f[3]})
	}
	return out, nil
}

var diskSpace = check.Check{ID: "DISK-0001", Title: "Filesystem almost full", Category: "ops", Judgment: true}
var diskInodes = check.Check{ID: "DISK-0002", Title: "Filesystem out of inodes", Category: "ops", Judgment: true}

func init() {
	diskSpace.Run = func(h *host.Host) []check.Finding { return runDisk(h, diskSpace, false) }
	diskInodes.Run = func(h *host.Host) []check.Finding { return runDisk(h, diskInodes, true) }
	check.Register(diskSpace)
	check.Register(diskInodes)
}

func runDisk(h *host.Host, c check.Check, inodes bool) []check.Finding {
	ms, err := mounts(h)
	if err != nil {
		return []check.Finding{c.Unknown("cannot read the mount table")}
	}
	if len(ms) == 0 {
		return []check.Finding{c.Skip("no disk-backed filesystems visible (container or tmpfs root)")}
	}
	var out []check.Finding
	worst := 0.0
	for _, m := range ms {
		s, err := h.Statfs(m.dir)
		if err != nil {
			continue
		}
		var p float64
		if inodes {
			if s.Files == 0 {
				continue // btrfs/zfs allocate inodes dynamically
			}
			p = pct(s.Files-s.FilesFree, s.Files)
		} else {
			// what a normal user sees as full: used / (used + available to users)
			used := s.Total - s.Free
			p = pct(used, used+s.Avail)
		}
		if p > worst {
			worst = p
		}
		if p < 80 {
			continue
		}
		st, sev := check.Warn, check.Medium
		if p >= 90 {
			st, sev = check.Fail, check.High
		}
		f := c.Base(st, sev)
		f.Subject = m.dir
		f.Evidence = map[string]string{"mount": m.dir, "used_percent": fmt.Sprintf("%.0f", p), "fstype": m.typ}
		f.UntrustedHostText = []string{m.dir}
		if inodes {
			f.Summary = fmt.Sprintf("%s has used %.0f%% of its inodes", m.dir, p)
			f.Why = `When inodes run out, writes fail with "No space left on device" even though df -h shows free space. ` +
				`It is usually millions of tiny files: PHP sessions, cache directories, mail queues.`
			f.Fix = &check.Fix{
				Commands: []string{
					fmt.Sprintf("sudo find %s -xdev -printf '%%h\\n' | sort | uniq -c | sort -rn | head -20", q(m.dir)),
				},
				Verify: "df -i " + q(m.dir),
				Undo:   "Deleting files can't be undone: check what a directory holds before removing anything.",
			}
		} else {
			f.Summary = fmt.Sprintf("%s is %.0f%% full", m.dir, p)
			f.Why = "A full disk makes databases refuse writes or corrupt data, apps crash, and logins can fail. " +
				"The usual causes are logs, Docker images and container logs, and old backups on the same disk."
			f.Fix = &check.Fix{
				Commands: []string{
					fmt.Sprintf("sudo du -xah %s 2>/dev/null | sort -rh | head -20   # biggest folders and files", q(m.dir)),
					"sudo journalctl --disk-usage",
					"docker system df   # if Docker is installed",
				},
				Verify: "df -h " + q(m.dir),
				Undo:   "Deleting files can't be undone. Never delete /var/lib/docker by hand; use docker system prune.",
			}
		}
		out = append(out, f)
	}
	if len(out) == 0 {
		what := "disk space"
		if inodes {
			what = "inodes"
		}
		out = append(out, c.Ok(fmt.Sprintf("all filesystems below 80%% %s (highest %.0f%%)", what, worst)))
	}
	return out
}
