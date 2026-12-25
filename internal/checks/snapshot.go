package checks

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/mendelsabb/argza/internal/check"
	"github.com/mendelsabb/argza/internal/host"
	"github.com/mendelsabb/argza/internal/safefile"
)

// A Snapshot is what the server looks like at one moment, in the terms a person cares about. The watcher
// saves one on its first day ("day one") and one a week; `argza changes` compares them with now.
// Only names, numbers and settings: never file contents, never secrets.
type Snapshot struct {
	Taken    time.Time         `json:"taken"`
	Kernel   string            `json:"kernel"`
	OS       string            `json:"os"`
	Accounts map[string]string `json:"accounts"` // name -> "uid 1000, shell /bin/bash"
	Admins   map[string]string `json:"admins"`   // name -> how (sudo group, docker group, UID 0)
	Ports    map[string]string `json:"ports"`    // "tcp 8080" -> "open to the network" | "this machine only"
	Services map[string]string `json:"services"` // enabled unit -> target
	Disks    map[string]string `json:"disks"`    // mount -> "ext4, 15 GB"
	Jobs     map[string]string `json:"jobs"`     // scheduled job file -> where
	Packages map[string]string `json:"packages"` // name -> version (dpkg systems)
	Settings map[string]string `json:"settings"` // SSH and firewall settings that matter
}

func Take(h *host.Host) Snapshot {
	s := Snapshot{Taken: time.Now().UTC(), Accounts: map[string]string{}, Admins: map[string]string{}, Ports: map[string]string{},
		Services: map[string]string{}, Disks: map[string]string{}, Jobs: map[string]string{}, Packages: map[string]string{},
		Settings: map[string]string{}}
	if b, err := h.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		s.Kernel = strings.TrimSpace(string(b))
	}
	s.OS = h.OS.Pretty
	if as, err := accounts(h); err == nil {
		for _, a := range as {
			s.Accounts[a.Name] = fmt.Sprintf("uid %d, shell %s", a.UID, a.Shell)
			if a.UID == 0 {
				s.Admins[a.Name] = "UID 0 (root)"
			}
		}
	}
	if lines, err := h.Lines("/etc/group"); err == nil {
		for _, l := range lines {
			f := strings.Split(l, ":")
			if len(f) < 4 || f[3] == "" {
				continue
			}
			switch f[0] {
			case "sudo", "wheel", "admin", "docker":
				for _, m := range strings.Split(f[3], ",") {
					if s.Admins[m] == "" {
						s.Admins[m] = f[0] + " group"
					} else if !strings.Contains(s.Admins[m], f[0]) {
						s.Admins[m] += ", " + f[0] + " group"
					}
				}
			}
		}
	}
	if ls, err := listeners(h); err == nil {
		for _, l := range ls {
			where := "this machine only"
			if !l.ip.IsLoopback() {
				where = "open to the network"
			}
			k := fmt.Sprintf("tcp %d", l.port)
			if s.Ports[k] != "open to the network" {
				s.Ports[k] = where
			}
		}
	}
	for _, p := range h.Glob("/etc/systemd/system/*.wants/*") {
		s.Services[filepath.Base(p)] = strings.TrimSuffix(filepath.Base(filepath.Dir(p)), ".wants")
	}
	if ms, err := mounts(h); err == nil {
		for _, m := range ms {
			if st, err := h.Statfs(m.dir); err == nil {
				s.Disks[m.dir] = fmt.Sprintf("%s, %s", m.typ, human(float64(st.Total)))
			}
		}
	}
	for _, g := range []string{"/etc/cron.d/*", "/etc/cron.hourly/*", "/etc/cron.daily/*", "/etc/cron.weekly/*",
		"/etc/cron.monthly/*", "/var/spool/cron/crontabs/*", "/etc/systemd/system/*.timer"} {
		for _, p := range h.Glob(g) {
			if b := filepath.Base(p); b != ".placeholder" && !strings.HasPrefix(b, ".") {
				s.Jobs[p] = filepath.Dir(p)
			}
		}
	}
	if b, err := h.ReadFile("/var/lib/dpkg/status"); err == nil {
		for _, stanza := range strings.Split(string(b), "\n\n") {
			var name, ver, status string
			for _, l := range strings.Split(stanza, "\n") {
				switch {
				case strings.HasPrefix(l, "Package: "):
					name = l[9:]
				case strings.HasPrefix(l, "Version: "):
					ver = l[9:]
				case strings.HasPrefix(l, "Status: "):
					status = l[8:]
				}
			}
			if name != "" && status == "install ok installed" {
				s.Packages[name] = ver
			}
		}
	}
	if cfg, err := sshdConfig(h); err == nil {
		for _, k := range []string{"passwordauthentication", "permitrootlogin", "port", "pubkeyauthentication"} {
			if v, ok := cfg[k]; ok {
				s.Settings["ssh "+k] = v.value
			}
		}
	}
	fw := runFirewall(h)
	if len(fw) > 0 {
		s.Settings["firewall"] = map[check.Status]string{check.Pass: "on", check.Warn: "off", check.Fail: "off"}[fw[0].Status]
	}
	return s
}

type Change struct {
	Area string `json:"area"`
	Kind string `json:"kind"` // added | removed | changed
	Item string `json:"item"`
	From string `json:"from,omitempty"`
	To   string `json:"to,omitempty"`
}

// Diff lists what changed from a to b, area by area, in a stable order.
func Diff(a, b Snapshot) []Change {
	var out []Change
	cmp := func(area string, x, y map[string]string) {
		keys := map[string]bool{}
		for k := range x {
			keys[k] = true
		}
		for k := range y {
			keys[k] = true
		}
		ks := make([]string, 0, len(keys))
		for k := range keys {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		for _, k := range ks {
			ov, oin := x[k]
			nv, nin := y[k]
			switch {
			case !oin:
				out = append(out, Change{area, "added", k, "", nv})
			case !nin:
				out = append(out, Change{area, "removed", k, ov, ""})
			case ov != nv:
				out = append(out, Change{area, "changed", k, ov, nv})
			}
		}
	}
	if a.Kernel != b.Kernel {
		out = append(out, Change{"system", "changed", "kernel", a.Kernel, b.Kernel})
	}
	if a.OS != b.OS {
		out = append(out, Change{"system", "changed", "operating system", a.OS, b.OS})
	}
	cmp("accounts", a.Accounts, b.Accounts)
	cmp("admins", a.Admins, b.Admins)
	cmp("ports", a.Ports, b.Ports)
	cmp("services", a.Services, b.Services)
	cmp("disks", a.Disks, b.Disks)
	cmp("scheduled jobs", a.Jobs, b.Jobs)
	cmp("settings", a.Settings, b.Settings)
	cmp("packages", a.Packages, b.Packages)
	return out
}

// --- stored snapshots: day one (never replaced) and the latest weekly one ---

func snapPath(name string) string { return filepath.Join(check.StateDir, name+".json") }

func LoadSnapshot(name string) (Snapshot, error) {
	var s Snapshot
	b, err := safefile.Read(snapPath(name), 8<<20)
	if err != nil {
		return s, err
	}
	return s, json.Unmarshal(b, &s)
}

func SaveSnapshot(name string, s Snapshot) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return safefile.WriteAtomic(check.StateDir, name+".json", b, 0o600)
}

// KeepSnapshots saves day one if missing and rotates the weekly snapshot. Called by the watcher.
func KeepSnapshots(h *host.Host) {
	if _, err := LoadSnapshot("day-one"); err != nil {
		_ = SaveSnapshot("day-one", Take(h))
	}
	wk, err := LoadSnapshot("week")
	if err != nil || time.Since(wk.Taken) >= 7*24*time.Hour {
		_ = SaveSnapshot("week", Take(h))
	}
}
