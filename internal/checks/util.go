package checks

import (
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"

	"github.com/mendelsabb/argza/internal/check"
	"github.com/mendelsabb/argza/internal/host"
)

var safeArg = regexp.MustCompile(`^[A-Za-z0-9_./@:+-]+$`)

// q shell-quotes a host-derived string for a fix command. A human may paste it and `argza fix` may run
// it, so a hostile filename must not turn into a second command.
func q(s string) string {
	if safeArg.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func pct(used, total uint64) float64 {
	if total == 0 {
		return 0
	}
	return float64(used) * 100 / float64(total)
}

// kubeNode reports whether this machine runs a Kubernetes node (kubelet, k3s or rke2): some general advice
// (enable a host firewall with default deny, add swap) breaks a node, and some ports are expected there.
func kubeNode(h *host.Host) bool {
	for _, p := range []string{"/var/lib/kubelet", "/etc/kubernetes/kubelet.conf", "/var/lib/rancher/k3s", "/var/lib/rancher/rke2",
		"/etc/systemd/system/k3s.service", "/etc/systemd/system/k3s-agent.service"} {
		if h.Exists(p) {
			return true
		}
	}
	return false
}

// packageManagerBusy reports whether apt, dpkg, dnf, yum or rpm is running right now. While it is, a
// half-configured package or a burst of disk writes is normal, not a problem.
func packageManagerBusy(h *host.Host) bool {
	busy := map[string]bool{"apt": true, "apt-get": true, "aptitude": true, "dpkg": true, "unattended-upgr": true,
		"dnf": true, "dnf5": true, "yum": true, "rpm": true, "dnf-automatic": true, "packagekitd": false}
	ents, err := h.ReadDir("/proc")
	if err != nil {
		return false
	}
	for _, e := range ents {
		pid := e.Name()
		if pid[0] < '0' || pid[0] > '9' {
			continue
		}
		b, err := h.ReadFile("/proc/" + pid + "/comm")
		if err != nil || !busy[strings.TrimSpace(string(b))] {
			continue
		}
		// Ubuntu always runs unattended-upgrade-shutdown --wait-for-signal (same 15-char name): not an install
		if cl, err := h.ReadFile("/proc/" + pid + "/cmdline"); err == nil && strings.Contains(string(cl), "unattended-upgrade-shutdown") {
			continue
		}
		return true
	}
	return false
}

// userExists reports whether name is an account in /etc/passwd.
func userExists(h *host.Host, name string) bool {
	lines, err := h.Lines("/etc/passwd")
	if err != nil {
		return true // can't tell: don't hide anything
	}
	for _, l := range lines {
		if strings.HasPrefix(l, name+":") {
			return true
		}
	}
	return false
}

// notChecked words the folders a walk could not open, for "couldn't check" results.
func notChecked(denied []string) string {
	sort.Strings(denied)
	shown := denied
	more := ""
	if len(shown) > 3 {
		shown, more = shown[:3], fmt.Sprintf(" and %d more", len(denied)-3)
	}
	return fmt.Sprintf("%d folder(s) not readable here (%s%s): run sudo argza scan, or use deep mode", len(denied), strings.Join(shown, ", "), more)
}

// inService: running as the sandboxed systemd service, where /tmp, /var/tmp and /dev/shm are private
// (PrivateTmp, PrivateDevices), so looking inside them would only see the service's own empty copies.
func inService() bool { return os.Getenv("STATE_DIRECTORY") != "" && os.Getenv("INVOCATION_ID") != "" }

// deniedUnknown is a "couldn't check" result that lists the folders it couldn't open (Evidence "denied", one
// per line), so the watcher can still close an earlier alert about a path outside them: otherwise a SUID file
// found in /srv and then removed would stay "open" forever because /root is never readable.
// withBlindSpots adds a couldn't-check result next to real findings when part of the scan was
// unreadable or cut short, so the watcher never calls a finding there "resolved".
func withBlindSpots(c check.Check, out []check.Finding, denied []string, complete bool) []check.Finding {
	if b := blindSpot(c, "the results above are from the part scanned", denied, complete); b != nil {
		return append(out, *b)
	}
	return out
}

// blindSpot is the couldn't-check result for a walk that was denied folders or cut short, or nil.
// Only a complete walk may name its denied folders as evidence: the watcher then trusts every
// other folder. A walk that ran out of budget proves nothing anywhere.
func blindSpot(c check.Check, found string, denied []string, complete bool) *check.Finding {
	var f check.Finding
	switch {
	case !complete && len(denied) > 0:
		f = c.Unknown("folders too large to scan completely, and " + notChecked(denied) + "; " + found)
	case !complete:
		f = c.Unknown("folders too large to scan completely; " + found)
	case len(denied) > 0:
		f = deniedUnknown(c, found+", but "+notChecked(denied), denied)
	default:
		return nil
	}
	return &f
}

func deniedUnknown(c check.Check, msg string, denied []string) check.Finding {
	f := c.Unknown(msg)
	f.Evidence = map[string]string{"denied": strings.Join(denied, "\n")}
	return f
}
