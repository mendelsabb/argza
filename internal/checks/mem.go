package checks

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/mendelsabb/argza/internal/check"
	"github.com/mendelsabb/argza/internal/host"
)

var memOOM = check.Check{ID: "MEM-0001", Title: "Processes killed for lack of memory", Category: "ops", Judgment: true}
var memSwap = check.Check{ID: "MEM-0002", Title: "No swap on a small server", Category: "ops"}

func init() {
	memOOM.Run = runOOM
	memSwap.Run = runSwap
	check.Register(memOOM)
	check.Register(memSwap)
}

func procKV(h *host.Host, p string) map[string]uint64 {
	out := map[string]uint64{}
	lines, _ := h.Lines(p)
	for _, l := range lines {
		f := strings.Fields(strings.ReplaceAll(l, ":", " "))
		if len(f) >= 2 {
			if v, err := strconv.ParseUint(f[1], 10, 64); err == nil {
				out[f[0]] = v
			}
		}
	}
	return out
}

func runOOM(h *host.Host) []check.Finding {
	vm := procKV(h, "/proc/vmstat")
	n, ok := vm["oom_kill"]
	if !ok {
		return []check.Finding{memOOM.Unknown("kernel does not expose oom_kill in /proc/vmstat")}
	}
	if n == 0 {
		return []check.Finding{memOOM.Ok("no out-of-memory kills since boot")}
	}
	f := memOOM.Base(check.Fail, check.High)
	f.Evidence = map[string]string{"oom_kills_since_boot": strconv.FormatUint(n, 10)}
	f.Summary = fmt.Sprintf("the kernel killed %d process(es) for lack of memory since the last boot", n)
	f.Why = "The OOM killer picks a big process, often your database or app, and kills it without warning. " +
		"On small VMs this is the most common cause of random crashes."
	f.Fix = &check.Fix{Commands: []string{
		"sudo journalctl -k --since -7d | grep -Ei 'out of memory|killed process'   # see what was killed",
		"free -m   # then add swap (see MEM-0002), cap container memory, tune the DB, or resize the VM",
	}, Verify: "grep oom_kill /proc/vmstat   # should stop increasing"}
	return []check.Finding{f}
}

func runSwap(h *host.Host) []check.Finding {
	if kubeNode(h) {
		return []check.Finding{memSwap.Skip("Kubernetes node: the kubelet expects swap off unless it is configured for it")}
	}
	lines, err := h.Lines("/proc/swaps")
	if err != nil {
		return []check.Finding{memSwap.Unknown("cannot read /proc/swaps")}
	}
	mem := procKV(h, "/proc/meminfo")["MemTotal"] // kB
	if len(lines) > 1 {
		return []check.Finding{memSwap.Ok("swap is enabled")}
	}
	if mem == 0 || mem > 8*1024*1024 {
		return []check.Finding{memSwap.Ok("no swap, but the server has more than 8 GB of RAM")}
	}
	f := memSwap.Base(check.Warn, check.Medium)
	f.Evidence = map[string]string{"mem_total_mb": strconv.FormatUint(mem/1024, 10), "swap": "none"}
	f.Summary = fmt.Sprintf("no swap with %d MB of RAM", mem/1024)
	f.Why = "Without swap, a short memory spike goes straight to the OOM killer. A small swapfile buys time and " +
		"turns crashes into slowness you can see."
	f.Fix = &check.Fix{
		Commands: []string{
			"[ -e /swapfile ] || sudo fallocate -l 2G /swapfile; sudo chmod 600 /swapfile   # create it (kept if it already exists)",
			"sudo mkswap /swapfile && sudo swapon /swapfile",
			"grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab   # keep it after a reboot (added once)",
		},
		Verify:  "swapon --show",
		Undo:    "sudo swapoff /swapfile && sudo rm /swapfile, and remove the line from /etc/fstab",
		Warning: "On btrfs a swapfile needs a different procedure (btrfs filesystem mkswapfile).",
	}
	return []check.Finding{f}
}
