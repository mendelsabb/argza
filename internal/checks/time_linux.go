//go:build linux

package checks

import (
	"syscall"

	"github.com/mendelsabb/argza/internal/check"
	"github.com/mendelsabb/argza/internal/host"
)

const staUnsync = 0x0040 // STA_UNSYNC from <linux/timex.h>

// runTimeSync asks the kernel directly (adjtimex with no changes, allowed for any user), so it works with
// chrony, ntpd and systemd-timesyncd alike.
func runTimeSync(h *host.Host) []check.Finding {
	if h.Root != "/" {
		return []check.Finding{timeSync.Skip("clock state is only visible on the live machine")}
	}
	if h.InContainer() {
		return []check.Finding{timeSync.Skip("inside a container the clock belongs to the host; run argza on the host to check it")}
	}
	var tx syscall.Timex
	state, err := syscall.Adjtimex(&tx)
	if err != nil {
		return []check.Finding{timeSync.Unknown("adjtimex not permitted")}
	}
	if tx.Status&staUnsync == 0 && state != 5 { // 5 = TIME_ERROR
		return []check.Finding{timeSync.Ok("the kernel reports the clock as synchronised")}
	}
	if up := uptimeSeconds(h); up > 0 && up < syncGrace {
		// right after boot NTP hasn't had its first answer yet: the lab saw "not synchronised" at boot,
		// then "fixed" 10 s later. Say nothing until the clock has had time to sync.
		return []check.Finding{timeSync.Unknown("booted less than 5 minutes ago; NTP is usually still syncing")}
	}
	f := timeSync.Base(check.Warn, check.Medium)
	f.Summary = "the kernel reports the clock as not synchronised (no working NTP)"
	f.Why = "A drifting clock breaks TLS handshakes, 2FA codes, token expiry and makes logs impossible to line up " +
		"during an incident."
	f.Fix = &check.Fix{Commands: []string{"timedatectl", "sudo timedatectl set-ntp true   # or install and enable chrony"},
		Verify: "timedatectl show -p NTPSynchronized --value"}
	return []check.Finding{f}
}
