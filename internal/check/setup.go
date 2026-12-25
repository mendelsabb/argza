package check

// SetupChoice lists checks about how a server is set up rather than something going wrong right now:
// no firewall, no swap, updates off, a reboot pending. Fresh cloud images ship with most of these on
// purpose (the provider can't know your ports or workload), so they are the owner's decisions to make.
// They go in the daily summary instead of a phone alert, and they cost less in the grade.
var SetupChoice = map[string]bool{
	"DISK-0005": true, "LOG-0001": true, "DOCK-0001": true, "MEM-0002": true, "NET-0004": true, "FW-0001": true,
	"SVC-0002": true, "FS-0001": true, "SEC-0001": true, "DOCK-0002": true, "UPD-0001": true, "UPD-0002": true,
	"OS-0001": true, "BAK-0001": true,
}
