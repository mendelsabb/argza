package report

import (
	"testing"

	"github.com/mendelsabb/argza/internal/check"
)

func grade(fs ...check.Finding) string { g, _ := Report{Findings: fs}.Grade(); return g }

func warn(id string, sev check.Severity) check.Finding {
	return check.Finding{ID: id, Status: check.Warn, Severity: sev}
}

// A fresh cloud image ships with these defaults on purpose; it shouldn't look like a neglected server.
func TestFreshImageDefaultsStillGetAB(t *testing.T) {
	// what a fresh Ubuntu cloud image really shows: scored 72 (C) before
	if g := grade(warn("FW-0001", check.Medium), warn("MEM-0002", check.Medium), cloudInit(),
		warn("UPD-0002", check.Medium)); g != "B" {
		t.Fatalf("fresh image defaults graded %s, want B", g)
	}
}

// Real problems still cost in full.
func TestRealProblemsStillCost(t *testing.T) {
	if g := grade(warn("FW-0001", check.Medium), warn("NET-0001", check.High), warn("SSH-0001", check.High)); g == "A" || g == "B" {
		t.Fatalf("exposed database + password SSH graded %s", g)
	}
	if g := grade(warn("DISK-0001", check.Critical)); g == "A" || g == "B" {
		t.Fatalf("full disk graded %s", g)
	}
}

// Softening must never hide real damage behind the cap.
func TestDamageIsNeverSoftened(t *testing.T) {
	if g := grade(warn("OS-0001", check.High), warn("SEC-0001", check.High), warn("FS-0001", check.Medium),
		warn("BAK-0001", check.Medium)); g == "A" || g == "B" {
		t.Fatalf("EOL OS + readable secrets + writable webroot + no backups graded %s", g)
	}
}

func cloudInit() check.Finding {
	f := warn("USR-0002", check.Medium)
	f.Evidence = map[string]string{"file": "/etc/sudoers.d/90-cloud-init-users"}
	return f
}

// A NOPASSWD line outside cloud-init's file is not an image default.
func TestPlantedSudoIsNotSoftened(t *testing.T) {
	planted := warn("USR-0002", check.Medium)
	planted.Evidence = map[string]string{"file": "/etc/sudoers.d/zz"}
	_, soft := Report{Findings: []check.Finding{cloudInit()}}.Grade()
	_, full := Report{Findings: []check.Finding{planted}}.Grade()
	if full >= soft {
		t.Fatalf("planted sudo scored %d, cloud-init %d", full, soft)
	}
}
