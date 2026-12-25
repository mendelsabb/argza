package watch

import (
	"testing"

	"github.com/mendelsabb/argza/internal/check"
)

func TestOneSelfHealedCrashGoesToTheSummary(t *testing.T) {
	low := check.Finding{ID: "SVC-0003", Status: check.Warn, Severity: check.Low}
	high := check.Finding{ID: "SVC-0003", Status: check.Warn, Severity: check.High}
	if classOf(low) != classSummary || classOf(high) != classNow {
		t.Fatalf("one crash: summary; a loop: now (got %v, %v)", classOf(low), classOf(high))
	}
}

func TestPackageSystemAccountGoesToTheSummary(t *testing.T) {
	sys := check.Finding{ID: "USR-0003", Status: check.Warn, Severity: check.Low}
	login := check.Finding{ID: "USR-0003", Status: check.Warn, Severity: check.High}
	if classOf(sys) != classSummary || classOf(login) != classNow {
		t.Fatal("system account: summary; login account: now")
	}
}
