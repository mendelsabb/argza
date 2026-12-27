package report

import (
	"testing"

	"github.com/mendelsabb/argza/internal/check"
)

func TestOnlySecurityFilters(t *testing.T) {
	r := Report{Counts: map[string]int{}, Findings: []check.Finding{
		{ID: "IOC-0004", Category: "security", Status: check.Fail, Severity: check.Critical},
		{ID: "DISK-0001", Category: "ops", Status: check.Fail, Severity: check.High},
		{ID: "SEC-0001", Category: "security", Status: check.Warn, Severity: check.High},
	}}
	s := r.OnlySecurity()
	if len(s.Findings) != 2 {
		t.Fatalf("want 2 security findings, got %d", len(s.Findings))
	}
	for _, f := range s.Findings {
		if f.Category != "security" {
			t.Fatalf("ops finding leaked: %s", f.ID)
		}
	}
	if s.focus != "security" {
		t.Fatalf("focus not set: %q", s.focus)
	}
	if s.Counts[string(check.Fail)] != 1 || s.Counts[string(check.Warn)] != 1 {
		t.Fatalf("counts recomputed wrong: %v", s.Counts)
	}
}
