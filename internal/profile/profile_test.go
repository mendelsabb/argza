package profile

import (
	"testing"
	"time"

	"github.com/mendelsabb/argza/internal/check"
)

func fd(id string, st check.Status, sev check.Severity) check.Finding {
	return check.Finding{ID: id, Status: st, Severity: sev}
}

func TestCloudFirewallAdjustsButNeverHides(t *testing.T) {
	p := Default()
	p.CloudFirewall = true
	fs := p.Apply([]check.Finding{fd("FW-0001", check.Warn, check.Medium), fd("NET-0001", check.Fail, check.Critical), fd("SSH-0001", check.Fail, check.High)})
	if fs[0].Status != check.Pass || fs[0].Reason == "" {
		t.Fatalf("FW-0001 should become a noted pass: %+v", fs[0])
	}
	if fs[1].Severity != check.Medium || fs[1].Status != check.Fail || fs[1].Reason == "" {
		t.Fatalf("NET-0001 stays a problem, lower severity, with a note: %+v", fs[1])
	}
	if fs[2].Severity != check.High || fs[2].Reason != "" {
		t.Fatalf("unrelated checks are untouched: %+v", fs[2])
	}
}

func TestNeverRaises(t *testing.T) {
	p := Default()
	p.Roles = []string{"dev"}
	fs := p.Apply([]check.Finding{fd("MEM-0002", check.Warn, check.Low), fd("MEM-0002", check.Warn, check.Medium)})
	if fs[0].Severity != check.Low || fs[1].Severity != check.Low {
		t.Fatalf("dev lowers to low, never raises: %+v", fs)
	}
}

func TestIgnoreIsVisible(t *testing.T) {
	p := Default()
	p.Ignore["FW-0001"] = "we use a hardware firewall"
	f := p.Apply([]check.Finding{fd("FW-0001", check.Warn, check.Medium)})[0]
	if f.Status != check.Pass || f.Reason == "" {
		t.Fatalf("ignored = noted pass, never removed: %+v", f)
	}
}

func TestQuietHours(t *testing.T) {
	p := Default()
	p.WakeMe = "never-at-night"
	night := time.Date(2026, 1, 1, 2, 0, 0, 0, time.Local)
	day := time.Date(2026, 1, 1, 14, 0, 0, 0, time.Local)
	if p.Wake(check.High, night) || !p.Wake(check.Critical, night) || !p.Wake(check.High, day) {
		t.Fatal("at night only critical wakes you; by day everything does")
	}
	p.WakeMe = "critical"
	if p.Wake(check.High, day) || !p.Wake(check.Critical, day) {
		t.Fatal("critical-only")
	}
}

func TestRoundTrip(t *testing.T) {
	p := Default()
	p.Roles = []string{"web", "docker"}
	p.CloudFirewall = true
	p.Ignore["BAK-0001"] = "managed DB"
	s := p.String()
	for _, want := range []string{"role = web,docker", "cloud_firewall = yes", "ignore = BAK-0001 managed DB"} {
		if !contains(s, want) {
			t.Fatalf("missing %q in\n%s", want, s)
		}
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 || indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
