package checks

import (
	"strings"
	"testing"

	"github.com/mendelsabb/argza/internal/check"
)

func TestBlindSpotOnlyTrustsCompleteWalks(t *testing.T) {
	c := check.Check{ID: "FS-0002"}
	if b := blindSpot(c, "x", nil, true); b != nil {
		t.Fatal("a complete, fully readable walk has no blind spot")
	}
	if b := blindSpot(c, "x", []string{"/root"}, true); b == nil || b.Evidence["denied"] != "/root" {
		t.Fatalf("complete walk with a denied folder must name it: %+v", b)
	}
	b := blindSpot(c, "x", []string{"/root"}, false)
	if b == nil || b.Status != check.Unknown || b.Evidence["denied"] != "" || !strings.Contains(b.Summary+b.Reason, "/root") {
		t.Fatalf("a walk cut short must not vouch for any folder: %+v", b)
	}
	out := withBlindSpots(c, []check.Finding{c.Base(check.Fail, check.Critical)}, nil, false)
	if len(out) != 2 || out[1].Status != check.Unknown || out[1].Evidence["denied"] != "" {
		t.Fatalf("hits plus a truncated walk must add a plain unknown: %+v", out)
	}
}
