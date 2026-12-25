package checks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mendelsabb/argza/internal/check"
	"github.com/mendelsabb/argza/internal/host"
)

func TestRebootPendingIsCarefulAndGrowsWithTime(t *testing.T) {
	root := t.TempDir()
	must := func(p, body string) {
		t.Helper()
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	must("run/reboot-required", "*** System restart required ***\n")
	must("run/reboot-required.pkgs", "linux-image-6.8.0-90-generic\nlibc6\nlibc6\n")
	h := host.New(root, filepath.Join(root, "proc"))
	defer func(n func() time.Time) { Now = n }(Now)

	Now = func() time.Time { return time.Now().Add(2 * 24 * time.Hour) }
	f := runReboot(h)[0]
	if f.Status != check.Warn || f.Severity != check.Low {
		t.Fatalf("fresh pending reboot is a low note: %v %v", f.Status, f.Severity)
	}
	if f.Evidence["packages"] != "linux-image-6.8.0-90-generic libc6" {
		t.Fatalf("packages: %q", f.Evidence["packages"])
	}
	for _, c := range f.Fix.Commands {
		cmd, _, _ := strings.Cut(c, "#")
		if f := strings.Fields(cmd); len(f) > 0 && (f[len(f)-1] == "reboot" || strings.Contains(cmd, "shutdown")) {
			t.Fatalf("argza must never offer to run a reboot itself: %q", c)
		}
	}
	if !strings.Contains(f.Fix.Warning, "enabled") || !strings.Contains(f.Fix.Warning, "console") {
		t.Fatalf("warning must cover services coming back and a second way in: %q", f.Fix.Warning)
	}

	Now = func() time.Time { return time.Now().Add(10 * 24 * time.Hour) }
	f = runReboot(h)[0]
	if f.Severity != check.Medium || !strings.Contains(f.Summary, "waiting 10 days") {
		t.Fatalf("a reboot left for over a week matters more: %v %q", f.Severity, f.Summary)
	}
}
