package install

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func put(t *testing.T, l Layout, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(l.p(path)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(l.p(path), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestModeFor(t *testing.T) {
	l := Layout{Root: t.TempDir()}
	put(t, l, PackagedBin, "bin")
	put(t, l, HandBin, "bin")
	if m := l.ModeFor(l.p(HandBin)); m != Manual {
		t.Fatalf("no package installed: want Manual, got %v", m)
	}
	put(t, l, PackagedUnitPath, PackagedUnit())
	if m := l.ModeFor(l.p(PackagedBin)); m != Package {
		t.Fatalf("package binary + package unit: want Package, got %v", m)
	}
	if m := l.ModeFor(l.p(HandBin)); m != Conflict {
		t.Fatalf("another copy next to the package: want Conflict, got %v", m)
	}
	link := filepath.Join(l.Root, "link")
	if err := os.Symlink(l.p(PackagedBin), link); err != nil {
		t.Fatal(err)
	}
	if m := l.ModeFor(link); m != Package {
		t.Fatalf("symlink to the package binary: want Package, got %v", m)
	}
}

func TestUnitsAreDistinguishable(t *testing.T) {
	hand, pkg := Unit(HandBin, false), PackagedUnit()
	if !strings.HasPrefix(hand, handMarker) {
		t.Fatal("hand-installed unit must start with the marker the package's postinstall looks for")
	}
	if strings.Contains(pkg, handMarker) {
		t.Fatal("packaged unit must not carry the hand-install marker")
	}
	if !strings.Contains(pkg, "\nExecStart=/usr/bin/argza watch\n") {
		t.Fatal("packaged unit must run /usr/bin/argza")
	}
	// same service apart from the header and the binary path
	strip := func(s, bin string) string {
		s = s[strings.Index(s, "[Unit]"):]
		return strings.ReplaceAll(s, bin, "BIN")
	}
	if strip(hand, HandBin) != strip(pkg, PackagedBin) {
		t.Fatal("packaged and hand-installed units drifted apart")
	}
}

func TestPackagedMigratesHandInstall(t *testing.T) {
	old := isArgza
	defer func() { isArgza = old }()
	isArgza = func(p string) bool { b, _ := os.ReadFile(p); return string(b) == "argza" }

	l := Layout{Root: t.TempDir()}
	put(t, l, PackagedUnitPath, PackagedUnit())
	put(t, l, UnitPath, Unit(HandBin, true))
	put(t, l, HandBin, "argza")
	put(t, l, SysusersPath, sysusers)
	if !l.DeepOn() {
		t.Fatal("a deep hand-installed unit must be detected so the migration keeps deep mode")
	}
	var out bytes.Buffer
	if err := l.packaged(&out, l.DeepOn()); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{UnitPath, HandBin, SysusersPath} {
		if l.exists(p) {
			t.Errorf("%s should be gone after migration", p)
		}
	}
	if b, _ := os.ReadFile(l.p(DeepDropIn)); string(b) != deepDropIn {
		t.Error("deep mode was not carried over as a drop-in")
	}
	if !l.DeepOn() {
		t.Error("DeepOn after migration")
	}
	// turning deep off removes only our own drop-in
	out.Reset()
	if err := l.packaged(&out, false); err != nil {
		t.Fatal(err)
	}
	if l.exists(DeepDropIn) {
		t.Error("deep drop-in still there after install without --deep")
	}
}

func TestPackagedKeepsWhatItDidNotWrite(t *testing.T) {
	old := isArgza
	defer func() { isArgza = old }()
	isArgza = func(string) bool { return false }

	l := Layout{Root: t.TempDir()}
	put(t, l, PackagedUnitPath, PackagedUnit())
	mine := "[Service]\nExecStart=/opt/x/argza watch\n"
	put(t, l, UnitPath, mine)
	put(t, l, HandBin, "some other program")
	put(t, l, SysusersPath, "u argza 990\n")
	put(t, l, AlertsPath, "slack https://hooks.slack.com/services/secret\n")
	var out bytes.Buffer
	if err := l.packaged(&out, false); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{UnitPath, HandBin, SysusersPath, AlertsPath} {
		if !l.exists(p) {
			t.Errorf("%s was removed but argza didn't write it", p)
		}
	}
	if !strings.Contains(out.String(), "overrides the package's service") {
		t.Errorf("should warn that a foreign /etc unit overrides the package: %q", out.String())
	}
	// a hand unit that ran a binary elsewhere: remove the unit, keep /usr/local/bin/argza
	put(t, l, UnitPath, Unit("/opt/argza", false))
	isArgza = func(string) bool { return true }
	out.Reset()
	if err := l.packaged(&out, false); err != nil {
		t.Fatal(err)
	}
	if l.exists(UnitPath) || !l.exists(HandBin) {
		t.Error("only the marked unit should go; the binary it didn't run stays")
	}
	if !strings.Contains(out.String(), "comes first in PATH") {
		t.Errorf("should warn about the shadowing binary: %q", out.String())
	}
}

func TestAutoUpdate(t *testing.T) {
	l := Layout{Root: t.TempDir()}
	var out bytes.Buffer
	if err := l.autoUpdate(&out, "on", true); err == nil {
		t.Fatal("must refuse on a non-apt system")
	}
	put(t, l, "/usr/bin/apt-get", "")
	if err := l.autoUpdate(&out, "on", false); err == nil {
		t.Fatal("must need root")
	}
	put(t, l, "/etc/apt/apt.conf.d/.keep", "")
	if err := l.autoUpdate(&out, "on", true); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(l.p(AutoUpdatePath)); string(b) != AutoUpdateConf {
		t.Fatal("drop-in not written")
	}
	if err := l.autoUpdate(&out, "off", true); err != nil || l.exists(AutoUpdatePath) {
		t.Fatal("off must remove the drop-in", err)
	}
	if err := l.autoUpdate(&out, "bogus", true); err == nil {
		t.Fatal("bad action accepted")
	}
}
