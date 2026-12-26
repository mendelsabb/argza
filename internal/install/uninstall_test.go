package install

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func putFile(t *testing.T, root, path, content string) {
	t.Helper()
	f := filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// uninstall removes what argza wrote and nothing else; settings stay unless --purge.
func TestUninstallRemovesOnlyWhatArgzaWrote(t *testing.T) {
	root := t.TempDir()
	old := isArgza
	isArgza = func(p string) bool { return strings.HasSuffix(p, HandBin) }
	defer func() { isArgza = old }()

	putFile(t, root, UnitPath, handMarker+"\n[Service]\nExecStart="+HandBin+" watch\n")
	putFile(t, root, HandBin, "binary")
	putFile(t, root, SysusersPath, sysusers)
	putFile(t, root, SysusersPath+".mine", "u someone - -\n") // not ours, not in the plan
	putFile(t, root, DeepDropIn, deepDropIn)
	putFile(t, root, AutoUpdatePath, AutoUpdateConf)
	putFile(t, root, AptSources, "# argza: https://argza.com\nTypes: deb\n")
	putFile(t, root, AptKey, "key")
	putFile(t, root, "/etc/apt/sources.list.d/other.sources", "Types: deb\n")
	putFile(t, root, AlertsPath, "ntfy https://ntfy.sh/argza-secret\n")
	putFile(t, root, StateDir+"/baseline.json", "{}")

	l := Layout{Root: root}
	p := l.Plan(false)
	for _, want := range []string{UnitPath, HandBin, SysusersPath, DeepDropIn, AutoUpdatePath, AptSources, AptKey} {
		if !slices.Contains(p.Remove, want) {
			t.Errorf("plan does not remove %s: %v", want, p.Remove)
		}
	}
	if len(p.Purge) != 0 || p.Package != "" {
		t.Errorf("without --purge nothing is purged: %+v", p)
	}
	if err := l.Apply(os.Stderr, p); err != nil {
		t.Fatal(err)
	}
	for _, gone := range p.Remove {
		if _, err := os.Stat(filepath.Join(root, gone)); !os.IsNotExist(err) {
			t.Errorf("%s still there", gone)
		}
	}
	for _, kept := range []string{AlertsPath, StateDir + "/baseline.json", SysusersPath + ".mine", "/etc/apt/sources.list.d/other.sources"} {
		if _, err := os.Stat(filepath.Join(root, kept)); err != nil {
			t.Errorf("%s was deleted but must be kept", kept)
		}
	}
	if _, err := os.Stat(filepath.Join(root, filepath.Dir(DeepDropIn))); !os.IsNotExist(err) {
		t.Errorf("empty drop-in folder left behind")
	}

	// --purge: settings (with their secrets) and history go too
	p = l.Plan(true)
	if !slices.Contains(p.Purge, ConfigDir) || !slices.Contains(p.Purge, StateDir) {
		t.Fatalf("purge plan: %+v", p)
	}
	if err := l.Apply(os.Stderr, p); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{ConfigDir, StateDir} {
		if _, err := os.Stat(filepath.Join(root, d)); !os.IsNotExist(err) {
			t.Errorf("%s survived --purge", d)
		}
	}
	if !l.Plan(true).Nothing() {
		t.Errorf("after a purge there should be nothing left to do: %+v", l.Plan(true))
	}
}

// a unit, binary or repo file argza did not write is never touched
func TestUninstallKeepsWhatIsNotOurs(t *testing.T) {
	root := t.TempDir()
	old := isArgza
	isArgza = func(string) bool { return false }
	defer func() { isArgza = old }()
	putFile(t, root, UnitPath, "[Service]\nExecStart=/opt/mine\n")
	putFile(t, root, HandBin, "someone else's tool")
	putFile(t, root, AptSources, "Types: deb\nURIs: https://example.org\n")
	putFile(t, root, AptKey, "their key")

	p := Layout{Root: root}.Plan(true)
	if len(p.Remove) != 0 {
		t.Fatalf("would remove files argza did not write: %v", p.Remove)
	}
	if len(p.Keep) < 2 {
		t.Errorf("should explain what it keeps: %v", p.Keep)
	}
}

// a package install: argza tidies its own files and names the package command as the last step
func TestUninstallPackageNamesTheLastStep(t *testing.T) {
	root := t.TempDir()
	putFile(t, root, PackagedBin, "bin")
	putFile(t, root, PackagedUnitPath, "[Service]\n")
	putFile(t, root, "/usr/bin/apt-get", "")
	if got := (Layout{Root: root}).Plan(false).Package; got != "sudo apt remove argza" {
		t.Errorf("package step = %q", got)
	}
	if got := (Layout{Root: root}).Plan(true).Package; got != "sudo apt purge argza" {
		t.Errorf("purge package step = %q", got)
	}
}
