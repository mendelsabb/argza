package install

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Files the one-line installer (install.sh) writes to add argza's signed package repository.
const (
	AptSources = "/etc/apt/sources.list.d/argza.sources"
	AptKey     = "/etc/apt/keyrings/argza.asc"
	YumRepo    = "/etc/yum.repos.d/argza.repo"
	RpmKey     = "/etc/pki/rpm-gpg/RPM-GPG-KEY-argza"
	StateDir   = "/var/lib/argza"
	ConfigDir  = "/etc/argza"
)

// UninstallPlan is what `argza uninstall` will do, worked out before anything is touched.
type UninstallPlan struct {
	Remove  []string // files argza can prove it wrote
	Purge   []string // folders with your settings and history, only with --purge
	Keep    []string // "path: why" for things left in place
	DelUser bool     // remove the argza system user (--purge, and only if it is a real /etc/passwd entry)
	Package string   // the package manager command still to run, "" for a hand install
}

// Plan works out what an uninstall removes. It never lists a file argza did not write: an /etc unit
// without argza's marker, a binary that is not argza, a repo file that does not name argza.com.
func (l Layout) Plan(purge bool) UninstallPlan {
	var p UninstallPlan
	rm := func(path string) { p.Remove = append(p.Remove, path) }
	keep := func(path, why string) { p.Keep = append(p.Keep, path+": "+why) }

	if _, ok := l.handUnit(); ok {
		rm(UnitPath)
	} else if l.exists(UnitPath) {
		keep(UnitPath, "not written by argza")
	}
	if l.same(DeepDropIn, deepDropIn) {
		rm(DeepDropIn)
	}
	if l.exists(HandBin) {
		if isArgza(l.p(HandBin)) {
			rm(HandBin)
		} else {
			keep(HandBin, "not an argza build")
		}
	}
	if l.same(SysusersPath, sysusers) {
		rm(SysusersPath)
	}
	if l.same(AutoUpdatePath, AutoUpdateConf) {
		rm(AutoUpdatePath)
	}
	// the repository: the source file names argza.com; its key goes with it
	if l.mentions(AptSources, "argza.com") {
		rm(AptSources)
		if l.exists(AptKey) {
			rm(AptKey)
		}
	}
	if l.mentions(YumRepo, "argza") {
		rm(YumRepo)
		if l.exists(RpmKey) {
			rm(RpmKey)
		}
	}

	for _, d := range []string{ConfigDir, StateDir} {
		if !l.exists(d) {
			continue
		}
		if purge {
			p.Purge = append(p.Purge, d)
		} else if d == ConfigDir {
			keep(d, "your alert channels and setup answers (--purge deletes them)")
		} else {
			keep(d, "the day-one record and alert history (--purge deletes it)")
		}
	}
	if purge && l.Root == "" && staticUser() {
		p.DelUser = true
	}

	if l.exists(PackagedBin) || l.exists(PackagedUnitPath) {
		verb := "remove"
		if purge {
			verb = "purge"
		}
		switch {
		case l.exists("/usr/bin/apt-get"):
			p.Package = "sudo apt " + verb + " argza"
		case l.exists("/usr/bin/dnf"):
			p.Package = "sudo dnf remove argza"
		case l.exists("/usr/bin/yum"):
			p.Package = "sudo yum remove argza"
		default:
			p.Package = "remove the argza package with your package manager"
		}
	}
	return p
}

// Nothing reports whether there is nothing at all to do.
func (p UninstallPlan) Nothing() bool {
	return len(p.Remove) == 0 && len(p.Purge) == 0 && !p.DelUser && p.Package == ""
}

// Print shows the plan in plain words.
func (p UninstallPlan) Print(w io.Writer) {
	fmt.Fprintln(w, "argza uninstall will:")
	fmt.Fprintln(w, "  stop and disable the argza service (if it is there)")
	for _, f := range p.Remove {
		fmt.Fprintln(w, "  delete  "+f)
	}
	for _, d := range p.Purge {
		fmt.Fprintln(w, "  delete  "+d+"/  (all of it)")
	}
	if p.DelUser {
		fmt.Fprintln(w, "  delete  the argza system user")
	}
	if len(p.Keep) > 0 {
		fmt.Fprintln(w, "and keep:")
		for _, k := range p.Keep {
			fmt.Fprintln(w, "  "+k)
		}
	}
	if p.Package != "" {
		fmt.Fprintln(w, "argza was installed as a package; the last step is yours: "+p.Package)
	}
}

// Apply carries out the plan. On a real system (Root "") it also stops the service, reloads systemd
// and removes the user. It goes on after a failed step and returns the first error.
func (l Layout) Apply(w io.Writer, p UninstallPlan) error {
	var first error
	fail := func(err error) {
		if err != nil && first == nil {
			first = err
		}
	}
	if l.Root == "" {
		// a missing service is fine: the point is that nothing argza runs is left running
		_ = exec.Command("systemctl", "disable", "--now", "argza").Run()
		fmt.Fprintln(w, "  ✔ service stopped and disabled")
	}
	for _, f := range p.Remove {
		if err := os.Remove(l.p(f)); err != nil && !os.IsNotExist(err) {
			fmt.Fprintf(w, "  ✗ %s: %v\n", f, err)
			fail(err)
			continue
		}
		fmt.Fprintln(w, "  ✔ deleted "+f)
	}
	// the drop-in folder, if argza's file was the only thing in it
	_ = os.Remove(filepath.Dir(l.p(DeepDropIn)))
	for _, d := range p.Purge {
		if err := os.RemoveAll(l.p(d)); err != nil {
			fmt.Fprintf(w, "  ✗ %s: %v\n", d, err)
			fail(err)
			continue
		}
		fmt.Fprintln(w, "  ✔ deleted "+d+"/")
	}
	if l.Root == "" {
		_ = exec.Command("systemctl", "daemon-reload").Run()
		_ = exec.Command("systemctl", "reset-failed", "argza").Run()
		if p.DelUser {
			if out, err := exec.Command("userdel", "argza").CombinedOutput(); err != nil {
				fmt.Fprintf(w, "  ✗ argza user: %v %s\n", err, strings.TrimSpace(string(out)))
				fail(err)
			} else {
				fmt.Fprintln(w, "  ✔ deleted the argza user")
			}
		}
	}
	return first
}

func (l Layout) same(path, content string) bool {
	b, err := os.ReadFile(l.p(path))
	return err == nil && bytes.Equal(b, []byte(content))
}

func (l Layout) mentions(path, word string) bool {
	b, err := os.ReadFile(l.p(path))
	return err == nil && bytes.Contains(b, []byte(word))
}
