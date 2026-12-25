package install

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// AutoUpdatePath lets unattended-upgrades install argza updates from argza's own apt repository.
// Stock unattended-upgrades only auto-installs from the distribution's own origins (Allowed-Origins /
// Origins-Pattern in 50unattended-upgrades; checked on Ubuntu 24.04 and Debian 12), so without this file
// argza updates wait for `apt upgrade`. Opt-in only: nothing writes it unless the admin runs
// `sudo argza auto-update on`.
const AutoUpdatePath = "/etc/apt/apt.conf.d/51argza-auto-update"

// AutoUpdateConf matches the Origin, Label and Suite fields of argza's signed Release file
// (scripts/build-repos.sh). apt appends list entries across files, so the distro's own origins stay.
const AutoUpdateConf = `// Written by: argza auto-update on. Remove with: sudo argza auto-update off
// Lets unattended-upgrades install argza updates from argza's signed apt repository.
Unattended-Upgrade::Origins-Pattern {
	"origin=argza,label=argza,suite=stable";
};
`

// AutoUpdate turns automatic argza updates on or off, or shows their state ("on", "off", "status").
func AutoUpdate(w io.Writer, action string) error {
	l := Layout{}
	return l.autoUpdate(w, action, os.Geteuid() == 0)
}

func (l Layout) autoUpdate(w io.Writer, action string, root bool) error {
	apt := l.exists("/usr/bin/apt-get")
	switch action {
	case "status", "":
		_, err := os.Stat(l.p(AutoUpdatePath))
		switch {
		case !apt:
			fmt.Fprintln(w, "not an apt system: on dnf/yum systems, dnf-automatic (if you turned it on) updates argza "+
				"like every other package; argza changes nothing there")
		case err == nil:
			fmt.Fprintf(w, "on: unattended-upgrades may install argza updates (%s)\n", AutoUpdatePath)
			l.periodicNote(w)
		default:
			fmt.Fprintln(w, "off: argza updates arrive with `sudo apt upgrade`. Turn on: sudo argza auto-update on")
		}
		return nil
	case "on", "off":
	default:
		return errors.New("usage: argza auto-update on|off|status")
	}
	if !apt {
		return errors.New("auto-update on/off is for apt systems (Ubuntu, Debian); on dnf/yum use dnf-automatic")
	}
	if !root {
		return errors.New("run with sudo")
	}
	if action == "off" {
		if err := os.Remove(l.p(AutoUpdatePath)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		fmt.Fprintf(w, "off (removed %s)\n", AutoUpdatePath)
		return nil
	}
	if err := os.WriteFile(l.p(AutoUpdatePath), []byte(AutoUpdateConf), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(w, "on: wrote %s\n", AutoUpdatePath)
	l.periodicNote(w)
	return nil
}

// periodicNote warns when unattended-upgrades itself isn't installed or switched on.
func (l Layout) periodicNote(w io.Writer) {
	if !l.exists("/usr/bin/unattended-upgrade") {
		fmt.Fprintln(w, "note: unattended-upgrades isn't installed: sudo apt-get install unattended-upgrades")
		return
	}
	b, _ := os.ReadFile(l.p("/etc/apt/apt.conf.d/20auto-upgrades"))
	if !strings.Contains(string(b), `Unattended-Upgrade "1"`) {
		fmt.Fprintln(w, "note: unattended-upgrades is installed but not switched on: sudo dpkg-reconfigure -plow unattended-upgrades")
	}
}
