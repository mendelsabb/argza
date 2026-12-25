// Package install writes the systemd unit that runs `argza watch`, only when an admin runs
// `sudo argza install`. (setup and auto-update also write their own files under /etc; fix changes what
// you confirm.)
package install

import (
	"bytes"
	"debug/buildinfo"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Where a hand install (`sudo argza install`, menu option 4) puts things.
const (
	UnitPath = "/etc/systemd/system/argza.service"
	HandBin  = "/usr/local/bin/argza"
	// SysusersPath declares the argza system user the standard way (systemd-sysusers).
	SysusersPath = "/etc/sysusers.d/argza.conf"
	// handMarker is the first line of every unit `argza install` writes: the package's postinstall uses it to
	// recognise (and replace) a hand-installed service, and never touches an /etc unit without it.
	handMarker = "# Installed by: argza install."
)

// Where the .deb/.rpm puts things (see packaging/nfpm.yaml).
const (
	PackagedBin          = "/usr/bin/argza"
	PackagedUnitPath     = "/usr/lib/systemd/system/argza.service"
	PackagedSysusersPath = "/usr/lib/sysusers.d/argza.conf"
	// DeepDropIn turns on --deep for the packaged unit without editing it (upgrades replace that file).
	DeepDropIn = "/etc/systemd/system/argza.service.d/deep.conf"
)

//go:embed sysusers.conf
var sysusers string

const deepDropIn = `# Written by: argza install --deep. Turn off with: sudo argza install
# deep mode: may read root-only files (crontabs, certificates, configs). Still never opens secret files.
[Service]
CapabilityBoundingSet=CAP_DAC_READ_SEARCH
AmbientCapabilities=CAP_DAC_READ_SEARCH
`

// Layout is the filesystem argza installs into. Root is "" on a real system; tests point it at a temp dir.
type Layout struct{ Root string }

func (l Layout) p(path string) string { return filepath.Join(l.Root, path) }

func (l Layout) exists(path string) bool { _, err := os.Stat(l.p(path)); return err == nil }

// Mode is how `argza install` should behave on this machine.
type Mode int

const (
	// Manual: no package; copy the binary to /usr/local/bin and write the unit to /etc (the original behaviour).
	Manual Mode = iota
	// Package: running the package's /usr/bin/argza next to the package's unit; write nothing but the
	// alerts file, the user, and the optional --deep drop-in.
	Package
	// Conflict: the package is installed but this is another copy of argza. Installing it by hand would
	// override the package's service, so refuse and point at /usr/bin/argza.
	Conflict
)

// ModeFor decides the install mode for the argza binary at exe.
func (l Layout) ModeFor(exe string) Mode {
	if !l.exists(PackagedUnitPath) {
		return Manual
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	if exe == l.p(PackagedBin) {
		return Package
	}
	return Conflict
}

// ModeFor is Layout.ModeFor on the real system.
func ModeFor(exe string) Mode { return Layout{}.ModeFor(exe) }

// DeepOn reports whether the installed service runs in deep mode (hand-installed unit or package drop-in).
func (l Layout) DeepOn() bool {
	if l.exists(DeepDropIn) {
		return true
	}
	b, err := os.ReadFile(l.p(UnitPath))
	return err == nil && bytes.Contains(b, []byte("\nAmbientCapabilities=CAP_DAC_READ_SEARCH"))
}

// DeepOn is Layout.DeepOn on the real system.
func DeepOn() bool { return Layout{}.DeepOn() }

// isArgza reports whether the file at path is a argza build (Go build info names our main package).
var isArgza = func(path string) bool {
	bi, err := buildinfo.ReadFile(path)
	return err == nil && bi.Path == "github.com/mendelsabb/argza/cmd/argza"
}

// handUnit returns the hand-installed unit and true if /etc holds one that argza itself wrote.
func (l Layout) handUnit() (string, bool) {
	b, err := os.ReadFile(l.p(UnitPath))
	if err != nil || !bytes.HasPrefix(b, []byte(handMarker)) {
		return "", false
	}
	return string(b), true
}

// packaged sets up the package's service: the --deep drop-in on or off, and it retires a hand install that
// would otherwise win (/etc beats /usr/lib, /usr/local/bin comes first in PATH). It only removes files that
// argza itself wrote: the /etc unit with argza's marker, the binary that unit ran (if it really is
// argza), and a sysusers file identical to the packaged one. A unit you wrote yourself is kept.
func (l Layout) packaged(w io.Writer, deep bool) error {
	if deep {
		if err := os.MkdirAll(filepath.Dir(l.p(DeepDropIn)), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(l.p(DeepDropIn), []byte(deepDropIn), 0o644); err != nil {
			return err
		}
		fmt.Fprintf(w, "deep mode on (%s)\n", DeepDropIn)
	} else if b, err := os.ReadFile(l.p(DeepDropIn)); err == nil && bytes.Equal(b, []byte(deepDropIn)) {
		if err := os.Remove(l.p(DeepDropIn)); err != nil {
			return err
		}
		fmt.Fprintf(w, "deep mode off (removed %s)\n", DeepDropIn)
	}
	if old, ok := l.handUnit(); ok {
		if err := os.Remove(l.p(UnitPath)); err != nil {
			return err
		}
		fmt.Fprintf(w, "removed the hand-installed %s: the package's service replaces it\n", UnitPath)
		if strings.Contains(old, "\nExecStart="+HandBin+" watch") && isArgza(l.p(HandBin)) {
			if err := os.Remove(l.p(HandBin)); err != nil {
				return err
			}
			fmt.Fprintf(w, "removed the hand-installed %s: %s is the one now\n", HandBin, PackagedBin)
		}
	} else if b, err := os.ReadFile(l.p(UnitPath)); err == nil && len(b) > 0 {
		fmt.Fprintf(w, "note: %s (not written by argza) overrides the package's service; kept it\n", UnitPath)
	}
	if b, err := os.ReadFile(l.p(SysusersPath)); err == nil && string(b) == sysusers {
		_ = os.Remove(l.p(SysusersPath))
	}
	if l.exists(HandBin) && isArgza(l.p(HandBin)) {
		fmt.Fprintf(w, "note: another argza at %s comes first in PATH; remove it: sudo rm %s\n", HandBin, HandBin)
	}
	return nil
}

// staticUser reports whether argza is a real entry in /etc/passwd (not a systemd dynamic user, which
// name lookups also find while the old service runs).
func staticUser() bool {
	b, err := os.ReadFile("/etc/passwd")
	return err == nil && (strings.HasPrefix(string(b), "argza:") || strings.Contains(string(b), "\nargza:"))
}

// ensureUser creates the argza system user if it doesn't exist yet. sysusersFile is the package's
// declaration, or (hand install) the one written to /etc/sysusers.d.
func ensureUser(sysusersFile string, write bool) error {
	if write {
		if err := os.MkdirAll(filepath.Dir(sysusersFile), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(sysusersFile, []byte(sysusers), 0o644); err != nil {
			return err
		}
	}
	if staticUser() {
		return nil
	}
	// Upgrading from a version that ran as a dynamic user: while that service runs, its user "argza" is
	// visible to name lookups and the user tools would skip creating the real one. Stop it first.
	if old, err := os.ReadFile(UnitPath); err == nil && strings.Contains(string(old), "DynamicUser=yes") {
		_ = exec.Command("systemctl", "stop", "argza").Run()
	}
	// install time only (never while scanning or watching): the system's own user tools
	out, err := exec.Command("systemd-sysusers", sysusersFile).CombinedOutput()
	if !staticUser() {
		out2, err2 := exec.Command("useradd", "--system", "--no-create-home", "--home-dir", "/nonexistent",
			"--shell", "/usr/sbin/nologin", "argza").CombinedOutput()
		if !staticUser() {
			return fmt.Errorf("could not create the argza system user: %v %s %v %s", err, out, err2, out2)
		}
	}
	return nil
}

const AlertsPath = "/etc/argza/alerts.conf"

// Unit is a hardened, resource-capped service. It can read the system, write only /var/lib/argza, send
// alerts out, and nothing else. Hard limits mean it can never eat the machine.
func Unit(bin string, deep bool) string {
	return unit(fmt.Sprintf("%s Remove with: sudo systemctl disable --now argza && sudo rm %s", handMarker, UnitPath), bin, deep)
}

// PackagedUnit is the same service as shipped by the .deb/.rpm in /usr/lib/systemd/system. Its header
// deliberately differs from the hand-installed one, so migration can tell the two apart.
func PackagedUnit() string {
	return unit("# Shipped by the argza package. Turn it on: sudo argza (option 4) or sudo systemctl enable --now argza\n"+
		"# Don't edit this file (upgrades replace it). Change settings with: sudo systemctl edit argza", PackagedBin, false)
}

func unit(header, bin string, deep bool) string {
	caps := "CapabilityBoundingSet=\nAmbientCapabilities="
	if deep {
		caps = "# deep mode: may read root-only files (crontabs, certificates, configs). Still never opens secret files.\n" +
			"CapabilityBoundingSet=CAP_DAC_READ_SEARCH\nAmbientCapabilities=CAP_DAC_READ_SEARCH"
	}
	return fmt.Sprintf(`%s
[Unit]
Description=argza: watches this server for problems and alerts you
After=network-online.target
Wants=network-online.target
# never give up restarting: killing argza over and over must not leave the server unwatched
StartLimitIntervalSec=0

[Service]
Type=notify
NotifyAccess=main
WatchdogSec=60
ExecStart=%s watch
Restart=always
RestartSec=10
# a broken alerts.conf (exit 78) won't fix itself by restarting: stop and show the error instead
RestartPreventExitStatus=78
LoadCredential=alerts:%s

# who: an unprivileged user, no root, no privilege escalation
# a dedicated system user with no login, no home and no privileges (created at install from sysusers.d).
# Not DynamicUser: the system D-Bus can't authenticate dynamic users on many distros, and argza asks
# systemd over D-Bus which services failed.
User=argza
Group=argza
%s
NoNewPrivileges=yes
StateDirectory=argza
StateDirectoryMode=0755
UMask=0077

# what it can touch: read-only view of the system, private /tmp and /dev, no kernel or cgroup changes
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
RemoveIPC=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @mount @swap @reboot @module @raw-io
# read the clock's sync state (TIME-0001); changing the clock still needs CAP_SYS_TIME, which argza doesn't have
SystemCallFilter=adjtimex
SystemCallErrorNumber=EPERM
RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6

# how much: it can never take over the machine
MemoryHigh=48M
MemoryMax=64M
CPUQuota=10%%
TasksMax=32
Nice=10
IOSchedulingClass=idle
LimitCORE=0
LimitNOFILE=1024

[Install]
WantedBy=multi-user.target
`, header, bin, AlertsPath, caps)
}

const alertsTemplate = `# argza alert channels. One per line: <type> <url>. This file holds secrets (webhook and bot tokens):
# keep it root-only (0600). systemd hands it to argza as a credential; it never appears in logs or reports.
#
# heartbeat https://hc-ping.com/<uuid>   (optional: pinged every 5 min, so an outside service tells you if the
#                                          whole server, or argza, goes silent; it pings <url>/fail when
#                                          alerts have failed to go out for 10 min)
# slack    https://hooks.slack.com/services/XXX/YYY/ZZZ
# discord  https://discord.com/api/webhooks/XXX/YYY
# ntfy     https://ntfy.sh/your-secret-topic
# telegram https://api.telegram.org/bot<TOKEN>/sendMessage?chat_id=<CHAT_ID>
# webhook  https://example.com/your-endpoint      (JSON body)
#
# Only alert at or above this severity (critical, high, medium, low):
min_severity medium
`

// Write installs the service and, if missing, an alerts template. It never overwrites the alerts file and
// it does not start anything: the admin runs systemctl. Run from the package's /usr/bin/argza it writes
// no unit (the package ships one) and retires a hand install; see Mode.
func Write(w io.Writer, bin string, deep bool) error {
	if os.Geteuid() != 0 {
		return errors.New("run with sudo: installing a system service needs root")
	}
	abs, err := filepath.Abs(bin)
	if err != nil || strings.ContainsAny(abs, " \t\n\"'\\") {
		return errors.New("put argza in a path without spaces, e.g. /usr/local/bin/argza")
	}
	l := Layout{}
	mode := l.ModeFor(abs)
	if mode == Conflict {
		return fmt.Errorf("the argza package is installed: use its copy instead (sudo %s install), "+
			"or remove this one (%s)", PackagedBin, abs)
	}
	// the folder is readable (the unprivileged service reads profile.conf from it); alerts.conf inside
	// stays root-only (0600) and reaches the service as a systemd credential
	if err := os.MkdirAll(filepath.Dir(AlertsPath), 0o755); err != nil {
		return err
	}
	_ = os.Chmod(filepath.Dir(AlertsPath), 0o755)
	if _, err := os.Stat(AlertsPath); errors.Is(err, os.ErrNotExist) {
		if err := os.WriteFile(AlertsPath, []byte(alertsTemplate), 0o600); err != nil {
			return err
		}
		fmt.Fprintf(w, "created %s (add your alert channel there)\n", AlertsPath)
	} else {
		fmt.Fprintf(w, "kept existing %s\n", AlertsPath)
	}
	if mode == Package {
		if err := ensureUser(PackagedSysusersPath, false); err != nil {
			return err
		}
		if err := l.packaged(w, deep); err != nil {
			return err
		}
		fmt.Fprintf(w, "using the package's service (%s)\n\nStart it:\n  sudo systemctl daemon-reload && sudo systemctl enable --now argza\n"+
			"Watch it:\n  journalctl -u argza -f\n", PackagedUnitPath)
		return nil
	}
	if err := ensureUser(SysusersPath, true); err != nil {
		return err
	}
	if err := os.WriteFile(UnitPath, []byte(Unit(abs, deep)), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(w, "wrote %s\n\nStart it:\n  sudo systemctl daemon-reload && sudo systemctl enable --now argza\n"+
		"Watch it:\n  journalctl -u argza -f\n", UnitPath)
	return nil
}
