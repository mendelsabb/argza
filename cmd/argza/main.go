// argza finds the problems most likely to hurt a Linux server and tells you, or your tools, how to fix
// them. scan, watch, explain, status and mcp only read. Only `fix` changes the system, one command at a time
// after you confirm it; only `watch` sends anything, and only to the alert channels you configure.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/mendelsabb/argza/internal/check"
	"github.com/mendelsabb/argza/internal/checks"
	"github.com/mendelsabb/argza/internal/host"
	"github.com/mendelsabb/argza/internal/install"
	"github.com/mendelsabb/argza/internal/mcp"
	"github.com/mendelsabb/argza/internal/profile"
	"github.com/mendelsabb/argza/internal/redact"
	"github.com/mendelsabb/argza/internal/report"
	"github.com/mendelsabb/argza/internal/rules"
	"github.com/mendelsabb/argza/internal/safefile"
	"github.com/mendelsabb/argza/internal/ui"
	"github.com/mendelsabb/argza/internal/watch"
)

var version = "0.1.0-dev"

const usage = `argza finds what is most likely to hurt this Linux server, and how to fix it.

Usage:
  argza scan [--all] [--security] [--json|--plain]  scan this machine (read-only, nothing leaves it)
  argza explain <ID>              everything about one finding, ready to paste into a chat
  argza                           a menu (in a terminal)
  sudo argza setup                answer 7 questions so checks fit this server
  sudo argza fix [ID]             fix problems step by step; asks before running anything
  sudo argza start [--deep]       start watching 24/7 (installs the background service; stop: sudo argza stop)
  sudo argza status               is argza watching? when did it last check?
  sudo argza test-alert           send a test message to your phone/Slack/Discord
  sudo argza changes [week]       what changed since day one (or last week): accounts, ports, services...
  argza rules                     does this server keep the team rules? (` + rules.Path + `)
  sudo argza rules init [pack]    write a starter rules file (packs: basics, production, strict)
  argza list                      list every check
  argza watch                     keep watching and alert on changes (used by the service)
  sudo argza install [--deep]     only install the background service, without starting it
  argza install --print [--deep]  only print the service file (--package: the one the .deb/.rpm ships)
  sudo argza uninstall [--purge]  remove argza; shows what it deletes and asks first (--yes: don't ask)
  sudo argza auto-update on|off   let unattended-upgrades install argza updates (apt; off by default)
  argza mcp                       MCP server on stdin/stdout for AI assistants (read-only)
  argza version

Exit codes: 0 nothing to fix, 1 warnings, 2 high or critical problems.
`

func main() {
	if len(os.Args) < 2 {
		if style().Color { // a person at a terminal: show the menu
			h := host.New("/", "/proc")
			ui.UI{H: h, Version: version, St: style(), In: profile.NewAsk(os.Stdin), Out: os.Stdout}.Menu()
			return
		}
		fmt.Print(usage)
		os.Exit(0)
	}
	cmd, args := os.Args[1], os.Args[2:]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	all := fs.Bool("all", false, "show every finding, including what could not be checked")
	security := fs.Bool("security", false, "scan: only the breach/exposure checks (the \"is this box safe right now\" view)")
	asJSON := fs.Bool("json", false, "machine-readable JSON output")
	plain := fs.Bool("plain", false, "plain text report (no colours or layout), e.g. for email or logs")
	root := fs.String("root", "/", "filesystem root (for testing images and fixtures)")
	proc := fs.String("proc", "/proc", "proc filesystem location")
	deep := fs.Bool("deep", false, "install: let the service read root-only files (never secret files)")
	printOnly := fs.Bool("print", false, "install: print the unit instead of writing it")
	pkgUnit := fs.Bool("package", false, "install --print: print the unit the .deb/.rpm ships (/usr/bin/argza)")
	purge := fs.Bool("purge", false, "uninstall: also delete settings, history and the argza user")
	yes := fs.Bool("yes", false, "uninstall: don't ask (for scripts)")
	alerts := fs.String("alerts", "", "watch: alerts config file (default: systemd credential or /etc/argza/alerts.conf)")
	state := fs.String("state", os.Getenv("STATE_DIRECTORY"), "watch: directory for the last report and alert history")
	fast := fs.Duration("fast", 2*time.Second, "watch: interval for fast probes (ports, OOM, read-only disks)")
	full := fs.Duration("full", 10*time.Minute, "watch: interval for a full scan")
	remind := fs.Duration("remind", 24*time.Hour, "watch: re-alert open high/critical problems this often (0 = never)")
	_ = fs.Parse(reorder(args))
	if *fast < time.Second || *full < time.Minute || *remind < 0 {
		fmt.Fprintln(os.Stderr, "argza: --fast must be at least 1s, --full at least 1m, --remind not negative")
		os.Exit(64)
	}

	h := host.New(*root, *proc)
	switch cmd {
	case "scan":
		start := time.Now()
		r := report.New(h, version, ui.Scan(h))
		r.Run["duration"] = time.Since(start).Round(10 * time.Millisecond).String()
		if *security {
			r = r.OnlySecurity()
		}
		switch {
		case *asJSON:
			_ = r.JSON(os.Stdout)
		case *plain:
			r.Text(os.Stdout, *all)
		default:
			r.Pretty(os.Stdout, style(), *all)
		}
		os.Exit(r.ExitCode())
	case "explain":
		if fs.NArg() != 1 {
			fmt.Fprintln(os.Stderr, "usage: argza explain <ID>")
			os.Exit(64)
		}
		id := strings.ToUpper(fs.Arg(0))
		r := report.New(h, version, ui.Scan(h))
		found := false
		for _, f := range r.Findings {
			if f.ID == id {
				if *plain || !style().Color {
					report.Explain(os.Stdout, f)
				} else {
					report.PrettyExplain(os.Stdout, style(), f)
				}
				fmt.Println()
				found = true
			}
		}
		if !found {
			fmt.Fprintf(os.Stderr, "no check with ID %s (see `argza list`)\n", id)
			os.Exit(64)
		}
	case "watch":
		cfg, err := watch.LoadConfig(*alerts)
		if err != nil {
			fmt.Fprintln(os.Stderr, "argza:", err)
			os.Exit(78)
		}
		stop := make(chan struct{})
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		go func() { <-sig; close(stop) }()
		watch.New(h, watch.Options{Version: version, StateDir: *state, FullEvery: *full, Fast: *fast,
			Medium: 15 * time.Second, Remind: *remind}, watch.NewSenderIn(cfg, *state)).Run(stop)
	case "mcp":
		if err := mcp.Serve(h, version, os.Stdin, os.Stdout); err != nil {
			os.Exit(1)
		}
	case "uninstall":
		os.Exit(uninstallCmd(*purge, *yes))
	case "install":
		bin, _ := os.Executable()
		if *printOnly {
			if *pkgUnit {
				fmt.Print(install.PackagedUnit())
			} else {
				fmt.Print(install.Unit(bin, *deep))
			}
			return
		}
		if err := install.Write(os.Stdout, bin, *deep); err != nil {
			fmt.Fprintln(os.Stderr, "argza:", err)
			os.Exit(1)
		}
	case "setup", "fix", "status", "menu", "test-alert", "changes", "start", "stop":
		u := ui.UI{H: h, Version: version, St: style(), In: profile.NewAsk(os.Stdin), Out: os.Stdout}
		switch cmd {
		case "setup":
			u.Setup()
		case "fix":
			u.Fix(strings.ToUpper(fs.Arg(0)))
		case "status":
			u.Status()
		case "start", "stop":
			if os.Geteuid() != 0 {
				fmt.Fprintf(os.Stderr, "argza: run with sudo: sudo argza %s\n", cmd)
				os.Exit(1)
			}
			ok := u.Stop
			if cmd == "start" {
				ok = func() bool { return u.Start(*deep) }
			}
			if !ok() {
				os.Exit(1)
			}
		case "changes":
			since := "day-one"
			if fs.Arg(0) == "week" {
				since = "week"
			}
			u.Changes(since)
		case "test-alert":
			if os.Geteuid() != 0 {
				fmt.Fprintln(os.Stderr, "argza: run with sudo (the alerts file is root-only)")
				os.Exit(1)
			}
			if !u.TestAlert() {
				os.Exit(1)
			}
		default:
			u.Menu()
		}
	case "auto-update":
		if err := install.AutoUpdate(os.Stdout, fs.Arg(0)); err != nil {
			fmt.Fprintln(os.Stderr, "argza:", err)
			os.Exit(1)
		}
	case "rules":
		os.Exit(rulesCmd(h, fs.Arg(0), fs.Arg(1), *asJSON))
	case "list":
		for _, c := range check.All() {
			fmt.Printf("%-10s %-9s %s\n", c.ID, c.Category, c.Title)
		}
	case "version", "--version", "-v":
		fmt.Println("argza", version)
	default:
		fmt.Print(usage)
		os.Exit(64)
	}
}

// style turns colours on only for a real terminal, and never when NO_COLOR is set (no-color.org).
func style() report.Style {
	st, err := os.Stdout.Stat()
	tty := err == nil && st.Mode()&os.ModeCharDevice != 0
	return report.Style{Color: tty && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"}
}

var takesValue = map[string]bool{"root": true, "proc": true, "alerts": true, "state": true, "fast": true, "full": true, "remind": true}

// reorder lets flags come after positional arguments (argza explain SSH-0001 --root x).
func reorder(args []string) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			flags = append(flags, a)
			if takesValue[strings.TrimLeft(a, "-")] && !strings.Contains(a, "=") && i+1 < len(args) {
				flags = append(flags, args[i+1])
				i++
			}
			continue
		}
		pos = append(pos, a)
	}
	return append(flags, pos...)
}

// rulesCmd shows the team rules and whether this server keeps them, or writes a starter file.
func rulesCmd(h *host.Host, sub, pack string, asJSON bool) int {
	st := style()
	switch sub {
	case "init":
		if pack == "" {
			pack = "basics"
		}
		if _, ok := rules.Packs[pack]; !ok {
			fmt.Fprintf(os.Stderr, "argza: unknown pack %q (packs: %s)\n", pack, strings.Join(rules.PackNames(), ", "))
			return 64
		}
		if _, err := os.Stat(rules.Path); err == nil {
			fmt.Fprintf(os.Stderr, "argza: %s already exists; edit it instead (nothing was changed)\n", rules.Path)
			return 1
		}
		if err := os.MkdirAll("/etc/argza", 0o755); err != nil {
			fmt.Fprintln(os.Stderr, "argza: run with sudo:", err)
			return 1
		}
		text := strings.Replace(rules.Template, "# pack = production   ", "pack = "+pack+strings.Repeat(" ", max(0, 13-len(pack))), 1)
		if err := safefile.WriteAtomic("/etc/argza", "rules.conf", []byte(text), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "argza: run with sudo:", err)
			return 1
		}
		fmt.Printf("Wrote %s (pack: %s). Edit it, then run: argza rules\n", rules.Path, pack)
		fmt.Println("The watcher picks up changes at its next full scan (within 10 minutes).")
		return 0
	case "", "check":
	default:
		fmt.Fprintln(os.Stderr, "usage: argza rules [init [pack]]")
		return 64
	}
	r := rules.Load(h)
	if !r.Exists {
		fmt.Printf("No team rules on this server yet (%s).\nStart from a ready-made pack:  sudo argza rules init production\n", rules.Path)
		return 0
	}
	res := checks.EvaluateRules(h, r, time.Now())
	if asJSON {
		e := json.NewEncoder(os.Stdout)
		e.SetIndent("", "  ")
		_ = e.Encode(map[string]any{"group": r.Group, "packs": r.Packs, "rules": res, "problems": r.Problems})
	} else {
		title := "Team rules"
		if r.Group != "" {
			title += " · " + r.Group
		}
		if len(r.Packs) > 0 {
			title += " · pack " + strings.Join(r.Packs, " + ")
		}
		fmt.Println(st.Bold(title))
		fmt.Println()
	}
	kept, broken, unchecked := 0, 0, 0
	for _, rr := range res {
		switch {
		case rr.Unchecked != "":
			unchecked++
		case rr.Kept:
			kept++
		default:
			broken++
		}
		if asJSON {
			continue
		}
		switch {
		case rr.Unchecked != "":
			fmt.Printf("  %s %s\n      couldn't check: %s\n", st.Dim("?"), rr.Want, rr.Unchecked)
		case rr.Kept:
			fmt.Printf("  %s %s\n", st.Green("✔"), rr.Want)
		default:
			fmt.Printf("  %s %s\n", st.Red("✗"), rr.Want)
			for _, b := range rr.Breaks {
				fmt.Printf("      %s\n", redact.StripControl(b))
			}
		}
		for _, e := range rr.Excepted {
			fmt.Printf("      %s %s\n", st.Dim("allowed:"), e)
		}
		for _, e := range rr.Expired {
			fmt.Printf("      %s %s\n", st.Yellow("exception over:"), e)
		}
	}
	if !asJSON {
		if len(r.Managed) > 0 {
			who := "config management"
			if len(r.ManagedBy) > 0 {
				who = strings.Join(r.ManagedBy, ", ")
			}
			fmt.Printf("  %s only %s changes %s (hand edits alert; see POL-0002)\n", st.Dim("•"), who, strings.Join(r.Managed, " "))
		}
		if r.Window != nil {
			fmt.Printf("  %s changes allowed %s; changes outside it are flagged\n", st.Dim("•"), r.Window.Text)
		}
		fmt.Println()
		for _, p := range r.Problems {
			fmt.Printf("  %s %s %s\n", st.Yellow("!"), rules.Path, p)
		}
		fmt.Printf("%d of %d rules kept", kept, len(res))
		if unchecked > 0 {
			fmt.Printf(" · %d need sudo to check", unchecked)
		}
		fmt.Println()
	}
	if broken > 0 {
		return 2
	}
	return 0
}

// uninstallCmd removes argza: it shows the plan, asks for "yes" (unless --yes) and removes only files
// argza wrote. Settings and history stay unless --purge.
func uninstallCmd(purge, yes bool) int {
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "argza: run with sudo: sudo argza uninstall")
		return 1
	}
	l := install.Layout{}
	p := l.Plan(purge)
	if p.Nothing() {
		_ = exec.Command("systemctl", "disable", "--now", "argza").Run() // a unit someone else wrote may still run it
		fmt.Println("argza is not installed here: nothing to remove.")
		return 0
	}
	p.Print(os.Stdout)
	if !yes {
		if !isTerminal(os.Stdin) {
			fmt.Fprintln(os.Stderr, "argza: not a terminal; add --yes to uninstall without asking")
			return 1
		}
		fmt.Print("\nType yes to uninstall: ")
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if strings.TrimSpace(strings.ToLower(line)) != "yes" {
			fmt.Println("Nothing changed.")
			return 1
		}
	}
	err := l.Apply(os.Stdout, p)
	switch {
	case err != nil:
		fmt.Fprintln(os.Stderr, "argza: some steps failed (above); nothing else was touched")
		return 1
	case p.Package != "":
		fmt.Println("\nLast step: " + p.Package)
	default:
		fmt.Println("\nargza is uninstalled.")
	}
	return 0
}

// isTerminal asks the kernel, so /dev/null (also a character device) does not count.
func isTerminal(f *os.File) bool {
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	return err == nil
}
