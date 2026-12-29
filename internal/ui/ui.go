// Package ui is the interactive side of argza: the menu, setup questions, guided fixes and status.
package ui

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/mendelsabb/argza/internal/safefile"

	"github.com/mendelsabb/argza/internal/check"
	"github.com/mendelsabb/argza/internal/checks"
	"github.com/mendelsabb/argza/internal/host"
	"github.com/mendelsabb/argza/internal/install"
	"github.com/mendelsabb/argza/internal/profile"
	"github.com/mendelsabb/argza/internal/report"
	"github.com/mendelsabb/argza/internal/watch"
)

type UI struct {
	H       *host.Host
	Version string
	St      report.Style
	In      *profile.Ask
	Out     io.Writer
}

// Scan runs every check and adapts the results to this server's profile.
func Scan(h *host.Host) []check.Finding { return profile.Load(h).Apply(check.RunAll(h)) }

func (u UI) ask(q string, def string) string {
	if def != "" {
		fmt.Fprintf(u.Out, "  %s %s ", q, u.St.Dim("["+def+"]"))
	} else {
		fmt.Fprintf(u.Out, "  %s ", q)
	}
	a := u.In.Line()
	if a == "" {
		return def
	}
	return a
}

// Menu is what a person sees when they type `argza` with nothing else.
func (u UI) Menu() {
	sel := 0
	for {
		p := profile.Load(u.H)
		root := os.Geteuid() == 0
		var choice string
		if u.interactive() {
			fmt.Fprint(u.Out, "\x1b[H\x1b[2J") // a clean screen each time, like an app
			rep := report.New(u.H, u.Version, Scan(u.H))
			u.card(&rep)
			if !p.Exists && root {
				sel = 2 // set-up first
				fmt.Fprintf(u.Out, "  %s\n\n", u.St.Yellow("New here? Start with 3: seven quick questions so argza fits this server."))
			}
			if !root {
				fmt.Fprintf(u.Out, "  %s\n\n", u.St.Yellow("Started without sudo: you can scan and explain. For the rest: sudo argza"))
			}
			choice = u.pick(sel, func(k string) bool { return !root && strings.Contains("23457", k) })
			for i, it := range menuItems {
				if it.key == choice {
					sel = i
				}
			}
			if choice != "q" {
				fmt.Fprint(u.Out, "\x1b[H\x1b[2J") // the chosen screen starts clean
				fmt.Fprintf(u.Out, "\n  %s %s\n", u.St.Accent("◉"), u.St.Bold(menuItems[sel].title))
			}
		} else {
			choice = u.plainMenu(p, root)
		}
		if (choice == "2" || choice == "3" || choice == "4" || choice == "5" || choice == "7") && !root {
			fmt.Fprintf(u.Out, "\n  %s\n  %s\n    %s\n", u.St.Yellow("This needs administrator rights."),
				"Quit (q), then start argza again with sudo:", u.St.Cyan("sudo argza"))
			u.pause()
			continue
		}
		if !u.run(choice) {
			return
		}
	}
}

// run does one menu choice; false means quit.
func (u UI) run(choice string) bool {
	switch choice {
	case "1":
		r := report.New(u.H, u.Version, Scan(u.H))
		r.Pretty(u.Out, u.St, false)
	case "2":
		u.Fix("")
	case "3":
		u.Setup()
	case "4":
		u.Watch()
	case "5":
		u.Status()
	case "6":
		id := strings.ToUpper(u.ask("Which check? (e.g. FW-0001)", ""))
		for _, f := range report.New(u.H, u.Version, Scan(u.H)).Findings {
			if f.ID == id {
				report.PrettyExplain(u.Out, u.St, f)
			}
		}
	case "7":
		u.Changes("day-one")
	case "q", "Q", "quit", "exit":
		return false
	default:
		fmt.Fprintf(u.Out, "  %s\n", u.St.Dim("Type a number from the menu, or q to quit."))
		return true
	}
	u.pause()
	return true
}

// plainMenu is the numbered menu for pipes, scripts and terminals without colour.
func (u UI) plainMenu(p profile.Profile, root bool) string {
	{
		fmt.Fprintf(u.Out, "\n %s %s\n", u.St.Bold(u.St.Cyan("argza")), u.St.Dim("· what would you like to do?"))
		if !root {
			fmt.Fprintf(u.Out, " %s\n", u.St.Yellow("You started argza without sudo: you can scan, but set-up and fixing need  sudo argza"))
		}
		fmt.Fprintln(u.Out)
		items := []string{"Scan this server", "Fix problems, step by step", "Set up argza for this server",
			"Watch 24/7 and alert me", "Status", "Explain a problem", "What changed since day one"}
		for i, it := range items {
			extra := ""
			if i == 2 && !p.Exists {
				extra = u.St.Yellow("  ← recommended first: 7 quick questions")
			}
			if (i == 1 || i == 2 || i == 3 || i == 4 || i == 6) && !root {
				extra += u.St.Dim("  (needs sudo)")
			}
			fmt.Fprintf(u.Out, "  %s  %s%s\n", u.St.Bold(fmt.Sprint(i+1)), it, extra)
		}
		fmt.Fprintf(u.Out, "  %s  Quit\n\n", u.St.Bold("q"))
		return u.ask(">", "")
	}
}

// pause keeps a result on screen until the person is ready to see the menu again.
func (u UI) pause() {
	fmt.Fprintf(u.Out, "\n  %s", u.St.Dim("Press Enter to go back to the menu..."))
	u.In.Line()
}

// Setup asks the questions that let checks fit this server, with detected answers as defaults.
func (u UI) Setup() {
	if os.Geteuid() != 0 {
		fmt.Fprintf(u.Out, "\n  %s\n", u.St.Yellow("Setup saves /etc/argza/profile.conf, so it needs sudo: sudo argza setup"))
		return
	}
	cur := profile.Load(u.H)
	det := profile.Detect(u.H)
	if !cur.Exists {
		cur.Roles = det.Roles
	}
	cloud := profile.Cloud(u.H)
	fmt.Fprintf(u.Out, "\n %s\n %s\n\n", u.St.Bold("Let's fit argza to this server."),
		u.St.Dim("Press Enter to keep the suggestion in [brackets]. You can change everything later in /etc/argza/profile.conf."))

	roles := u.ask("1. What runs here? (web, database, docker, dev — comma separated)", strings.Join(cur.Roles, ","))
	cur.Roles = nil
	for _, r := range strings.Split(roles, ",") {
		if r = strings.ToLower(strings.TrimSpace(r)); r != "" {
			cur.Roles = append(cur.Roles, r)
		}
	}
	q := "2. Is there a firewall in front of this server at your cloud provider (security group / cloud firewall)? (y/n)"
	if cloud != "" {
		q = fmt.Sprintf("2. This looks like %s. Do you use its firewall / security group for this server? (y/n)", cloud)
	}
	cur.CloudFirewall = strings.HasPrefix(strings.ToLower(u.ask(q, map[bool]string{true: "y", false: "n"}[cur.CloudFirewall])), "y")

	b := u.ask("3. How is this server backed up? (1 provider snapshots · 2 a backup tool · 3 not yet · 4 don't know)",
		map[string]string{"provider-snapshots": "1", "tool": "2", "none": "3"}[cur.Backups])
	cur.Backups = map[string]string{"1": "provider-snapshots", "2": "tool", "3": "none"}[b]
	if cur.Backups == "" {
		cur.Backups = "unknown"
	}
	w := u.ask("4. When may argza wake you? (1 any time · 2 only critical, the rest in one daily summary · 3 only critical at night, the rest in the morning)",
		map[string]string{"always": "1", "critical": "2", "never-at-night": "3"}[cur.WakeMe])
	cur.WakeMe = map[string]string{"1": "always", "2": "critical", "3": "never-at-night"}[w]
	if cur.WakeMe == "" {
		cur.WakeMe = "always"
	}
	if cur.WakeMe == "never-at-night" {
		fmt.Fprintf(u.Out, "   %s\n", u.St.Dim("Times are this server's clock: it's "+time.Now().Format("15:04 MST")+" here now."))
		cur.QuietFrom = u.ask("   Night starts at", cur.QuietFrom)
		cur.QuietTo = u.ask("   Night ends at", cur.QuietTo)
	}
	d := u.ask("5. Send a daily \"all quiet\" message at (HH:MM, or 'off')", cur.DailyDigest)
	if d == "off" {
		d = ""
	}
	cur.DailyDigest = d
	sug := cur.Services
	if len(sug) == 0 {
		sug = profile.RunningApps(u.H)
	}
	sv := u.ask("6. Which services must ALWAYS run? argza alerts at once if one stops (comma separated, or 'none')",
		strings.Join(sug, ", "))
	cur.Services = nil
	if sv != "none" {
		for _, s := range strings.FieldsFunc(sv, func(r rune) bool { return r == ',' || r == ' ' }) {
			cur.Services = append(cur.Services, s)
		}
	}
	la := u.ask("7. Tell you when someone logs in? (1 only from a new address · 2 every login · 3 never)",
		map[string]string{"new": "1", "all": "2", "off": "3"}[cur.LoginAlerts])
	cur.LoginAlerts = map[string]string{"1": "new", "2": "all", "3": "off"}[la]
	if cur.LoginAlerts == "" {
		cur.LoginAlerts = "new"
	}
	if err := profile.Write(cur); err != nil {
		fmt.Fprintf(u.Out, "\n  %s %v\n", u.St.Red("Could not save:"), err)
		return
	}
	fmt.Fprintf(u.Out, "\n  %s saved to %s\n", u.St.Green("✔"), profile.Path)
	r := report.New(u.H, u.Version, Scan(u.H))
	r.Pretty(u.Out, u.St, false)
}

// confirm shows a command and asks before running it. Risky steps (the fix has a warning) need the full
// word "yes"; a plain "y" there gets a clear explanation and a second chance instead of a silent skip.
func (u UI) confirm(cmd string, risky bool) bool {
	fmt.Fprintf(u.Out, "     %s %s\n", u.St.Dim("run:"), u.St.Cyan(cmd))
	for {
		if !risky {
			a := strings.ToLower(u.ask("     Run it? (y/n)", "n"))
			return a == "y" || a == "yes"
		}
		switch strings.ToLower(u.ask("     Run it? This step is risky, so type the word yes (or n to skip)", "n")) {
		case "yes":
			return true
		case "y":
			fmt.Fprintf(u.Out, "     %s\n", u.St.Yellow("Please type the full word yes: this step can lock you out if done wrong."))
		default:
			return false
		}
	}
}

func splitNote(c string) (show, note string) {
	show = c
	if i := strings.Index(c, "   #"); i > 0 {
		show, note = strings.TrimSpace(c[:i]), strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(c[i:]), "#"))
	}
	return show, note
}

func runnableSteps(cmds []string) []string {
	var out []string
	for _, c := range cmds {
		if runnable(c) {
			out = append(out, c)
		}
	}
	return out
}

// interactive commands draw on the terminal themselves (dialogs, password prompts, editors): they need the
// real terminal, not a pipe.
func interactive(c string) bool {
	for _, w := range []string{"passwd", "dpkg-reconfigure", "nano", "vim", "vi ", "visudo -f", "top", "less", "mysql_secure_installation"} {
		if strings.Contains(c, w) && !strings.Contains(c, "visudo -c") {
			return true
		}
	}
	return false
}

// indent shows a command's own output inside the fix layout, each line behind a thin bar.
type indent struct {
	w   io.Writer
	pre string
	bol bool
}

func (p *indent) Write(b []byte) (int, error) {
	for _, c := range b {
		if p.bol {
			io.WriteString(p.w, p.pre)
			p.bol = false
		}
		p.w.Write([]byte{c})
		if c == '\n' || c == '\r' { // progress lines redraw with \r: keep the bar in front of them too
			p.bol = true
		}
	}
	return len(b), nil
}

func (p *indent) end() {
	if !p.bol {
		io.WriteString(p.w, "\n")
	}
}

// Changes shows what is different on this server since a saved snapshot ("day-one" or "week").
func (u UI) Changes(since string) {
	old, err := checks.LoadSnapshot(since)
	if err != nil {
		if os.IsPermission(err) || os.Geteuid() != 0 {
			fmt.Fprintf(u.Out, "\n  %s\n\n", u.St.Yellow("This needs sudo: sudo argza changes"))
			return
		}
		if err := os.MkdirAll(check.StateDir, 0o700); err == nil && checks.SaveSnapshot(since, checks.Take(u.H)) == nil {
			fmt.Fprintf(u.Out, "\n  %s\n  %s\n\n", u.St.Green("✔ Saved how this server looks today."),
				"From now on, this shows everything that changes: accounts, admins, open ports, services, disks,\n"+
					"  scheduled jobs, packages, SSH and firewall settings. (The watcher keeps this up to date by itself.)")
			return
		}
		fmt.Fprintf(u.Out, "\n  %s %v\n\n", u.St.Red("Could not save a snapshot:"), err)
		return
	}
	now := checks.Take(u.H)
	cs := checks.Diff(old, now)
	label := map[string]string{"day-one": "day one", "week": "last week's snapshot"}[since]
	fmt.Fprintf(u.Out, "\n %s %s\n\n", u.St.Bold("What changed since "+label),
		u.St.Dim("("+old.Taken.Local().Format("Mon Jan 2 2006, 15:04")+")"))
	if len(cs) == 0 {
		fmt.Fprintf(u.Out, "  %s\n\n", u.St.Green("✔ Nothing changed."))
		return
	}
	area, pk := "", map[string][]string{}
	for _, c := range cs {
		if c.Area == "packages" { // hundreds of lines: summarised below
			pk[c.Kind] = append(pk[c.Kind], c.Item)
			continue
		}
		if c.Area != area {
			area = c.Area
			fmt.Fprintf(u.Out, "  %s\n", u.St.Bold(strings.ToUpper(area[:1])+area[1:]))
		}
		switch c.Kind {
		case "added":
			fmt.Fprintf(u.Out, "    %s %s  %s\n", u.St.Green("+"), c.Item, u.St.Dim(c.To))
		case "removed":
			fmt.Fprintf(u.Out, "    %s %s  %s\n", u.St.Red("−"), c.Item, u.St.Dim(c.From))
		default:
			fmt.Fprintf(u.Out, "    %s %s  %s → %s\n", u.St.Yellow("~"), c.Item, c.From, u.St.Bold(c.To))
		}
	}
	if len(pk) > 0 {
		fmt.Fprintf(u.Out, "  %s\n", u.St.Bold("Packages"))
		for _, k := range []string{"added", "removed", "changed"} {
			if n := len(pk[k]); n > 0 {
				names := pk[k]
				more := ""
				if n > 6 {
					names, more = names[:6], fmt.Sprintf(" and %d more", n-6)
				}
				verb := map[string]string{"added": "installed", "removed": "removed", "changed": "upgraded"}[k]
				fmt.Fprintf(u.Out, "    %d %s: %s%s\n", n, verb, strings.Join(names, ", "), more)
			}
		}
	}
	fmt.Fprintln(u.Out)
}

// runnable reports whether a fix command can be run as is: no placeholders to fill in, not a comment.
// runnable is check.Runnable; kept as a local alias so the fix flow reads cleanly. "[REDACTED" means part
// of the real command was hidden from the report, so a person has to run it from the full details.
func runnable(c string) bool { return check.Runnable(c) }

// Fix walks through problems one by one. It shows each command and runs it only after an explicit yes;
// commands that need your input (a file name, a user) are shown for you to run. After each problem it
// checks again and says whether it's fixed. This is the only part of argza that changes the system.
func (u UI) Fix(only string) {
	r := report.New(u.H, u.Version, Scan(u.H))
	var todo []check.Finding
	seen := map[string]bool{}
	for _, f := range r.Findings {
		k := f.ID + "|" + f.Subject // every subject: a second failed service or account is a separate problem
		if (f.Status == check.Fail || f.Status == check.Warn) && !seen[k] && (only == "" || f.ID == only) {
			seen[k] = true
			todo = append(todo, f)
		}
	}
	if len(todo) == 0 {
		fmt.Fprintf(u.Out, "\n  %s\n\n", u.St.Green("✔ Nothing to fix."))
		return
	}
	if os.Geteuid() != 0 {
		fmt.Fprintf(u.Out, "\n  %s\n", u.St.Yellow("Most fixes need root. Run: sudo argza fix"))
	}
	for i, f := range todo {
		fmt.Fprintf(u.Out, "\n %s  %s  %s  %s\n", u.St.Dim(fmt.Sprintf("[%d/%d]", i+1, len(todo))), u.St.Sev(f.Severity), u.St.Bold(f.Title), u.St.Dim(f.ID))
		fmt.Fprintf(u.Out, "     %s\n     %s\n", u.St.Dim(f.Summary), f.Why)
		if f.Fix == nil {
			continue
		}
		if f.Fix.Investigate {
			fmt.Fprintf(u.Out, "\n     %s\n", u.St.Yellow("argza won't change this one for you. What to do:"))
			for _, c := range f.Fix.Commands {
				fmt.Fprintf(u.Out, "       %s\n", u.St.Cyan(c))
			}
			if strings.ToLower(u.ask("\n     Nothing to apply here. Press Enter for the next problem (q = stop)", "")) == "q" {
				return
			}
			continue
		}
		if f.Fix.Warning != "" {
			fmt.Fprintf(u.Out, "\n     %s %s\n", u.St.Yellow("⚠"), f.Fix.Warning)
		}
		skipped := 0
		notes := 0 // guidance follow-ups argza printed but cannot run or verify (chown, rotate keys, ...)
		// The promise is "argza shows you every command first and runs only after your yes", so always show
		// the exact command(s) BEFORE asking, then ask ONCE. (Older builds asked twice — "Fix this now?"
		// then "Run it?" — so one "y" ran only the first prompt and left the fix skipped; now a single
		// deliberate yes runs it.)
		all := false
		steps := runnableSteps(f.Fix.Commands)
		switch {
		case len(steps) <= 1:
			// One command (or none argza can run itself): show it, then a single yes.
			if len(steps) == 1 {
				show, note := splitNote(steps[0])
				if note != "" {
					fmt.Fprintf(u.Out, "\n     %s\n", u.St.Dim(note))
				}
				fmt.Fprintf(u.Out, "\n     %s %s\n", u.St.Dim("argza will run:"), u.St.Cyan(show))
			}
			switch strings.ToLower(u.ask("     Run it? (y = yes, s = skip, q = stop)", "s")) {
			case "q":
				return
			case "y", "yes":
				all = true
			default:
				fmt.Fprintf(u.Out, "     %s\n", u.St.Dim("skipped: nothing was changed"))
				continue
			}
		default:
			// Several commands: list them all first, then one deliberate choice. Typing "yes" three times
			// teaches people to type it without reading, so it is one list and one answer.
			fmt.Fprintf(u.Out, "\n     %s\n", u.St.Dim(fmt.Sprintf("This fix has %d steps:", len(steps))))
			for n, c := range steps {
				show, note := splitNote(c)
				fmt.Fprintf(u.Out, "       %s %s", u.St.Dim(fmt.Sprintf("%d.", n+1)), u.St.Cyan(show))
				if note != "" {
					fmt.Fprintf(u.Out, "  %s", u.St.Dim("# "+note))
				}
				fmt.Fprintln(u.Out)
			}
			switch strings.ToLower(u.ask("\n     Run them? (yes = run all, step = one by one, n = skip, q = stop)", "n")) {
			case "q":
				return
			case "yes":
				all = true
			case "step", "s":
				// all stays false: confirm each step in the loop below
			default:
				fmt.Fprintf(u.Out, "     %s\n", u.St.Dim("skipped: nothing was changed"))
				continue
			}
		}
		for _, c := range f.Fix.Commands {
			if !runnable(c) {
				// A "# ..." line is guidance (e.g. "also rotate the keys"), not a step argza was going to
				// run, so show it as a note and don't count it as a skipped step that leaves the fix partial.
				if strings.HasPrefix(strings.TrimSpace(c), "#") {
					notes++
					fmt.Fprintf(u.Out, "     %s %s\n", u.St.Dim("note:"), u.St.Dim(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(c), "#"))))
					continue
				}
				skipped++
				fmt.Fprintf(u.Out, "     %s %s\n", u.St.Dim("do this yourself:"), u.St.Cyan(c))
				continue
			}
			show, note := splitNote(c)
			if all && strings.HasPrefix(strings.ToLower(note), "if ") {
				// "yes to all" never covers a step that depends on your situation ("if this is a web server")
				fmt.Fprintf(u.Out, "     %s\n", u.St.Dim(note))
				if !u.confirm(show, false) {
					fmt.Fprintf(u.Out, "     %s\n", u.St.Dim("skipped"))
					continue
				}
			} else if all {
				// Multi-step "run all": echo each command as it runs (progress). A single-step fix was
				// already shown in the prompt above, so don't print it twice.
				if len(steps) > 1 {
					fmt.Fprintf(u.Out, "     %s %s\n", u.St.Dim("run:"), u.St.Cyan(show))
				}
			} else {
				if note != "" {
					fmt.Fprintf(u.Out, "\n     %s\n", u.St.Dim(note))
				}
				if !u.confirm(show, f.Fix.Warning != "") {
					skipped++
					if f.Fix.Warning != "" {
						// risky fixes are a sequence: never run a later step when an earlier one didn't happen
						fmt.Fprintf(u.Out, "     %s\n", u.St.Yellow("Stopped here: the next steps depend on this one, so nothing else was changed."))
						break
					}
					fmt.Fprintf(u.Out, "     %s\n", u.St.Dim("skipped"))
					continue
				}
			}
			cmd := exec.Command("/bin/sh", "-c", show) // exactly what was shown and confirmed
			var err error
			if interactive(show) {
				cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
				err = cmd.Run()
			} else {
				out := &indent{w: u.Out, pre: "       " + u.St.Dim("│") + " ", bol: true}
				cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, out, out
				err = cmd.Run()
				out.end()
			}
			if err != nil {
				fmt.Fprintf(u.Out, "     %s %v — stopping this fix here.\n", u.St.Red("✗ failed:"), err)
				skipped++
				break
			}
		}
		// check again, only this check
		again := []check.Finding{}
		for _, c := range check.All() {
			if c.ID == f.ID {
				again = profile.Load(u.H).Apply(c.Run(u.H))
			}
		}
		still := false
		for _, a := range report.New(u.H, u.Version, again).Findings { // same redaction as f, so subjects compare
			if (a.Status == check.Fail || a.Status == check.Warn) && a.Subject == f.Subject {
				still = true
			}
		}
		switch {
		case still:
			fmt.Fprintf(u.Out, "     %s\n", u.St.Yellow("! still open — see: argza explain "+f.ID))
		case skipped > 0:
			fmt.Fprintf(u.Out, "     %s\n", u.St.Yellow(fmt.Sprintf("◐ partly done: the check passes now, but %d step(s) were skipped, so the change may not be active yet (e.g. a service still needs a reload)", skipped)))
		case notes > 0:
			// The check passes, but argza printed follow-ups it can't run or re-check (chown the file,
			// rotate the keys). Saying a bare "fixed" here is the dishonesty first-time users punish, so
			// name exactly what was and wasn't verified.
			fmt.Fprintf(u.Out, "     %s %s\n", u.St.Green("✔ this check passes now."),
				u.St.Yellow(fmt.Sprintf("%d note(s) above are follow-ups argza can't do or verify — do those too.", notes)))
		default:
			fmt.Fprintf(u.Out, "     %s\n", u.St.Green("✔ fixed — re-checked, it passes now."))
		}
	}
	fmt.Fprintln(u.Out)
}

// Watch turns on 24/7 watching: it installs the service, asks where alerts should go, starts it, sends a
// test message and shows the status. Every step is shown and needs a yes.
func (u UI) Watch() {
	if fresh(time.Minute) {
		fmt.Fprintf(u.Out, "\n  %s\n", u.St.Green("argza is already watching this server."))
		u.Status()
		u.alertsMenu()
		return
	}
	fmt.Fprintf(u.Out, "\n  %s\n  %s\n", u.St.Bold("Turn on 24/7 watching"),
		"argza will run in the background, check the server every few seconds, and message you when something\n"+
			"  goes wrong (and when it's fixed). It uses about 10 MB of memory, can never take more than 64 MB, and only reads.")
	if strings.ToLower(u.ask("\n  Turn it on now? (y/n)", "y")) != "y" {
		u.WatchHelp()
		return
	}
	// 1. the program goes where the locked-down service can read it (the package already put it there)
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(u.Out, "  %s %v\n", u.St.Red("✗"), err)
		return
	}
	bin := "/usr/local/bin/argza"
	switch install.ModeFor(exe) {
	case install.Conflict:
		fmt.Fprintf(u.Out, "  %s the argza package is installed, but this is another copy (%s).\n    %s\n",
			u.St.Red("✗"), exe, u.St.Cyan("Use the package's: sudo "+install.PackagedBin))
		return
	case install.Package:
		bin = install.PackagedBin
	default:
		if exe != bin {
			fmt.Fprintf(u.Out, "  %s copying argza to %s\n", u.St.Dim("1/4"), bin)
			if err := run("install", "-m", "755", exe, bin); err != nil {
				fmt.Fprintf(u.Out, "  %s could not copy: %v\n", u.St.Red("✗"), err)
				return
			}
		}
	}
	// 2. the service (keeps deep mode if it was on)
	fmt.Fprintf(u.Out, "  %s installing the service\n", u.St.Dim("2/4"))
	if err := install.Write(io.Discard, bin, install.DeepOn()); err != nil {
		fmt.Fprintf(u.Out, "  %s %v\n", u.St.Red("✗"), err)
		return
	}
	// 3. where alerts go
	fmt.Fprintf(u.Out, "  %s where should alerts go?\n", u.St.Dim("3/4"))
	ch := u.alertChannel()
	// 4. start it
	fmt.Fprintf(u.Out, "  %s starting argza\n", u.St.Dim("4/4"))
	if err := run("systemctl", "daemon-reload"); err == nil {
		err = run("systemctl", "enable", "--now", "argza")
		if err == nil && ch {
			err = run("systemctl", "restart", "argza") // pick up the new alerts file if it was already running
		}
		if err != nil {
			fmt.Fprintf(u.Out, "  %s could not start it: %v\n  %s\n", u.St.Red("✗"), err, u.St.Dim("See why: journalctl -u argza -n 20"))
			return
		}
	}
	for i := 0; i < 20 && !fresh(time.Minute); i++ {
		time.Sleep(500 * time.Millisecond)
	}
	u.Status()
	if ch {
		u.TestAlert()
	}
}

// TestAlert sends one calm message to every alert channel, so you can see alerts reach you.
// It returns false when no channel is set up or any channel refused the message.
func (u UI) TestAlert() bool {
	cfg, err := watch.LoadConfig(install.AlertsPath)
	if err != nil || len(cfg.Channels) == 0 {
		fmt.Fprintf(u.Out, "  %s\n", u.St.Yellow("No alert channel set up yet: run sudo argza, option 4."))
		return false
	}
	fmt.Fprintf(u.Out, "  %s\n", u.St.Dim("Sending a test message to each channel..."))
	res := watch.Probe(cfg, watch.Event{Kind: "digest", Host: hostName(), At: time.Now(),
		Finding: check.Finding{Severity: check.Info, Summary: "test message: alerts from this server reach you."}})
	ok := true
	for _, r := range res {
		switch {
		case r.OK():
			fmt.Fprintf(u.Out, "  %s %-8s %s\n", u.St.Green("✔"), r.Kind, u.St.Dim(fmt.Sprintf("accepted (HTTP %d)", r.Status)))
		case r.Err != nil:
			ok = false
			fmt.Fprintf(u.Out, "  %s %-8s %s\n", u.St.Red("✗"), r.Kind, "no answer: check this server's internet access and DNS")
		default:
			ok = false
			fmt.Fprintf(u.Out, "  %s %-8s %s\n", u.St.Red("✗"), r.Kind, probeHint(r.Kind, r.Status))
		}
	}
	if ok {
		fmt.Fprintf(u.Out, "  %s\n", u.St.Dim("Accepted means the service took it. Not on your phone within a minute? Check the app is subscribed."))
	} else {
		fmt.Fprintf(u.Out, "  %s\n", u.St.Dim("Fix the address in "+install.AlertsPath+", then run sudo argza test-alert again."))
	}
	return ok
}

// probeHint turns a refused test message into the likely cause.
func probeHint(kind string, code int) string {
	switch {
	case code == 401 || code == 403:
		return fmt.Sprintf("refused (HTTP %d): the token or webhook is not valid, or the topic is protected", code)
	case code == 404:
		return "refused (HTTP 404): the webhook or bot address is wrong or was deleted"
	case code == 429:
		return "rate-limited (HTTP 429): too many messages, wait a minute and try again"
	case code >= 300 && code < 400:
		return fmt.Sprintf("redirected (HTTP %d): use the final address, argza does not follow redirects", code)
	case code >= 500:
		return fmt.Sprintf("the %s service had an error (HTTP %d): try again in a few minutes", kind, code)
	}
	return fmt.Sprintf("refused (HTTP %d)", code)
}

// alertsMenu shows where alerts go on a server that is already watched, and offers to add a channel
// (the first time, that's the phone) or send a test, so option 4 is never a dead end.
func (u UI) alertsMenu() {
	cfg, _ := watch.LoadConfig(install.AlertsPath)
	if len(cfg.Channels) == 0 {
		fmt.Fprintf(u.Out, "\n  %s\n", u.St.Yellow("Alerts only go to the log right now: nothing reaches your phone yet."))
		if strings.ToLower(u.ask("\n  Set up alerts now? (y/n)", "y")) != "y" {
			return
		}
	} else {
		fmt.Fprintf(u.Out, "\n  %s\n", u.St.Bold("Alerts go to:"))
		for _, c := range cfg.Channels {
			switch c.Kind {
			case "ntfy":
				topic := c.URL[strings.LastIndex(c.URL, "/")+1:]
				fmt.Fprintf(u.Out, "    • phone (ntfy app), topic %s\n", u.St.Cyan(topic))
			default:
				fmt.Fprintf(u.Out, "    • %s\n", c.Kind) // webhook addresses are secrets: never printed
			}
		}
		fmt.Fprintf(u.Out, "\n    %s  Send a test message\n    %s  Add another place (phone, Slack, Discord)\n    %s  Back\n",
			u.St.Bold("1"), u.St.Bold("2"), u.St.Bold("3"))
		switch u.ask("  >", "1") {
		case "1":
			u.TestAlert()
			return
		case "2":
		default:
			return
		}
	}
	if u.alertChannel() {
		if err := run("systemctl", "restart", "argza"); err != nil {
			fmt.Fprintf(u.Out, "  %s could not restart: %v\n", u.St.Red("✗"), err)
			return
		}
		u.TestAlert()
	}
}

// alertChannel asks where alerts go and adds that line to alerts.conf. It reports whether it added one.
func (u UI) alertChannel() bool {
	fmt.Fprintf(u.Out, "    %s  Phone notifications with the free ntfy app %s\n", u.St.Bold("1"), u.St.Yellow("(easiest)"))
	fmt.Fprintf(u.Out, "    %s  Slack\n    %s  Discord\n    %s  Telegram\n    %s  Any webhook (your own endpoint, JSON)\n    %s  Not now (problems still go to the log: journalctl -u argza)\n",
		u.St.Bold("2"), u.St.Bold("3"), u.St.Bold("4"), u.St.Bold("5"), u.St.Bold("6"))
	var line string
	switch u.ask("  >", "1") {
	case "1":
		b := make([]byte, 12)
		if _, err := rand.Read(b); err != nil {
			return false
		}
		topic := "argza-" + hex.EncodeToString(b) // hard to guess: anyone who knows the topic can read it
		line = "ntfy https://ntfy.sh/" + topic
		fmt.Fprintf(u.Out, "\n    On your phone: install %s, tap +, and subscribe to this topic:\n\n      %s\n\n    %s\n",
			u.St.Bold("ntfy"), u.St.Bold(u.St.Cyan(topic)), u.St.Dim("Keep it private, like a password: anyone with the name can read your alerts."))
		u.ask("Press Enter when you've subscribed...", "")
	case "2":
		line = u.webhook("slack", "Slack", "https://hooks.slack.com/")
	case "3":
		line = u.webhook("discord", "Discord", "https://discord.com/api/webhooks/")
	case "4":
		line = u.telegram()
	case "5":
		line = u.webhook("webhook", "HTTPS", "https://")
	default:
		return false
	}
	if line == "" {
		return false
	}
	f, err := os.OpenFile(install.AlertsPath, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		fmt.Fprintf(u.Out, "    %s %v\n", u.St.Red("✗"), err)
		return false
	}
	defer f.Close()
	// a file edited by hand may not end with a newline: never glue the new line onto the last one
	if b, err := os.ReadFile(install.AlertsPath); err == nil && len(b) > 0 && b[len(b)-1] != '\n' {
		line = "\n" + line
	}
	if _, err := fmt.Fprintln(f, line); err != nil {
		return false
	}
	fmt.Fprintf(u.Out, "    %s saved (root-only file, never shown in logs)\n", u.St.Green("✔"))
	return true
}

// webhook asks for a Slack or Discord webhook address and returns the alerts.conf line, or "" if it's not one.
func (u UI) webhook(kind, name, prefix string) string {
	url := u.ask(fmt.Sprintf("Paste the %s webhook address (starts with %s):", name, prefix), "")
	if !strings.HasPrefix(url, prefix) || strings.ContainsAny(url, " \t") {
		fmt.Fprintf(u.Out, "    %s\n", u.St.Yellow("That isn't a "+name+" webhook address; skipped. You can add it later in "+install.AlertsPath))
		return ""
	}
	return kind + " " + url
}

// telegram asks for a bot token and chat id and returns the alerts.conf line, or "" if they don't look right.
func (u UI) telegram() string {
	fmt.Fprintf(u.Out, "    %s\n", u.St.Dim("Create a bot with @BotFather (it gives you the token), send your bot one message, then open\n    https://api.telegram.org/bot<TOKEN>/getUpdates to find your chat id."))
	token := u.ask("Bot token:", "")
	chat := u.ask("Chat id:", "")
	if !telegramToken.MatchString(token) || !telegramChat.MatchString(chat) {
		fmt.Fprintf(u.Out, "    %s\n", u.St.Yellow("That doesn't look like a bot token and chat id; skipped. You can add it later in "+install.AlertsPath))
		return ""
	}
	return "telegram https://api.telegram.org/bot" + token + "/sendMessage?chat_id=" + chat
}

var (
	telegramToken = regexp.MustCompile(`^[0-9]{5,15}:[A-Za-z0-9_-]{30,64}$`)
	telegramChat  = regexp.MustCompile(`^-?[0-9]{3,20}$`)
)

func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil && len(out) > 0 {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return err
}

// fresh reports whether the watcher wrote its heartbeat within d.
func fresh(d time.Duration) bool {
	st, err := os.Stat("/var/lib/argza/heartbeat")
	return err == nil && time.Since(st.ModTime()) < d
}

func hostName() string {
	n, _ := os.Hostname()
	return n
}

func (u UI) WatchHelp() {
	fmt.Fprintf(u.Out, "\n  %s\n", u.St.Bold("Turn on 24/7 watching:"))
	for _, c := range []string{"sudo argza start",
		"sudo nano /etc/argza/alerts.conf   # add where alerts go (phone app ntfy, Slack, Telegram...)", "sudo systemctl restart argza"} {
		fmt.Fprintf(u.Out, "    %s\n", u.St.Cyan(c))
	}
	fmt.Fprintf(u.Out, "  %s\n", u.St.Dim("It uses about 10 MB of memory, can't take more than 64 MB, and changes nothing on the server."))
}

// Start installs the service (keeping deep mode if it was on) and starts it, in one step, with no
// questions: the command-line twin of the menu's "watch" option. Alert channels stay as they are.
func (u UI) Start(deep bool) bool {
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(u.Out, "  %s %v\n", u.St.Red("✗"), err)
		return false
	}
	bin := "/usr/local/bin/argza"
	switch install.ModeFor(exe) {
	case install.Conflict:
		fmt.Fprintf(u.Out, "  %s the argza package is installed, but this is another copy (%s).\n    %s\n",
			u.St.Red("✗"), exe, u.St.Cyan("Use the package's: sudo "+install.PackagedBin+" start"))
		return false
	case install.Package:
		bin = install.PackagedBin
	default:
		if exe != bin {
			if err := run("install", "-m", "755", exe, bin); err != nil {
				fmt.Fprintf(u.Out, "  %s could not copy argza to %s: %v\n", u.St.Red("✗"), bin, err)
				return false
			}
		}
	}
	if err := install.Write(io.Discard, bin, deep || install.DeepOn()); err != nil {
		fmt.Fprintf(u.Out, "  %s %v\n", u.St.Red("✗"), err)
		return false
	}
	err = run("systemctl", "daemon-reload")
	if err == nil {
		err = run("systemctl", "enable", "argza")
	}
	if err == nil {
		err = run("systemctl", "restart", "argza") // restart, so a changed alerts file or upgrade is picked up
	}
	if err != nil {
		fmt.Fprintf(u.Out, "  %s could not start argza: %v\n  %s\n", u.St.Red("✗"), err, u.St.Dim("See why: journalctl -u argza -n 20"))
		return false
	}
	for i := 0; i < 20 && !fresh(time.Minute); i++ {
		time.Sleep(500 * time.Millisecond)
	}
	u.Status()
	if !u.hasChannel() {
		fmt.Fprintf(u.Out, "  %s\n  %s\n\n", u.St.Yellow("Alerts have nowhere to go yet, so you'll only see them in: journalctl -u argza -f"),
			u.St.Dim("Send them to your phone, Slack, Discord or Telegram: sudo argza, option 4"))
	}
	return true
}

func (u UI) hasChannel() bool {
	cfg, err := watch.LoadConfig(install.AlertsPath)
	return err == nil && len(cfg.Channels) > 0
}

// Stop turns the watcher off (until "sudo argza start"). Settings and history are kept.
func (u UI) Stop() bool {
	if err := run("systemctl", "disable", "--now", "argza"); err != nil {
		fmt.Fprintf(u.Out, "  %s could not stop argza: %v\n", u.St.Red("✗"), err)
		return false
	}
	fmt.Fprintf(u.Out, "\n  %s  argza is off. Settings and history are kept. Turn it back on: sudo argza start\n\n", u.St.Yellow("○"))
	return true
}

// Status tells you, calmly, whether argza is on duty.
func (u UI) Status() {
	dir := "/var/lib/argza"
	beat, err := safefile.Read(dir+"/heartbeat", 1<<16)
	if err != nil {
		if os.IsPermission(err) {
			fmt.Fprintf(u.Out, "\n  %s\n\n", u.St.Yellow("Status needs sudo: sudo argza status"))
			return
		}
		fmt.Fprintf(u.Out, "\n  %s  argza is not watching this server.\n  %s\n\n", u.St.Yellow("○"),
			u.St.Dim("Turn it on: sudo argza start"))
		return
	}
	var hb struct {
		Started time.Time `json:"started"`
		Last    time.Time `json:"last"`
		Open    int       `json:"open"`
		Checks  int       `json:"checks"`
		Blind   []string  `json:"blind"`
	}
	_ = json.Unmarshal(beat, &hb)
	ago := time.Since(hb.Last)
	if ago > 3*time.Minute {
		fmt.Fprintf(u.Out, "\n  %s  argza stopped reporting %s ago. Check: systemctl status argza\n\n", u.St.Red("✗"), ago.Round(time.Second))
		return
	}
	state := u.St.Green("● on duty")
	msg := "nothing needs your attention"
	if hb.Open > 0 {
		msg = fmt.Sprintf("%d open problem(s): argza scan", hb.Open)
	}
	fmt.Fprintf(u.Out, "\n  %s  watching since %s · last check %s ago · %d checks · %s\n", state,
		hb.Started.Local().Format("Jan 2 15:04"), ago.Round(time.Second), hb.Checks, msg)
	if n := len(hb.Blind); n > 0 {
		// be honest: the background service runs without root powers, so a few checks can't see everything
		fmt.Fprintf(u.Out, "  %s  %d check(s) can't run in the background without extra read access: %s\n     %s\n",
			u.St.Yellow("◐"), n, strings.Join(hb.Blind, ", "),
			u.St.Dim("Full picture now: sudo argza scan · Let the watcher read them too: sudo argza start --deep"))
	}
	fmt.Fprintln(u.Out)
}
