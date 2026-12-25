package ui

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mendelsabb/argza/internal/safefile"

	"golang.org/x/sys/unix"

	"github.com/mendelsabb/argza/internal/report"
)

type item struct{ key, title, hint string }

var menuItems = []item{
	{"1", "Scan this server", "see what needs attention"},
	{"2", "Fix problems", "step by step, asks before each change"},
	{"3", "Set up for this server", "7 quick questions"},
	{"4", "Watch 24/7", "alerts on your phone"},
	{"5", "Status", "is argza on duty?"},
	{"6", "Explain a problem", "why it matters and how to fix it"},
	{"7", "What changed", "since the day argza was installed"},
	{"q", "Quit", ""},
}

var ansi = regexp.MustCompile(`\x1b\[[0-9;?]*[a-zA-Z]`)

// width is what a string takes on screen: colours don't count.
func width(s string) int { return utf8.RuneCountInString(ansi.ReplaceAllString(s, "")) }

// interactive reports whether we can draw the full-screen menu: a real terminal, with colour.
func (u UI) interactive() bool {
	if u.In == nil || u.In.F == nil || !u.St.Color {
		return false
	}
	_, err := unix.IoctlGetTermios(int(u.In.F.Fd()), unix.TCGETS)
	return err == nil
}

// card draws the header: which server this is and how it's doing, in one glance.
func (u UI) card(rep *report.Report) {
	st := u.St
	name, _ := os.Hostname()
	osName := u.H.OS.Pretty
	if osName == "" {
		osName = "Linux"
	}
	l1 := st.Accent("◉") + " " + st.Bold("argza") + st.Muted("  ·  ") + name
	ver := st.Muted(u.Version)

	// health from a fresh scan (≈30 ms)
	var l2 string
	if rep != nil {
		g, score := rep.Grade()
		all, urgent := rep.Problems()
		col := map[string]func(string) string{"A": st.Accent, "B": st.Accent, "C": st.Yellow, "D": st.Red, "F": st.Red}[g]
		bar := col(strings.Repeat("━", score/10)) + st.Muted(strings.Repeat("━", 10-score/10))
		verdict := st.Accent("all good")
		switch {
		case urgent > 0:
			verdict = fmt.Sprintf("%d to fix", all) + st.Muted(" · ") + st.Red(fmt.Sprintf("%d urgent", urgent))
		case all > 0:
			verdict = fmt.Sprintf("%d to fix", all) + st.Muted(" · nothing urgent")
		}
		l2 = "Health " + st.Bold(col(g)) + "  " + bar + "  " + verdict
	}

	// is the watcher on duty?
	l3 := st.Muted("○ not watching yet · choose 4 to turn it on")
	if beat, err := safefile.Read("/var/lib/argza/heartbeat", 1<<16); err == nil {
		var hb struct {
			Started time.Time `json:"started"`
			Last    time.Time `json:"last"`
		}
		_ = json.Unmarshal(beat, &hb)
		if time.Since(hb.Last) < 3*time.Minute {
			l3 = st.Accent("● on duty") + st.Muted(" · watching for "+since(hb.Started))
		} else {
			l3 = st.Red("● stopped reporting") + st.Muted(" · choose 5 for details")
		}
	} else if os.IsPermission(err) {
		l3 = st.Muted("○ start with sudo to see the watcher")
	}

	lines := []string{l1, st.Muted(osName), "", l2, l3}
	w := width(l1) + width(ver) + 4
	for _, l := range lines {
		if width(l)+2 > w {
			w = width(l) + 2
		}
	}
	if w < 52 {
		w = 52
	}
	b := st.Muted
	fmt.Fprintf(u.Out, "\n  %s\n", b("╭"+strings.Repeat("─", w+2)+"╮"))
	for i, l := range lines {
		if i == 2 && l2 == "" {
			continue
		}
		pad := w - width(l)
		if i == 0 {
			l = l + strings.Repeat(" ", pad-width(ver)) + ver
			pad = 0
		}
		fmt.Fprintf(u.Out, "  %s %s%s %s\n", b("│"), l, strings.Repeat(" ", max(pad, 0)), b("│"))
	}
	fmt.Fprintf(u.Out, "  %s\n\n", b("╰"+strings.Repeat("─", w+2)+"╯"))
}

func since(t time.Time) string {
	d := time.Since(t)
	switch {
	case d < time.Hour:
		return fmt.Sprintf("%d min", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	return fmt.Sprintf("%d days", int(d.Hours()/24))
}

// pick draws the menu and lets the person move with the arrows (or j/k), jump with a number, choose with
// Enter. Typing "4" then Enter works exactly like the old numbered menu.
func (u UI) pick(sel int, needsSudo func(string) bool) string {
	fd := int(u.In.F.Fd())
	old, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return u.ask(">", "")
	}
	raw := *old
	raw.Lflag &^= unix.ICANON | unix.ECHO | unix.ISIG // Ctrl-C arrives as a key, so the terminal is always restored
	raw.Cc[unix.VMIN], raw.Cc[unix.VTIME] = 1, 0
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &raw); err != nil {
		return u.ask(">", "")
	}
	fmt.Fprint(u.Out, "\x1b[?25l") // hide the cursor while choosing
	defer func() {
		_ = unix.IoctlSetTermios(fd, unix.TCSETS, old)
		fmt.Fprint(u.Out, "\x1b[?25h")
	}()

	draw := func(first bool) {
		if !first { // back to the first line: items + the gap before Quit + the gap before the hint
			fmt.Fprintf(u.Out, "\r\x1b[%dA", len(menuItems)+2)
		}
		for i, it := range menuItems {
			hint := it.hint
			if needsSudo(it.key) {
				hint = "needs sudo"
			}
			if i == len(menuItems)-1 {
				fmt.Fprint(u.Out, "\x1b[2K\n")
			}
			if i == sel {
				fmt.Fprintf(u.Out, "\x1b[2K  %s %s  %s  %s\n", u.St.Accent("❯"), u.St.Accent(it.key),
					u.St.Bold(fmt.Sprintf("%-24s", it.title)), u.St.Muted(hint))
			} else {
				fmt.Fprintf(u.Out, "\x1b[2K    %s  %-24s  %s\n", u.St.Muted(it.key), it.title, u.St.Dim(hint))
			}
		}
		fmt.Fprintf(u.Out, "\x1b[2K\n\x1b[2K  %s", u.St.Dim("↑↓ move · enter choose · 1–7 jump · q quit"))
	}
	draw(true)
	for {
		c, err := u.In.Byte()
		if err != nil {
			return "q"
		}
		switch {
		case c == '\r' || c == '\n':
			fmt.Fprint(u.Out, "\r\x1b[2K")
			return menuItems[sel].key
		case c == 'q' || c == 'Q' || c == 3 || c == 4: // q, Ctrl-C, Ctrl-D
			fmt.Fprint(u.Out, "\r\x1b[2K\n")
			return "q"
		case c >= '1' && c <= '7':
			sel = int(c - '1')
		case c == 'k' || c == 'K':
			sel = (sel + len(menuItems) - 1) % len(menuItems)
		case c == 'j' || c == 'J' || c == '\t':
			sel = (sel + 1) % len(menuItems)
		case c == 0x1b: // arrows: ESC [ A / ESC [ B (or ESC O A)
			b1, _ := u.In.Byte()
			if b1 != '[' && b1 != 'O' {
				continue
			}
			switch b2, _ := u.In.Byte(); b2 {
			case 'A':
				sel = (sel + len(menuItems) - 1) % len(menuItems)
			case 'B':
				sel = (sel + 1) % len(menuItems)
			}
		default:
			continue
		}
		draw(false)
	}
}
