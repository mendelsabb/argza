package ui

import (
	"strings"
	"testing"
)

func TestRunnableRefusesWhatCantBeRunAsShown(t *testing.T) {
	for c, want := range map[string]bool{
		"sudo systemctl restart nginx":             true,
		"sudo systemctl restart [REDACTED len=64]": false, // part hidden: would act on the wrong thing
		"sudo chmod 600 <file>":                    false, // placeholder for the person to fill
		"# turn it into a systemd service":         false,
		"   ":                                      false,
	} {
		if got := runnable(c); got != want {
			t.Errorf("runnable(%q) = %v, want %v", c, got, want)
		}
	}
}

func TestIndentKeepsOutputInTheLayout(t *testing.T) {
	var b strings.Builder
	p := &indent{w: &b, pre: "  | ", bol: true}
	p.Write([]byte("one\ntw"))
	p.Write([]byte("o"))
	p.end()
	if b.String() != "  | one\n  | two\n" {
		t.Fatalf("%q", b.String())
	}
}
