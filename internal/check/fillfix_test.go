package check

import "testing"

func TestFillFixSubstitutesRealPath(t *testing.T) {
	base := Finding{ID: "SEC-0001", Fix: &Fix{
		Commands: []string{"sudo chmod 600 <file>", "# chown <app-user> <file>"},
		Verify:   "stat <file>", Undo: "sudo chmod 644 <file>",
	}}
	fs := Split(base, []string{"/opt/orders-api/.env", "/home/x/.aws/credentials"}, func(s string) string { return s })
	fs = FillFix(fs, "<file>")

	if got := fs[0].Fix.Commands[0]; got != "sudo chmod 600 /opt/orders-api/.env" {
		t.Fatalf("command not filled: %q", got)
	}
	if got := fs[0].Fix.Verify; got != "stat /opt/orders-api/.env" {
		t.Fatalf("verify not filled: %q", got)
	}
	if got := fs[0].Fix.Undo; got != "sudo chmod 644 /opt/orders-api/.env" {
		t.Fatalf("undo not filled: %q", got)
	}
	if got := fs[1].Fix.Commands[0]; got != "sudo chmod 600 /home/x/.aws/credentials" {
		t.Fatalf("second finding not filled: %q", got)
	}
	// the shared base Fix must not be mutated
	if base.Fix.Commands[0] != "sudo chmod 600 <file>" {
		t.Fatalf("base Fix was mutated: %q", base.Fix.Commands[0])
	}
	// each finding must own its Fix, not share a pointer
	if fs[0].Fix == fs[1].Fix {
		t.Fatal("findings share a Fix pointer after FillFix")
	}
}

func TestFillFixSkipsNonPathSubject(t *testing.T) {
	// a subject that is not a path (e.g. a username) must be left alone
	fs := []Finding{{ID: "USR-0002", Subject: "intern", Fix: &Fix{Commands: []string{"edit <file>"}}}}
	fs = FillFix(fs, "<file>")
	if fs[0].Fix.Commands[0] != "edit <file>" {
		t.Fatalf("non-path subject should not be substituted: %q", fs[0].Fix.Commands[0])
	}
}

func TestFillFixSubjectFillsNonPath(t *testing.T) {
	// FillFixSubject fills any subject, including a username (DOCK-0002)
	base := Finding{ID: "DOCK-0002", Fix: &Fix{Commands: []string{"sudo gpasswd -d <user> docker", "# note"}}}
	fs := Split(base, []string{"appuser", "deploy"}, func(s string) string { return s })
	fs = FillFixSubject(fs, "<user>")
	if got := fs[0].Fix.Commands[0]; got != "sudo gpasswd -d appuser docker" {
		t.Fatalf("subject not filled: %q", got)
	}
	if got := fs[1].Fix.Commands[0]; got != "sudo gpasswd -d deploy docker" {
		t.Fatalf("second subject not filled: %q", got)
	}
	if base.Fix.Commands[0] != "sudo gpasswd -d <user> docker" {
		t.Fatalf("base Fix mutated: %q", base.Fix.Commands[0])
	}
}
