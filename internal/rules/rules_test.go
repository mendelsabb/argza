package rules

import (
	"strings"
	"testing"
	"time"
)

func TestPacksStackAndLaterLinesWin(t *testing.T) {
	r := Parse("group = payments\npack = production\nmax_disk = 70  # tighter than the pack\n")
	if len(r.Problems) != 0 {
		t.Fatalf("problems: %v", r.Problems)
	}
	if r.Group != "payments" || r.MaxDisk != 70 {
		t.Fatalf("group %q max_disk %d", r.Group, r.MaxDisk)
	}
	if r.SSHPasswords == nil || *r.SSHPasswords || !r.Firewall || !r.Backups || r.PasswordlessSudo == nil {
		t.Fatalf("production must include basics: %+v", r)
	}
	if strings.Join(r.Packs, ",") != "production" {
		t.Fatalf("packs %v", r.Packs)
	}
}

func TestBadLinesAreReportedNotFatal(t *testing.T) {
	r := Parse("ports = 22, 80, http\nfirewall = maybe\npack = soc2\nnonsense\ncolour = blue\nusers = deploy\n")
	if len(r.Problems) != 5 {
		t.Fatalf("want 5 problems, got %d: %v", len(r.Problems), r.Problems)
	}
	if len(r.Ports) != 2 || len(r.Users) != 1 {
		t.Fatalf("good parts must still apply: ports %v users %v", r.Ports, r.Users)
	}
}

func TestExceptionsNeedADateAndAReason(t *testing.T) {
	r := Parse("except = ports 8080\nexcept = ports 8080 until 2027-01-10\nexcept = ports 8080 until soon load test\n")
	if len(r.Except) != 0 || len(r.Problems) != 3 {
		t.Fatalf("except %v problems %v", r.Except, r.Problems)
	}
}

func TestExceptionLastsTheWholeDayAndActiveWins(t *testing.T) {
	r := Parse("except = ports 8080 until 2026-12-01 old test\nexcept = ports 8080 until 2027-01-10 load test for the sale\n")
	day := time.Date(2027, 1, 10, 23, 0, 0, 0, time.Local)
	e, ok := r.Exception("ports", "8080", day)
	if !ok || !e.Active(day) || e.Reason != "load test for the sale" {
		t.Fatalf("got %+v %v", e, ok)
	}
	after := time.Date(2027, 1, 11, 0, 0, 1, 0, time.Local)
	if e, ok := r.Exception("ports", "8080", after); !ok || e.Active(after) {
		t.Fatal("after the last day the exception must show as ended")
	}
	if _, ok := r.Exception("ports", "9090", day); ok {
		t.Fatal("an exception for 8080 must not cover 9090")
	}
}

func TestTemplateParsesClean(t *testing.T) {
	if r := Parse(Template); len(r.Problems) != 0 {
		t.Fatalf("template problems: %v", r.Problems)
	}
}

func TestInitLineIsInTemplate(t *testing.T) {
	// cmd/argza rules init turns this exact line on; keep them in step
	if !strings.Contains(Template, "\n# pack = production   ") {
		t.Fatal("template lost the pack line that rules init activates")
	}
}

func TestChangeWindow(t *testing.T) {
	w, err := ParseWindow("Sun-Thu 09:00-17:00")
	if err != nil {
		t.Fatal(err)
	}
	at := func(day, h int) time.Time { return time.Date(2026, 12, 20+day, h, 30, 0, 0, time.Local) } // Dec 20 2026 is a Sunday
	if !w.In(at(0, 9)) || !w.In(at(4, 16)) || w.In(at(4, 17)) || w.In(at(5, 10)) || w.In(at(1, 8)) {
		t.Fatal("Sun-Thu 09:00-17:00 wrong")
	}
	n, _ := ParseWindow("Fri 22:00-02:00")
	if !n.In(at(5, 23)) || !n.In(at(6, 1)) || n.In(at(6, 23)) || n.In(at(5, 1)) {
		t.Fatal("overnight window belongs to the day it starts")
	}
	for _, bad := range []string{"weekdays 9-5", "Sun-Funday 09:00-17:00", "Mon 9am-5pm"} {
		if _, err := ParseWindow(bad); err == nil {
			t.Fatalf("%q should be refused", bad)
		}
	}
	r := Parse("managed = /etc/nginx/ etc/x /etc/../shadow\nmanaged_by = deploy, ci\nchange_window = daily 08:00-20:00\n")
	if len(r.Managed) != 1 || len(r.ManagedBy) != 2 || r.Window == nil || len(r.Problems) != 2 {
		t.Fatalf("got %+v", r)
	}
}
