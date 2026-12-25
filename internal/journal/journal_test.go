package journal

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

// testdata/*.journal.gz were written by systemd-journal-remote 252 from testdata/gen.py's entries:
// regular and compact layout, keyed hash, zstd. "now" for them is 2026-12-24 18:41:00 UTC.
var now = time.UnixMicro(1798128000_000000 + 60_000000)

func load(t *testing.T, name string) []byte {
	t.Helper()
	f, err := os.Open("testdata/" + name + ".journal.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestReadsRealJournalFiles(t *testing.T) {
	for _, name := range []string{"regular", "compact", "jenkins"} {
		b := load(t, name)
		r, err := Open(bytes.NewReader(b), int64(len(b)))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if r.compact != (name == "compact") {
			t.Fatalf("%s: compact=%v", name, r.compact)
		}
		es := r.Since(now.Add(-20*time.Minute), []string{"_COMM", "_EXE", "_UID", "MESSAGE", "SYSLOG_IDENTIFIER"}, 100,
			func(e Entry) bool { return e.Fields["SYSLOG_IDENTIFIER"] == "sudo" })
		if len(es) != 5 {
			t.Fatalf("%s: want alice, carol, the refusal, dev and the long one (old one is outside the window), got %d: %+v", name, len(es), es)
		}
		es = []Entry{es[0], es[3], es[4]}
		if es[0].Fields["_COMM"] != "logger" || !strings.Contains(es[0].Fields["MESSAGE"], "alice") {
			t.Fatalf("%s: forged entry fields: %+v", name, es[0].Fields)
		}
		if es[1].Fields["_COMM"] != "sudo" || es[1].Fields["_EXE"] != "/usr/bin/sudo" || !strings.Contains(es[1].Fields["MESSAGE"], "dev :") {
			t.Fatalf("%s: real entry fields: %+v", name, es[1].Fields)
		}
		if !es[1].When.Equal(time.UnixMicro(1798128040_000000)) {
			t.Fatalf("%s: time %v", name, es[1].When)
		}
		if _, ok := es[2].Fields["MESSAGE"]; ok && len(es[2].Fields["MESSAGE"]) < 2000 {
			t.Fatalf("%s: a compressed message must be skipped, not misread: %q", name, es[2].Fields["MESSAGE"])
		}
		all := r.Since(time.Time{}, []string{"_COMM"}, 10000, nil)
		if len(all) != 306 {
			t.Fatalf("%s: want all 306 entries, got %d", name, len(all))
		}
	}
}

func TestDamagedFilesNeverPanic(t *testing.T) {
	b := load(t, "compact")
	for _, n := range []int{0, 7, 100, 208, 300, 4096, 65536, len(b) / 3, len(b) / 2, len(b) - 1} {
		if r, err := Open(bytes.NewReader(b[:n]), int64(n)); err == nil {
			r.Since(time.Time{}, []string{"MESSAGE"}, 1000, nil)
		}
	}
	// flip bytes all over the file: must return garbage-free or nothing, never crash or hang
	for i := 0; i < 200; i++ {
		c := append([]byte(nil), b...)
		for k := 0; k < 50; k++ {
			p := (i*7919 + k*104729) % len(c)
			c[p] ^= byte(i + k + 1)
		}
		if r, err := Open(bytes.NewReader(c), int64(len(c))); err == nil {
			r.Since(time.Time{}, []string{"MESSAGE", "_COMM"}, 1000, nil)
		}
	}
	if _, err := Open(strings.NewReader(strings.Repeat("x", 300)), 300); err == nil {
		t.Fatal("not a journal")
	}
	bad := append([]byte(nil), b...)
	bad[12] |= 0x80 // an incompatible feature we don't know
	if _, err := Open(bytes.NewReader(bad), int64(len(bad))); err == nil {
		t.Fatal("unknown incompatible flag must be refused")
	}
}

// The indexed lookup: _COMM=sudo found through the data hash table (SipHash for keyed files, Jenkins for the
// older format), then only its entries are read.
func TestMatchingUsesTheHashTable(t *testing.T) {
	for _, name := range []string{"regular", "compact", "jenkins"} {
		b := load(t, name)
		r, err := Open(bytes.NewReader(b), int64(len(b)))
		if err != nil {
			t.Fatal(err)
		}
		es, found := r.Matching("_COMM=sudo", now.Add(-20*time.Minute), []string{"_EXE", "MESSAGE"}, 100)
		if !found || len(es) != 4 {
			t.Fatalf("%s: want carol (forged path), the refusal, dev and the long one; got found=%v %d", name, found, len(es))
		}
		if es[0].Fields["_EXE"] != "/home/eve/sudo" || es[2].Fields["_EXE"] != "/usr/bin/sudo" {
			t.Fatalf("%s: %+v", name, es)
		}
		if _, ok := es[3].Fields["MESSAGE"]; ok || es[3].Skipped == 0 {
			t.Fatalf("%s: the long message is compressed: must show as skipped, got %+v", name, es[3])
		}
		if _, found := r.Matching("_COMM=nosuchprogram", time.Time{}, nil, 10); found {
			t.Fatalf("%s: found something that isn't there", name)
		}
		if es, _ := r.Matching("_COMM=sshd", time.Time{}, []string{"MESSAGE"}, 1000); len(es) != 300 {
			t.Fatalf("%s: want 300 sshd entries through the index, got %d", name, len(es))
		}
	}
}

func TestKnownHashValues(t *testing.T) {
	// SipHash-2-4 reference vector (Aumasson & Bernstein): key 00..0f, message 00..0e -> a129ca6149be45e5
	var k [16]byte
	for i := range k {
		k[i] = byte(i)
	}
	m := make([]byte, 15)
	for i := range m {
		m[i] = byte(i)
	}
	if got := siphash24(m, k); got != 0xa129ca6149be45e5 {
		t.Fatalf("siphash24 = %x", got)
	}
	// lookup3 hashlittle2 reference: "" with seeds 0,0 -> c=0xdeadbeef b=0xdeadbeef
	if got := jenkinsHash64(nil); got != 0xdeadbeefdeadbeef {
		t.Fatalf("jenkins(\"\") = %x", got)
	}
}
