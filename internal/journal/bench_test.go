package journal

import (
	"os"
	"runtime"
	"testing"
	"time"
)

// ARGZA_BIG_JOURNAL=path go test -run TestBigJournalCost -v ./internal/journal
func TestBigJournalCost(t *testing.T) {
	p := os.Getenv("ARGZA_BIG_JOURNAL")
	if p == "" {
		t.Skip("set ARGZA_BIG_JOURNAL to a large journal file")
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	st, _ := f.Stat()
	r, err := Open(f, st.Size())
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	es, _ := r.Matching("_COMM=sudo", time.UnixMicro(1798128000_000000).Add(-20*time.Minute), []string{"_EXE", "MESSAGE"}, 2000)
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	t.Logf("%d sudo entries from a %d MB file in %v (heap in use %d KB, total allocated %d KB)",
		len(es), st.Size()>>20, time.Since(start), m.HeapInuse>>10, m.TotalAlloc>>10)
}
