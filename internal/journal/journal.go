// Package journal reads recent entries from systemd journal files directly, without running journalctl:
// argza runs no other program (a tested promise). It implements the read side of the documented format
// (https://systemd.io/JOURNAL_FILE_FORMAT/): the header, entry arrays, entries and uncompressed data objects,
// in both the regular and the compact layout (systemd 252+).
//
// It is deliberately small and defensive: every offset is bounds-checked, a file being written is fine (we
// stop at what we can read), unknown incompatible features make it refuse the file, and compressed data
// objects (only fields over the compression threshold, 512 bytes by default) are skipped, not decoded.
package journal

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"sort"
	"time"
)

const (
	headerMin = 208 // through tail_entry_monotonic

	flagXZ      = 1
	flagLZ4     = 2
	flagKeyed   = 4
	flagZSTD    = 8
	flagCompact = 16
	knownFlags  = flagXZ | flagLZ4 | flagKeyed | flagZSTD | flagCompact

	objData       = 1
	objEntry      = 3
	objEntryArray = 6

	maxObject = 64 << 20
)

var le = binary.LittleEndian

// ErrFormat means the file isn't a journal file we can read.
var ErrFormat = errors.New("not a readable journal file")

// Entry is one log entry with the fields that were asked for.
type Entry struct {
	When   time.Time
	Fields map[string]string
	// Skipped counts fields we couldn't read (compressed: over 512 bytes by default). A wanted field may be
	// among them, so a missing field with Skipped > 0 means "unreadable", not "absent".
	Skipped int
}

// Reader reads one journal file.
type Reader struct {
	r       io.ReaderAt
	size    int64
	compact bool
	arrays  uint64 // first entry array
	keyed   bool
	fileID  [16]byte
	htOff   uint64 // data hash table items
	htSize  uint64
	// data object offset -> field name ("" = not wanted or unreadable), so shared objects are read once
	names map[uint64]string
	vals  map[uint64]string
}

// Open checks the header of a journal file of the given size.
func Open(r io.ReaderAt, size int64) (*Reader, error) {
	h := make([]byte, headerMin)
	if size < headerMin {
		return nil, ErrFormat
	}
	if _, err := r.ReadAt(h, 0); err != nil {
		return nil, ErrFormat
	}
	if !bytes.Equal(h[:8], []byte("LPKSHHRH")) {
		return nil, ErrFormat
	}
	incompat := le.Uint32(h[12:16])
	if incompat&^knownFlags != 0 {
		return nil, ErrFormat // a feature from a newer systemd we don't know: refuse rather than misread
	}
	hdrSize := le.Uint64(h[88:96])
	if hdrSize < headerMin || int64(hdrSize) > size {
		return nil, ErrFormat
	}
	j := &Reader{r: r, size: size, compact: incompat&flagCompact != 0, arrays: le.Uint64(h[176:184]),
		keyed: incompat&flagKeyed != 0, htOff: le.Uint64(h[104:112]), htSize: le.Uint64(h[112:120]),
		names: map[uint64]string{}, vals: map[uint64]string{}}
	copy(j.fileID[:], h[24:40])
	return j, nil
}

func (j *Reader) read(off uint64, n int) ([]byte, bool) {
	if n <= 0 || off == 0 || int64(off) < 0 || int64(off)+int64(n) > j.size || n > maxObject {
		return nil, false
	}
	b := make([]byte, n)
	if _, err := j.r.ReadAt(b, int64(off)); err != nil {
		return nil, false
	}
	return b, true
}

// object reads an object header: type, flags, size.
func (j *Reader) object(off uint64) (typ, flags byte, size uint64, ok bool) {
	if off%8 != 0 {
		return 0, 0, 0, false
	}
	b, ok := j.read(off, 16)
	if !ok {
		return 0, 0, 0, false
	}
	size = le.Uint64(b[8:16])
	if size < 16 || size > maxObject || int64(off+size) > j.size {
		return 0, 0, 0, false
	}
	return b[0], b[1], size, true
}

// arrayOffsets walks the chain of entry arrays (each holds entry offsets in order) and returns them in order.
// The chain is short: each array is about twice the size of the one before.
func (j *Reader) arrayOffsets() []uint64 {
	var out []uint64
	seen := map[uint64]bool{}
	for off := j.arrays; off != 0 && !seen[off] && len(out) < 4096; {
		seen[off] = true
		typ, _, _, ok := j.object(off)
		if !ok || typ != objEntryArray {
			break
		}
		out = append(out, off)
		b, ok := j.read(off+16, 8)
		if !ok {
			break
		}
		off = le.Uint64(b)
	}
	return out
}

// arrayItems returns the entry offsets stored in one entry array (unused trailing slots are zero).
func (j *Reader) arrayItems(off uint64) []uint64 {
	_, _, size, ok := j.object(off)
	if !ok || size <= 24 {
		return nil
	}
	b, ok := j.read(off+24, int(size-24))
	if !ok {
		return nil
	}
	var out []uint64
	if j.compact {
		for i := 0; i+4 <= len(b); i += 4 {
			if v := uint64(le.Uint32(b[i:])); v != 0 {
				out = append(out, v)
			}
		}
	} else {
		for i := 0; i+8 <= len(b); i += 8 {
			if v := le.Uint64(b[i:]); v != 0 {
				out = append(out, v)
			}
		}
	}
	return out
}

// field returns name and value of a data object, reading each object once. Compressed objects come back
// with an empty name: we skip them instead of decoding them.
func (j *Reader) field(off uint64, want map[string]bool) (string, string) {
	if n, ok := j.names[off]; ok {
		return n, j.vals[off]
	}
	name, val := "", ""
	defer func() {
		if len(j.names) < 200000 {
			j.names[off] = name
			if name != "" {
				j.vals[off] = val
			}
		}
	}()
	typ, flags, size, ok := j.object(off)
	if !ok || typ != objData {
		return "", ""
	}
	if flags&7 != 0 {
		return "\x00compressed", ""
	}
	start := uint64(64)
	if j.compact {
		start = 72
	}
	if size <= start {
		return "", ""
	}
	n := size - start
	if n > 64<<10 {
		n = 64 << 10 // a single field longer than 64 KiB isn't something we need
	}
	b, ok := j.read(off+start, int(n))
	if !ok {
		return "", ""
	}
	k, v, found := bytes.Cut(b, []byte("="))
	if !found || !want[string(k)] {
		return "", ""
	}
	name, val = string(k), string(v)
	return name, val
}

// entry reads one entry: its time and the wanted fields.
func (j *Reader) entry(off uint64, want map[string]bool) (Entry, bool) {
	typ, _, size, ok := j.object(off)
	if !ok || typ != objEntry || size < 64 {
		return Entry{}, false
	}
	b, ok := j.read(off, int(size))
	if !ok {
		return Entry{}, false
	}
	usec := le.Uint64(b[24:32])
	e := Entry{When: time.UnixMicro(int64(usec)), Fields: map[string]string{}}
	items := b[64:]
	step := 16
	if j.compact {
		step = 4
	}
	for i := 0; i+step <= len(items); i += step {
		var d uint64
		if j.compact {
			d = uint64(le.Uint32(items[i:]))
		} else {
			d = le.Uint64(items[i:])
		}
		switch k, v := j.field(d, want); k {
		case "":
		case "\x00compressed":
			e.Skipped++
		default:
			e.Fields[k] = v
		}
	}
	return e, true
}

// entryTime reads only an entry's timestamp.
func (j *Reader) entryTime(off uint64) (time.Time, bool) {
	b, ok := j.read(off, 32)
	if !ok || b[0] != objEntry {
		return time.Time{}, false
	}
	return time.UnixMicro(int64(le.Uint64(b[24:32]))), true
}

// Since returns entries newer than t, newest last, with only the wanted fields, at most max of them.
// keep decides cheaply which entries to keep once their fields are read.
func (j *Reader) Since(t time.Time, want []string, max int, keep func(Entry) bool) []Entry {
	w := map[string]bool{}
	for _, f := range want {
		w[f] = true
	}
	arrays := j.arrayOffsets()
	var out []Entry
	// newest first: last array, last item, backwards, until entries are older than t
	for a := len(arrays) - 1; a >= 0; a-- {
		items := j.arrayItems(arrays[a])
		for i := len(items) - 1; i >= 0; i-- {
			when, ok := j.entryTime(items[i])
			if !ok {
				continue // an entry still being written at the tail
			}
			if when.Before(t) {
				reverse(out)
				return out
			}
			if e, ok := j.entry(items[i], w); ok && (keep == nil || keep(e)) {
				out = append(out, e)
				if len(out) >= max {
					reverse(out)
					return out
				}
			}
		}
	}
	reverse(out)
	return out
}

// reverse puts entries in time order. Entries are stored in the order journald received them, which is
// nearly but not always time order (a clock change, an imported file), so sort rather than just reverse.
func reverse(es []Entry) {
	sort.SliceStable(es, func(i, k int) bool { return es[i].When.Before(es[k].When) })
}

// findData returns the offset of the data object holding exactly payload ("_COMM=sudo"), using the file's
// data hash table, so we never have to look at entries that don't have it.
func (j *Reader) findData(payload []byte) (uint64, bool) {
	if j.htOff == 0 || j.htSize < 16 || int64(j.htOff+j.htSize) > j.size {
		return 0, false
	}
	var hash uint64
	if j.keyed {
		hash = siphash24(payload, j.fileID)
	} else {
		hash = jenkinsHash64(payload)
	}
	buckets := j.htSize / 16
	b, ok := j.read(j.htOff+(hash%buckets)*16, 8)
	if !ok {
		return 0, false
	}
	start := uint64(64)
	if j.compact {
		start = 72
	}
	seen := 0
	for off := le.Uint64(b); off != 0 && seen < 10000; seen++ {
		typ, flags, size, ok := j.object(off)
		if !ok || typ != objData {
			return 0, false
		}
		h, ok := j.read(off+16, 16)
		if !ok {
			return 0, false
		}
		if le.Uint64(h[0:8]) == hash && flags&7 == 0 && size == start+uint64(len(payload)) {
			if p, ok := j.read(off+start, len(payload)); ok && bytes.Equal(p, payload) {
				return off, true
			}
		}
		off = le.Uint64(h[8:16]) // next_hash_offset
	}
	return 0, false
}

// entriesOf returns, in order, the offsets of the entries that contain the data object at off.
func (j *Reader) entriesOf(off uint64) []uint64 {
	b, ok := j.read(off+40, 24)
	if !ok {
		return nil
	}
	first, arr, n := le.Uint64(b[0:8]), le.Uint64(b[8:16]), le.Uint64(b[16:24])
	if first == 0 || n == 0 {
		return nil
	}
	out := []uint64{first}
	seen := map[uint64]bool{}
	for a := arr; a != 0 && !seen[a] && uint64(len(out)) < n && len(seen) < 4096; {
		seen[a] = true
		typ, _, _, ok := j.object(a)
		if !ok || typ != objEntryArray {
			break
		}
		for _, e := range j.arrayItems(a) {
			if uint64(len(out)) >= n {
				break
			}
			out = append(out, e)
		}
		nb, ok := j.read(a+16, 8)
		if !ok {
			break
		}
		a = le.Uint64(nb)
	}
	return out
}

// Matching returns the entries newer than t that contain field=value (looked up in the hash table), newest
// last, with only the wanted fields, at most max of them. found is false when the file has no such entry at
// all. Cost depends on the number of matching entries, not on the size of the journal.
func (j *Reader) Matching(match string, t time.Time, want []string, max int) (out []Entry, found bool) {
	off, ok := j.findData([]byte(match))
	if !ok {
		return nil, false
	}
	w := map[string]bool{}
	for _, f := range want {
		w[f] = true
	}
	ids := j.entriesOf(off)
	for i := len(ids) - 1; i >= 0 && len(out) < max; i-- {
		when, ok := j.entryTime(ids[i])
		if !ok {
			continue
		}
		if when.Before(t) {
			break
		}
		if e, ok := j.entry(ids[i], w); ok {
			out = append(out, e)
		}
	}
	reverse(out)
	// per-entry values (MESSAGE, _PID) are never shared: don't keep them for the next lookup
	j.names, j.vals = map[uint64]string{}, map[uint64]string{}
	return out, true
}
