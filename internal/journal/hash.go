package journal

import (
	"encoding/binary"
	"math/bits"
)

// The two hashes journald uses for its data hash table: SipHash-2-4 keyed with the file ID (files with the
// keyed-hash flag, systemd 246+) and Bob Jenkins' lookup3 hashlittle2 (older files). Both are verified by the
// tests against files written by systemd itself: a wrong hash would simply find nothing.

func siphash24(data []byte, key [16]byte) uint64 {
	k0 := binary.LittleEndian.Uint64(key[0:8])
	k1 := binary.LittleEndian.Uint64(key[8:16])
	v0 := k0 ^ 0x736f6d6570736575
	v1 := k1 ^ 0x646f72616e646f6d
	v2 := k0 ^ 0x6c7967656e657261
	v3 := k1 ^ 0x7465646279746573
	round := func() {
		v0 += v1
		v1 = bits.RotateLeft64(v1, 13)
		v1 ^= v0
		v0 = bits.RotateLeft64(v0, 32)
		v2 += v3
		v3 = bits.RotateLeft64(v3, 16)
		v3 ^= v2
		v0 += v3
		v3 = bits.RotateLeft64(v3, 21)
		v3 ^= v0
		v2 += v1
		v1 = bits.RotateLeft64(v1, 17)
		v1 ^= v2
		v2 = bits.RotateLeft64(v2, 32)
	}
	n := len(data)
	for len(data) >= 8 {
		m := binary.LittleEndian.Uint64(data)
		v3 ^= m
		round()
		round()
		v0 ^= m
		data = data[8:]
	}
	b := uint64(n) << 56
	for i, c := range data {
		b |= uint64(c) << (8 * i)
	}
	v3 ^= b
	round()
	round()
	v0 ^= b
	v2 ^= 0xff
	round()
	round()
	round()
	round()
	return v0 ^ v1 ^ v2 ^ v3
}

// jenkinsHash64 is systemd's jenkins_hash64: hashlittle2 with both seeds 0, returning (c << 32) | b.
func jenkinsHash64(k []byte) uint64 {
	rot := bits.RotateLeft32
	a := uint32(0xdeadbeef) + uint32(len(k))
	b, c := a, a
	if len(k) == 0 {
		return uint64(c)<<32 | uint64(b)
	}
	u := func(p []byte) uint32 { return binary.LittleEndian.Uint32(p) }
	for len(k) > 12 {
		a += u(k[0:])
		b += u(k[4:])
		c += u(k[8:])
		a -= c
		a ^= rot(c, 4)
		c += b
		b -= a
		b ^= rot(a, 6)
		a += c
		c -= b
		c ^= rot(b, 8)
		b += a
		a -= c
		a ^= rot(c, 16)
		c += b
		b -= a
		b ^= rot(a, 19)
		a += c
		c -= b
		c ^= rot(b, 4)
		b += a
		k = k[12:]
	}
	var t [12]byte
	copy(t[:], k)
	a += u(t[0:])
	b += u(t[4:])
	c += u(t[8:])
	c ^= b
	c -= rot(b, 14)
	a ^= c
	a -= rot(c, 11)
	b ^= a
	b -= rot(a, 25)
	c ^= b
	c -= rot(b, 16)
	a ^= c
	a -= rot(c, 4)
	b ^= a
	b -= rot(a, 14)
	c ^= b
	c -= rot(b, 24)
	return uint64(c)<<32 | uint64(b)
}
