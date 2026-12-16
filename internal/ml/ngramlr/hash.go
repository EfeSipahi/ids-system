package ngramlr

import (
	"math"
	"math/bits"
	"slices"
)

// murmur3 is MurmurHash3, x86, 32 bits, seed 0, as scikit-learn hashes the
// UTF-8 bytes of an n-gram (sklearn.utils.murmurhash3_32, positive=False).
func murmur3(data string) int32 {
	const c1, c2 = 0xcc9e2d51, 0x1b873593
	var h uint32
	n := len(data)
	for i := 0; i+4 <= n; i += 4 {
		k := uint32(data[i]) | uint32(data[i+1])<<8 | uint32(data[i+2])<<16 | uint32(data[i+3])<<24
		k *= c1
		k = bits.RotateLeft32(k, 15)
		k *= c2
		h ^= k
		h = bits.RotateLeft32(h, 13)
		h = h*5 + 0xe6546b64
	}
	tail := data[n&^3:]
	var k uint32
	switch len(tail) {
	case 3:
		k ^= uint32(tail[2]) << 16
		fallthrough
	case 2:
		k ^= uint32(tail[1]) << 8
		fallthrough
	case 1:
		k ^= uint32(tail[0])
		k *= c1
		k = bits.RotateLeft32(k, 15)
		k *= c2
		h ^= k
	}
	h ^= uint32(n)
	h ^= h >> 16
	h *= 0x85ebca6b
	h ^= h >> 13
	h *= 0xc2b2ae35
	h ^= h >> 16
	return int32(h)
}

// column is the hash column of an n-gram: the absolute value of the hash
// modulo the number of columns, with scikit-learn's rule for -2^31
// (_hashing_fast.pyx).
func column(g string, nHash int) int {
	h := murmur3(g)
	if h == math.MinInt32 {
		return (math.MaxInt32 - (nHash - 1)) % nHash
	}
	if h < 0 {
		h = -h
	}
	return int(h) % nHash
}

// radixSort sorts column numbers below nHash; the sum of the weights must
// be taken in column order, as scipy takes it, to give Lorica's score to
// the bit. tmp must be as long as a.
func radixSort(a, tmp []int, nHash int) []int {
	if len(a) < 64 {
		slices.Sort(a)
		return a
	}
	passes := (bits.Len(uint(nHash-1)) + 10) / 11
	src, dst := a, tmp
	var cnt [2048]int
	for p := 0; p < passes; p++ {
		shift := uint(11 * p)
		cnt = [2048]int{}
		for _, v := range src {
			cnt[(v>>shift)&2047]++
		}
		pos := 0
		for i := range cnt {
			c := cnt[i]
			cnt[i] = pos
			pos += c
		}
		for _, v := range src {
			b := (v >> shift) & 2047
			dst[cnt[b]] = v
			cnt[b]++
		}
		src, dst = dst, src
	}
	if passes%2 == 1 {
		copy(a, src) // the result must be in a: tmp is the caller's scratch
	}
	return a
}
