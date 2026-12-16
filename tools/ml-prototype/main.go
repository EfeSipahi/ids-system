//go:build ignore

// Prototype: v6 scoring in Go for values whose normalisation is only lower case.
package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"math/bits"
	"os"
	"runtime/pprof"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const nHash = 1 << 20

var locations = []string{"body-form", "body-json", "body-raw", "cookie", "header", "path", "query", "referer", "referer-host", "referer-path", "referer-query"}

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

func index(g string) int {
	h := murmur3(g)
	if h == math.MinInt32 {
		return (2147483647 - (nHash - 1)) % nHash
	}
	if h < 0 {
		h = -h
	}
	return int(h) % nHash
}

type model struct {
	w   []float32
	b   float64
	loc map[string]int
}

type cv struct {
	c int
	v float32
}

type scratch struct {
	idx  []int
	cols []int
	tmp  []int
	vals []cv
}

// radix sorts 20-bit column numbers in two passes of 10 bits.
func radix(a, tmp []int) []int {
	if len(a) < 64 {
		slices.Sort(a)
		return a
	}
	if cap(tmp) < len(a) {
		tmp = make([]int, len(a))
	}
	tmp = tmp[:len(a)]
	var cnt [1024]int
	for _, shift := range [2]uint{0, 10} {
		cnt = [1024]int{}
		for _, v := range a {
			cnt[(v>>shift)&1023]++
		}
		pos := 0
		for i := range cnt {
			c := cnt[i]
			cnt[i] = pos
			pos += c
		}
		for _, v := range a {
			b := (v >> shift) & 1023
			tmp[cnt[b]] = v
			cnt[b]++
		}
		a, tmp = tmp, a
	}
	return a
}

// score: text is the normalised value (here: lower case), rawLen the raw length in characters.
func (m *model) score(s *scratch, loc, text string, rawLen int, passes int) float64 {
	// rune start offsets
	starts := s.idx[:0]
	for i := range text {
		starts = append(starts, i)
	}
	nr := len(starts)
	starts = append(starts, len(text))
	cols := s.cols[:0]
	for n := 1; n <= 5; n++ {
		for i := 0; i+n <= nr; i++ {
			cols = append(cols, index(text[starts[i]:starts[i+n]]))
		}
	}
	s.idx = starts
	if cap(s.tmp) < len(cols) {
		s.tmp = make([]int, len(cols))
	}
	cols = radix(cols, s.tmp) // two passes: the result is back in cols
	s.cols = cols
	// counts per column, ascending
	var sum float64
	vals := s.vals[:0]
	for i := 0; i < len(cols); {
		j := i
		for j < len(cols) && cols[j] == cols[i] {
			j++
		}
		c := float32(j - i)
		vals = append(vals, cv{cols[i], c})
		sum += float64(c) * float64(c)
		i = j
	}
	s.vals = vals
	norm := math.Sqrt(sum)
	var z float32
	for _, x := range vals {
		v := float32(float64(x.v) / norm)
		z += v * m.w[x.c]
	}
	z += m.w[nHash+m.loc[loc]]
	z += m.w[nHash+11+passes]
	z += float32(math.Log1p(float64(rawLen))/8.0) * m.w[nHash+14]
	return float64(z) + m.b
}

func main() {
	dir := "/tmp/claude-1000/s/242342555338/scratchpad/ml/"
	raw, _ := os.ReadFile(dir + "coef.f64")
	m := &model{w: make([]float32, len(raw)/8), loc: map[string]int{}}
	for i := range m.w {
		m.w[i] = float32(math.Float64frombits(binary.LittleEndian.Uint64(raw[i*8:])))
	}
	ib, _ := os.ReadFile(dir + "intercept.f64")
	m.b = math.Float64frombits(binary.LittleEndian.Uint64(ib))
	for i, l := range locations {
		m.loc[l] = i
	}
	s := &scratch{}
	// 1. equality on simple values
	f, _ := os.Open(dir + "ref-simple.jsonl")
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	var maxd float64
	var n, flips int
	const thr = 1.2164098837086992
	for sc.Scan() {
		var r []any
		json.Unmarshal(sc.Bytes(), &r)
		loc, v, want := r[0].(string), r[1].(string), r[2].(float64)
		got := m.score(s, loc, strings.ToLower(v), utf8.RuneCountInString(v), 0)
		d := math.Abs(got - want)
		if d > maxd {
			maxd = d
		}
		if (got > thr) != (want > thr) {
			flips++
		}
		n++
	}
	fmt.Printf("equality: %d fields, max |go-python| %.3g, decisions that differ %d\n", n, maxd, flips)
	pf, _ := os.Create("cpu.prof")
	pprof.StartCPUProfile(pf)
	defer pprof.StopCPUProfile()
	// 2. speed per request (lower case only, values cut as Lorica does)
	f2, _ := os.Open(dir + os.Getenv("REQS"))
	sc2 := bufio.NewScanner(f2)
	sc2.Buffer(make([]byte, 1<<20), 1<<26)
	var times []time.Duration
	var fieldsScored []int
	for sc2.Scan() {
		var fs [][2]string
		json.Unmarshal(sc2.Bytes(), &fs)
		t := time.Now()
		seen := map[[2]string]bool{}
		best := -1e9
		k := 0
		for _, fv := range fs {
			if len(strings.TrimSpace(fv[1])) < 3 || seen[fv] {
				continue
			}
			seen[fv] = true
			text := strings.ToLower(fv[1])
			rs := []rune(text)
			if len(rs) > 2048 {
				text = string(rs[:1536]) + string(rs[len(rs)-512:])
			}
			z := m.score(s, fv[0], text, utf8.RuneCountInString(fv[1]), 0)
			if z > best {
				best = z
			}
			k++
		}
		times = append(times, time.Since(t))
		_ = best
		fieldsScored = append(fieldsScored, k)
	}
	if err := sc2.Err(); err != nil {
		fmt.Println("scan error:", err)
	}
	sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })
	q := func(p float64) time.Duration { return times[int(float64(len(times)-1)*p)] }
	var total time.Duration
	for _, t := range times {
		total += t
	}
	fmt.Printf("speed: %d requests, mean %v, median %v, p95 %v, p99 %v, max %v\n", len(times), total/time.Duration(len(times)), q(.5), q(.95), q(.99), times[len(times)-1])
}
