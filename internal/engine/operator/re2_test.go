package operator

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/EfeSipahi/ids-system/internal/offline"
	"github.com/EfeSipahi/ids-system/internal/seclang"
)

// The tests of this file are the proof of O8 of
// docs/engine/development-plan-re2.md: every expression of CRS gives on
// RE2 what it gives on Go's regexp, whether it matches and what it
// captures, on short values, long values and values with bytes that are
// not UTF-8.

// rxPairs returns every @rx of CRS 4.30.0's request and response files
// twice: on RE2 and on Go's regexp alone.
func rxPairs(t testing.TB) (onRE2, onGo []Operator, ids []int) {
	t.Helper()
	dir := "../../../coreruleset-4.30.0/rules"
	files, err := filepath.Glob(dir + "/RE*-*.conf")
	if err != nil || len(files) < 20 {
		t.Fatalf("rule files: %v", err)
	}
	for _, f := range files {
		directives, err := seclang.ParseFile(f)
		if err != nil {
			t.Fatal(err)
		}
		id := 0
		for _, d := range directives {
			if d.Kind != seclang.KindRule {
				continue
			}
			if !d.Chained {
				id = d.ID
			}
			if !strings.EqualFold(d.Operator.Name, "rx") {
				continue
			}
			a, err := NewWith(d.Operator.Name, d.Operator.Argument, d.Operator.Negated, dir, Options{})
			if err != nil {
				continue // a pattern the engine does not take (a macro)
			}
			b, err := NewWith(d.Operator.Name, d.Operator.Argument, d.Operator.Negated, dir, Options{GoRegexp: true})
			if err != nil {
				t.Fatal(err)
			}
			if err := RE2Refused(a); err != nil {
				t.Errorf("rule %d: RE2 refused its pattern: %v", id, err)
			}
			onRE2, onGo, ids = append(onRE2, a), append(onGo, b), append(ids, id)
		}
	}
	return onRE2, onGo, ids
}

// shortValues are what CRS's tests and the response examples send: each
// target, header value, body and response body as received.
func shortValues(t testing.TB) []string {
	t.Helper()
	files, _ := filepath.Glob("../../../testdata/requests/crs/*.json")
	files = append(files, "../../../testdata/requests/responses.json")
	var values []string
	for _, f := range files {
		examples, err := offline.LoadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, ex := range examples {
			rec := ex.Request.Received
			values = append(values, rec.Target)
			for _, h := range rec.Headers {
				values = append(values, h.Value)
			}
			if len(rec.Body) > 0 {
				values = append(values, string(rec.Body))
			}
			if resp := ex.Request.Response; resp != nil && resp.Body != "" {
				values = append(values, resp.Body)
			}
		}
	}
	return values
}

// strayBytes gives each value with a byte that isn't UTF-8 at its start,
// in its middle and before its end, each of a different kind: a lone high
// byte, a lead byte without its follower, and a three-byte character cut
// short.
func strayBytes(values []string) []string {
	var out []string
	for _, v := range values {
		if len(v) < 4 {
			continue
		}
		out = append(out, "\xff"+v, v[:len(v)/2]+"\xc3"+v[len(v)/2:], v[:len(v)-2]+"\xe2\x82"+v[len(v)-2:])
	}
	return out
}

// compareBothWays runs every pair on every value and fails at the first
// difference in whether it matches or in what it captures.
func compareBothWays(t *testing.T, onRE2, onGo []Operator, ids []int, values []string) (matches int) {
	t.Helper()
	for _, v := range values {
		for i := range onRE2 {
			want := onGo[i].Match(v, nil)
			got := onRE2[i].Match(v, nil)
			if got.Matched != want.Matched || !reflect.DeepEqual(got.Captures, want.Captures) {
				t.Fatalf("rule %d on %.200q: on RE2 %v %q, on Go's regexp %v %q", ids[i], v, got.Matched, got.Captures, want.Matched, want.Captures)
			}
			if want.Matched {
				matches++
			}
		}
	}
	return matches
}

func TestRE2MatchesAsGo(t *testing.T) {
	if testing.Short() {
		t.Skip("runs every CRS expression both ways on CRS's values")
	}
	onRE2, onGo, ids := rxPairs(t)
	values := shortValues(t)
	matches := compareBothWays(t, onRE2, onGo, ids, values)
	t.Logf("%d expressions on %d values: %d matches, the same both ways", len(ids), len(values), matches)
}

func TestRE2MatchesAsGoWithStrayBytes(t *testing.T) {
	if testing.Short() {
		t.Skip("runs every CRS expression both ways on CRS's values")
	}
	onRE2, onGo, ids := rxPairs(t)
	all := shortValues(t)
	// Every tenth value, three ways. On 8 December 2026 every third was
	// run once: 34,404 values, 1,023,525 matches, the same both ways.
	var some []string
	for i := 0; i < len(all); i += 10 {
		some = append(some, all[i])
	}
	values := strayBytes(some)
	matches := compareBothWays(t, onRE2, onGo, ids, values)
	t.Logf("%d expressions on %d values with stray bytes: %d matches, the same both ways", len(ids), len(values), matches)
}

// Long values: the bodies of CRS's tests padded, each expression's words
// planted, mixtures with letters outside ASCII and stray bytes
// (testValues of words_test.go), some of them with stray bytes again.
func TestRE2MatchesAsGoOnLongValues(t *testing.T) {
	if testing.Short() {
		t.Skip("runs every CRS expression both ways on long values")
	}
	onRE2, onGo, ids := rxPairs(t)
	long := testValues(t, crsOperators(t))
	// Go's regexp is the slow side: every sixtieth value, and stray bytes
	// in every hundred and eightieth. On 8 December 2026 every twentieth
	// and sixtieth were run once: 516 values, 30,415 matches, the same.
	var values, stray []string
	for i := 0; i < len(long); i += 60 {
		values = append(values, long[i])
		if i%180 == 0 {
			stray = append(stray, long[i])
		}
	}
	values = append(values, strayBytes(stray)...)
	matches := compareBothWays(t, onRE2, onGo, ids, values)
	t.Logf("%d expressions on %d long values: %d matches, the same both ways", len(ids), len(values), matches)
}

// FuzzRE2: on any value, every CRS expression gives on RE2 what it gives
// on Go's regexp.
func FuzzRE2(f *testing.F) {
	onRE2, onGo, ids := rxPairs(f)
	f.Add([]byte("; cat /etc/passwd"))
	f.Add([]byte("1' UNION SELECT password FROM users--"))
	f.Add([]byte("<script>alert(1)</script>\xff"))
	f.Add([]byte("c'a't /e\\tc/pa$@sswd \xe2\x82"))
	f.Add([]byte("ORA-00933: SQL command not properly ended ş"))
	f.Fuzz(func(t *testing.T, data []byte) {
		v := string(data)
		for i := range onRE2 {
			want := onGo[i].Match(v, nil)
			got := onRE2[i].Match(v, nil)
			if got.Matched != want.Matched || !reflect.DeepEqual(got.Captures, want.Captures) {
				t.Fatalf("rule %d on %q: on RE2 %v %q, on Go's regexp %v %q", ids[i], v, got.Matched, got.Captures, want.Matched, want.Captures)
			}
		}
	})
}
