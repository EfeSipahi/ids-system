package operator

import (
	"math/rand/v2"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/EfeSipahi/ids-system/internal/offline"
	"github.com/EfeSipahi/ids-system/internal/seclang"
)

// The tests of this file are the proof of J5 of
// docs/engine/development-plan-faster-matching.md: a WordIndex finds, for
// every operator of CRS, exactly what the operator's own pass would find,
// and an operator gives the same result through the index as alone.

// crsOperators returns the operators of every rule of CRS 4.30.0's request
// and response files, the negated ones included, as the engine loads them.
func crsOperators(t testing.TB) []Operator {
	t.Helper()
	dir := "../../../coreruleset-4.30.0/rules"
	files, err := filepath.Glob(dir + "/RE*-*.conf")
	if err != nil || len(files) < 20 {
		t.Fatalf("rule files: %v", err)
	}
	var ops []Operator
	for _, f := range files {
		directives, err := seclang.ParseFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range directives {
			if d.Kind != seclang.KindRule {
				continue
			}
			op, err := New(d.Operator.Name, d.Operator.Argument, d.Operator.Negated, dir)
			if err != nil {
				continue // an operator the engine does not run
			}
			ops = append(ops, op)
		}
	}
	return ops
}

func buildIndex(ops []Operator) (*WordIndex, []int) {
	b := NewWordIndexBuilder()
	ids := make([]int, len(ops))
	for i, op := range ops {
		ids[i] = b.Add(op)
	}
	return b.Build(), ids
}

// ownWords is what an operator's own pass finds: whether one of its words
// is in the value. ok is false for an operator without words.
func ownWords(op Operator, value string) (found, ok bool) {
	switch o := op.(type) {
	case not:
		return ownWords(o.inner, value)
	case rx:
		if o.pre == nil {
			return false, false
		}
		return o.pre.mayMatch(value), true
	case pm:
		return o.Match(value, nil).Matched, true
	}
	return false, false
}

// wordsOf returns an operator's words, or nil.
func wordsOf(op Operator) []string {
	switch o := op.(type) {
	case not:
		return wordsOf(o.inner)
	case rx:
		if o.pre != nil {
			return o.pre.words.words
		}
	case pm:
		return o.words
	}
	return nil
}

const filler = "<tr><td>a row of the shop's catalogue</td><td class=\"price\">12.50</td></tr>\n"

// testValues are large values to compare on: the bodies and targets of
// CRS's tests and of the response examples, padded with an ordinary page;
// for every operator, one of its words planted at the start and one at the
// end, half in upper case; and mixtures of many words with letters outside
// ASCII and a byte that is not UTF-8.
func testValues(t testing.TB, ops []Operator) []string {
	t.Helper()
	pad := strings.Repeat(filler, 4096/len(filler)+1)
	var values []string
	files, _ := filepath.Glob("../../../testdata/requests/crs/*.json")
	files = append(files, "../../../testdata/requests/responses.json")
	for _, f := range files {
		examples, err := offline.LoadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, ex := range examples {
			if body := ex.Request.Received.Body; len(body) > 0 {
				values = append(values, pad+string(body)+pad)
			}
			if resp := ex.Request.Response; resp != nil && resp.Body != "" {
				values = append(values, pad+resp.Body)
			}
			if strings.ContainsAny(ex.Request.Received.Target, "?%") {
				values = append(values, ex.Request.Received.Target+pad)
			}
		}
	}
	r := rand.New(rand.NewPCG(1, 2))
	var all []string
	for i, op := range ops {
		words := wordsOf(op)
		if len(words) == 0 {
			continue
		}
		all = append(all, words...)
		first, last := words[0], words[len(words)-1]
		if i%2 == 0 {
			first, last = strings.ToUpper(first), strings.ToUpper(last)
		}
		values = append(values, first+pad, pad+last)
	}
	for range 200 {
		var b strings.Builder
		for range 20 {
			b.WriteString(filler[:r.IntN(len(filler))])
			w := all[r.IntN(len(all))]
			if r.IntN(2) == 0 {
				w = strings.ToUpper(w)
			}
			b.WriteString(w)
			switch r.IntN(4) {
			case 0:
				b.WriteString("ş ğ ü")
			case 1:
				b.WriteString("\xff")
			}
		}
		values = append(values, b.String()+pad)
	}
	return values
}

// TestWordIndexFindsEveryWord: for every CRS operator with words and every
// value, the index says one of its words is there exactly when the
// operator's own pass finds one.
func TestWordIndexFindsEveryWord(t *testing.T) {
	ops := crsOperators(t)
	ix, ids := buildIndex(ops)
	values := testValues(t, ops)
	withWords := 0
	for _, id := range ids {
		if id >= 0 {
			withWords++
		}
	}
	checked := 0
	for _, v := range values {
		sc := ix.Scan(v)
		if sc.ascii != isASCII(v) {
			t.Fatalf("ASCII %v for a value that is %v", sc.ascii, isASCII(v))
		}
		for i, op := range ops {
			want, ok := ownWords(op, v)
			if !ok {
				continue
			}
			checked++
			if sc.has[ids[i]] != want {
				t.Fatalf("operator %d (%T): the index says %v, its own pass %v, in %.200q", i, op, sc.has[ids[i]], want, v)
			}
		}
	}
	t.Logf("%d operators, %d with words; %d values; %d checks", len(ops), withWords, len(values), checked)
}

// TestWordIndexMatchesAsBefore: every CRS operator gives, through the
// index, the result it gives alone: whether it matched and what it
// captured.
func TestWordIndexMatchesAsBefore(t *testing.T) {
	if testing.Short() {
		t.Skip("runs every CRS operator on many large values")
	}
	ops := crsOperators(t)
	ix, ids := buildIndex(ops)
	values := testValues(t, ops)
	// Every sixteenth value, and only the operators the index changes
	// anything for: the regular expressions and the phrase lists, negated
	// or not. Every other test runs as it would alone.
	var touched []int
	for i, op := range ops {
		inner := op
		if n, ok := op.(not); ok {
			inner = n.inner
		}
		switch inner.(type) {
		case rx, pm:
			touched = append(touched, i)
		}
	}
	matched, compared := 0, 0
	for k := 0; k < len(values); k += 16 {
		compared++
		v := values[k]
		sc := ix.Scan(v)
		for _, i := range touched {
			op := ops[i]
			want := op.Match(v, nil)
			got := ix.Match(ids[i], op, v, nil, sc)
			if got.Matched != want.Matched || !reflect.DeepEqual(got.Captures, want.Captures) {
				t.Fatalf("operator %d (%T) on %.200q: through the index %+v, alone %+v", i, op, v, got, want)
			}
			if want.Matched {
				matched++
			}
		}
	}
	t.Logf("%d operators on %d values, %d matches, all the same both ways", len(touched), compared, matched)
}

// J6: the index of all CRS operators stays within 16 MB, and one scan
// within 64 KB.
func TestWordIndexMemory(t *testing.T) {
	ix, _ := buildIndex(crsOperators(t))
	index := len(ix.nodes)*int(reflect.TypeFor[wordNode]().Size()) + len(ix.edges)*int(reflect.TypeFor[pmEdge]().Size())
	for _, ids := range ix.ops {
		index += 4 * len(ids)
	}
	scan := 8*((ix.words+63)/64) + 8*((len(ix.nodes)+63)/64) + len(ix.ops)
	t.Logf("%d words, %d states, %d operators: the index %d KB, a scan %d KB", ix.words, len(ix.nodes), len(ix.ops), index/1024, scan/1024)
	if index > 16<<20 || scan > 64<<10 {
		t.Errorf("the index takes %d bytes, a scan %d: over J6's limits", index, scan)
	}
}

// FuzzWordIndex: on any value, the index finds what every operator's own
// pass finds.
func FuzzWordIndex(f *testing.F) {
	ops := crsOperators(f)
	ix, ids := buildIndex(ops)
	f.Add([]byte("ORA-00933: SQL command not properly ended"))
	f.Add([]byte("<title>Index of /backup</title><h1>Index of /backup</h1>"))
	f.Add([]byte("1' UNION SELECT password FROM users--"))
	f.Add([]byte("../../etc/passwd\xff ş"))
	f.Fuzz(func(t *testing.T, data []byte) {
		v := string(data)
		sc := ix.Scan(v)
		for i, op := range ops {
			if want, ok := ownWords(op, v); ok && sc.has[ids[i]] != want {
				t.Fatalf("operator %d (%T): the index says %v, its own pass %v", i, op, sc.has[ids[i]], want)
			}
		}
	})
}
