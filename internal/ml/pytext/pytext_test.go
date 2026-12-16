package pytext

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// The cases are Python's own answers, written by tools/ml-export/gen_tables.py
// with the Python that trained the model.
type pyCase struct {
	In       *string `json:"in"`
	Lower    string  `json:"lower"`
	Strip    string  `json:"strip"`
	Unquote  string  `json:"unquote"`
	Unescape string  `json:"unescape"`
	UnquoteU string  `json:"unquote_u"`
	Len      int     `json:"len"`
	Bytes    string  `json:"bytes"`
	Replace  string  `json:"replace"`
}

func readCases(t *testing.T) []pyCase {
	t.Helper()
	f, err := os.Open("testdata/cases.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var cases []pyCase
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var c pyCase
		if err := json.Unmarshal(sc.Bytes(), &c); err != nil {
			t.Fatal(err)
		}
		cases = append(cases, c)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if len(cases) < 5000 {
		t.Fatalf("only %d cases", len(cases))
	}
	return cases
}

func TestAsPython(t *testing.T) {
	failures := 0
	check := func(fn, in, got, want string) {
		if got != want {
			failures++
			if failures <= 20 {
				t.Errorf("%s(%+q) = %+q, Python gives %+q", fn, in, got, want)
			}
		}
	}
	for _, c := range readCases(t) {
		if c.In == nil {
			b, err := hex.DecodeString(c.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			check("DecodeReplace", c.Bytes, DecodeReplace(b), c.Replace)
			continue
		}
		in := *c.In
		check("Lower", in, Lower(in), c.Lower)
		check("Strip", in, Strip(in), c.Strip)
		check("Unquote", in, Unquote(in), c.Unquote)
		check("HTMLUnescape", in, HTMLUnescape(in), c.Unescape)
		check("UnquoteU", in, UnquoteU(in), c.UnquoteU)
		if Len(in) != c.Len {
			failures++
			t.Errorf("Len(%+q) = %d, Python gives %d", in, Len(in), c.Len)
		}
	}
	if failures > 20 {
		t.Errorf("%d differences in all", failures)
	}
}

func TestDigitAndSpace(t *testing.T) {
	for r, want := range map[rune]int{'7': 7, '٣': 3, '੦': 0, 'a': -1, '²': -1} {
		if got := Digit(r); got != want {
			t.Errorf("Digit(%q) = %d, want %d", r, got, want)
		}
	}
	for r, want := range map[rune]bool{' ': true, '\x1c': true, '\u0085': true, '\u3000': true, '\u200b': false, 'a': false} {
		if IsSpace(r) != want {
			t.Errorf("IsSpace(%U) = %v", r, !want)
		}
	}
}
