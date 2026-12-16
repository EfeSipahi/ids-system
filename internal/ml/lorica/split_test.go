package lorica

import (
	"bufio"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"math"
	"os"
	"testing"
	"time"

	"github.com/EfeSipahi/ids-system/internal/httpmodel"
)

// splitCase is a line of testdata/split_cases.jsonl.gz, written by
// tools/ml-export/gen_split_cases.py from Lorica's Splitter.
type splitCase struct {
	K       string       `json:"k"`
	Target  string       `json:"target"`
	Headers [][2]string  `json:"headers"`
	Body    string       `json:"body"`
	Fields  [][3]*string `json:"fields"`
	Bits    uint64       `json:"bits"`
	Dumps   string       `json:"dumps"`
}

func unb64(t *testing.T, s string) string {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestSplitAsLorica compares Split with Lorica's Splitter on the edge
// cases and the random requests, and PyFloatRepr with json.dumps.
func TestSplitAsLorica(t *testing.T) {
	f, err := os.Open("testdata/split_cases.jsonl.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	sc := bufio.NewScanner(gz)
	sc.Buffer(nil, 1<<20)
	requests, floats, bad := 0, 0, 0
	for sc.Scan() {
		var c splitCase
		if err := json.Unmarshal(sc.Bytes(), &c); err != nil {
			t.Fatal(err)
		}
		switch c.K {
		case "float":
			floats++
			if got := PyFloatRepr(math.Float64frombits(c.Bits)); got != c.Dumps {
				bad++
				t.Errorf("float %v: %q; Python %q", math.Float64frombits(c.Bits), got, c.Dumps)
			}
		case "request":
			requests++
			rec := &httpmodel.Received{Method: "POST", Target: unb64(t, c.Target), Body: []byte(unb64(t, c.Body))}
			for _, h := range c.Headers {
				rec.Headers = append(rec.Headers, httpmodel.Header{Name: unb64(t, h[0]), Value: unb64(t, h[1])})
			}
			got := Split(rec)
			want := c.Fields
			same := len(got) == len(want)
			for i := 0; same && i < len(got); i++ {
				w := want[i]
				named := w[1] != nil
				same = got[i].Location == *w[0] && got[i].Named == named && (!named || got[i].Name == *w[1]) && got[i].Value == *w[2]
			}
			if !same {
				bad++
				if bad <= 10 {
					t.Errorf("request %q %q body %q:\n got  %s\n want %s", rec.Target, rec.Headers, rec.Body, show(got), showWant(want))
				}
			}
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if requests < 3000 || floats < 5000 {
		t.Fatalf("only %d requests and %d floats in the cases", requests, floats)
	}
	if bad > 0 {
		t.Fatalf("%d cases differ from Python", bad)
	}
}

func show(fs []Field) string {
	b, _ := json.Marshal(fs)
	return string(b)
}

func showWant(w [][3]*string) string {
	b, _ := json.Marshal(w)
	return string(b)
}

// TestDeepJSONIsRaw: a document deeper than Python can read is a raw body.
func TestDeepJSONIsRaw(t *testing.T) {
	deep := ""
	for range maxJSONDepth + 5 {
		deep += "["
	}
	rec := &httpmodel.Received{Target: "/", Body: []byte(deep + "1" + string(make([]byte, 0)))}
	for range maxJSONDepth + 5 {
		rec.Body = append(rec.Body, ']')
	}
	fs := Split(rec)
	if len(fs) != 2 || fs[1].Location != LocBodyRaw {
		t.Fatalf("fields %v", show(fs))
	}
}

// FuzzSplit: any request splits without a panic, in time bounded by its
// size.
func FuzzSplit(f *testing.F) {
	f.Add("/a?b=1&c", "Cookie", "a=1; b", "Referer", "http://[::1]/x?y=1", []byte(`{"a":[1,{"b":"c"}]}`))
	f.Add("/%ff", "Content-Type", "text/plain", "x", "y", []byte("a=1&b=2"))
	f.Add("/", "Content-Type", "application/json", "Referer", "http://a\u2100b/", []byte(`[1e400, NaN, "\ud800"]`))
	f.Fuzz(func(t *testing.T, target, n1, v1, n2, v2 string, body []byte) {
		rec := &httpmodel.Received{Target: target, Body: body,
			Headers: []httpmodel.Header{{Name: n1, Value: v1}, {Name: n2, Value: v2}}}
		start := time.Now()
		fs := Split(rec)
		size := len(target) + len(n1) + len(v1) + len(n2) + len(v2) + len(body)
		if d := time.Since(start); d > time.Second+time.Duration(size)*20*time.Microsecond {
			t.Fatalf("Split took %v for %d bytes", d, size)
		}
		for _, f := range fs {
			if f.Value == "" {
				t.Fatalf("an empty value was kept: %+v", f)
			}
		}
	})
}
