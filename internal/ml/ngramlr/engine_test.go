package ngramlr

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/EfeSipahi/ids-system/internal/httpmodel"
	"github.com/EfeSipahi/ids-system/internal/ml"
	"github.com/EfeSipahi/ids-system/internal/ml/lorica"
)

const v6Dir = "../../../models/lorica-6"

func v6(t testing.TB) (*ml.Package, *Model) {
	t.Helper()
	p, err := ml.Open(v6Dir)
	if err != nil {
		t.Fatal(err)
	}
	return p, p.Model.(*Model)
}

// editSettings opens a copy of the v6 package with its settings changed.
func editSettings(t *testing.T, edit func(s map[string]any)) error {
	t.Helper()
	dir := copyPackage(t, v6Dir)
	raw, err := os.ReadFile(filepath.Join(dir, "model.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	edit(m["settings"].(map[string]any))
	out, _ := json.Marshal(m)
	if err := os.WriteFile(filepath.Join(dir, "model.json"), out, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = ml.Open(dir)
	return err
}

func TestSettingsRefused(t *testing.T) {
	cases := []struct {
		name string
		edit func(s map[string]any)
		want string
	}{
		{"unknown setting", func(s map[string]any) { s["lowercase"] = false }, `unknown field "lowercase"`},
		{"normalisation 2", func(s map[string]any) { s["normalisation"] = 2 }, "the model needs normalisation 2; this IDS knows 3"},
		{"feature version 1", func(s map[string]any) { s["feature_version"] = 1 }, "feature version 1"},
		{"header option A", func(s map[string]any) { s["header_option"] = "A" }, `header option "A"`},
		{"other hash size", func(s map[string]any) { s["hash_columns"] = 1 << 19 }, "weights; hash columns"},
		{"a location less", func(s map[string]any) {
			s["locations"] = s["locations"].([]any)[1:]
		}, "weights; hash columns"},
		{"another location", func(s map[string]any) {
			l := s["locations"].([]any)
			l[0] = "body-xml"
		}, "this IDS splits requests into"},
		{"cut that does not add up", func(s map[string]any) { s["head"] = 1000.0 }, "max_chars must be head + tail"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := editSettings(t, c.edit)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %v; want one with %q", err, c.want)
			}
		})
	}
}

func get(target string, headers ...string) *httpmodel.Received {
	rec := &httpmodel.Received{Method: "GET", Target: target, Version: "HTTP/1.1"}
	for i := 0; i+1 < len(headers); i += 2 {
		rec.Headers = append(rec.Headers, httpmodel.Header{Name: headers[i], Value: headers[i+1]})
	}
	return rec
}

func TestAttackAndExplanation(t *testing.T) {
	p, m := v6(t)
	r := m.Score(get("/search?q=%3Cscript%3Ealert(document.cookie)%3C%2Fscript%3E&page=2", "User-Agent", "Mozilla/5.0"), ml.Options{})
	if !r.Scored || r.Score <= p.Manifest.Threshold {
		t.Fatalf("a script tag scored %v (threshold %v)", r.Score, p.Manifest.Threshold)
	}
	if r.Field != (ml.Field{Location: lorica.LocQuery, Name: "q"}) {
		t.Fatalf("top field %+v", r.Field)
	}
	grams, excerpt := r.Explain()
	if len(grams) == 0 || len(grams) > MaxGrams {
		t.Fatalf("%d grams", len(grams))
	}
	for i, g := range grams {
		if g.Share <= 0 || i > 0 && g.Share > grams[i-1].Share {
			t.Fatalf("grams not positive and falling: %v", grams)
		}
		if !strings.Contains(excerpt, g.Text) {
			t.Fatalf("gram %q is not in the excerpt %q", g.Text, excerpt)
		}
	}
	if excerpt != "<script>alert(document.cookie)</script>" {
		t.Fatalf("excerpt %q", excerpt)
	}
	t.Logf("score %.3f, grams %v", r.Score, grams)

	normal := m.Score(get("/products/shoes?page=2&sort=price", "User-Agent", "Mozilla/5.0 (X11; Linux x86_64)"), ml.Options{})
	if !normal.Scored || normal.Score > p.Manifest.Threshold {
		t.Fatalf("a normal request scored %v", normal.Score)
	}
}

func TestExcerptIsCut(t *testing.T) {
	_, m := v6(t)
	long := strings.Repeat("abcdefghé", 100) + "' union select password from users -- " + strings.Repeat("zyxwvé", 100)
	r := m.Score(&httpmodel.Received{Method: "POST", Target: "/", Body: []byte(long),
		Headers: []httpmodel.Header{{Name: "Content-Type", Value: "text/xml"}}},
		ml.Options{Skip: func(loc, _ string) bool { return loc == lorica.LocHeader }})
	if r.Field.Location != lorica.LocBodyRaw {
		t.Fatalf("top field %+v", r.Field)
	}
	grams, excerpt := r.Explain()
	if len(excerpt) > ExcerptBytes || len(excerpt) < ExcerptBytes-3 || !utf8.ValidString(excerpt) || !strings.Contains(excerpt, grams[0].Text) {
		t.Fatalf("excerpt %d bytes %q, strongest %q", len(excerpt), excerpt, grams[0].Text)
	}
	t.Logf("grams %v\nexcerpt %q", grams, excerpt)
}

func TestNothingScored(t *testing.T) {
	_, m := v6(t)
	r := m.Score(get("/", "X", "ab"), ml.Options{})
	if r.Scored || r.Rules != nil {
		t.Fatalf("a request of short values was scored: %+v", r)
	}
	if g, e := r.Explain(); g != nil || e != "" {
		t.Fatal("an explanation without a score")
	}
}

func TestSkipAndBudget(t *testing.T) {
	_, m := v6(t)
	rec := get("/a?q=%27%20or%201%3D1--&id=12345", "Cookie", "session=d41d8cd98f00b204")
	all := m.Score(rec, ml.Options{})
	if all.Field.Name != "q" {
		t.Fatalf("top %+v", all.Field)
	}
	skipped := m.Score(rec, ml.Options{Skip: func(loc, name string) bool { return loc == lorica.LocQuery && name == "q" }})
	if skipped.Field.Name == "q" || len(skipped.Skipped) != 1 || skipped.Score >= all.Score {
		t.Fatalf("skip: %+v", skipped)
	}
	budget := m.Score(rec, ml.Options{MaxChars: 3})
	if budget.Partly == "" || budget.Scored {
		t.Fatalf("budget of 3: %+v", budget)
	}
	enough := m.Score(rec, ml.Options{MaxChars: 1000})
	if enough.Partly != "" || enough.Score != all.Score {
		t.Fatalf("budget of 1000: %+v", enough)
	}
}

func TestSkipAlsoSkipsSideRules(t *testing.T) {
	_, m := v6(t)
	rec := get("/.git/config")
	r := m.Score(rec, ml.Options{})
	if len(r.Rules) != 1 || r.Rules[0].Rule != ml.RulePath {
		t.Fatalf("rules %+v", r.Rules)
	}
	r = m.Score(rec, ml.Options{Skip: func(loc, _ string) bool { return loc == lorica.LocPath }})
	if len(r.Rules) != 0 {
		t.Fatalf("a skipped path still matched: %+v", r.Rules)
	}
}

// FuzzScore: any request is scored without a panic, in time bounded by its
// size, with an excerpt of valid text.
func FuzzScore(f *testing.F) {
	f.Add("/a?q=%3Cscript%3E", "Cookie", "a=rO0ABXNy; b=gASVAAA", []byte(`{"x":"O:8:\"stdClass\":0:{}"}`))
	f.Add("/%ff%fe?%u0041=1", "Referer", "http://[::1]/x?y=$type", []byte("\x80\x04\x95cos\nsystem\n"))
	_, m := v6(f)
	f.Fuzz(func(t *testing.T, target, name, value string, body []byte) {
		rec := &httpmodel.Received{Method: "POST", Target: target, Body: body,
			Headers: []httpmodel.Header{{Name: name, Value: value}}}
		start := time.Now()
		r := m.Score(rec, ml.Options{MaxChars: 1 << 16})
		_, excerpt := r.Explain()
		size := len(target) + len(name) + len(value) + len(body)
		if d := time.Since(start); d > time.Second+time.Duration(size)*50*time.Microsecond {
			t.Fatalf("Score took %v for %d bytes", d, size)
		}
		if !utf8.ValidString(excerpt) {
			t.Fatalf("excerpt %q", excerpt)
		}
	})
}

// BenchmarkScoreFields scores the field vectors' values one request each.
func BenchmarkScoreFields(b *testing.B) {
	p, m := v6(b)
	vs, err := ml.ReadVectors(p.Dir)
	if err != nil {
		b.Fatal(err)
	}
	var fields []lorica.Field
	for _, raw := range ml.OfKind(vs, "field") {
		var v FieldVector
		if err := json.Unmarshal(raw.Raw, &v); err != nil {
			b.Fatal(err)
		}
		fields = append(fields, lorica.Field{Location: v.Loc, Value: v.V, Named: true, Name: "x"})
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		f := fields[i%len(fields)]
		m.ScoreFields([]lorica.Field{f}, ml.Options{})
	}
}

// BenchmarkScoreRequests scores the request vectors' requests.
func BenchmarkScoreRequests(b *testing.B) {
	p, m := v6(b)
	vs, err := ml.ReadVectors(p.Dir)
	if err != nil {
		b.Fatal(err)
	}
	var recs []*httpmodel.Received
	for _, raw := range ml.OfKind(vs, "request") {
		var v ml.RequestVector
		if err := json.Unmarshal(raw.Raw, &v); err != nil {
			b.Fatal(err)
		}
		rec, err := v.Received()
		if err != nil {
			b.Fatal(err)
		}
		recs = append(recs, rec)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		m.Score(recs[i%len(recs)], ml.Options{})
	}
}
