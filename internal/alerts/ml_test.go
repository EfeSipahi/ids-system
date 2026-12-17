package alerts

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/EfeSipahi/ids-system/internal/ml"
	"github.com/EfeSipahi/ids-system/internal/record"
)

// The texts of the request that the ML section holds; none of them may
// reach the summary form.
const (
	mlFieldName = "zqfieldname"
	mlExcerpt   = "zq excerpt of the field"
	mlGram      = "zqg"
)

// mlRecord is the lab's alert with an ML section, as a run with the layer
// in alert mode writes it: found by the rules and the model.
func mlRecord(t *testing.T) *record.Request {
	t.Helper()
	rec := testRecord(t)
	score := 4.351234
	rec.ML = &record.ML{Model: "lorica 6", Mode: "alert", Score: &score, Threshold: 1.2164098837086992, Exceeded: true,
		Field:     &ml.Field{Location: "query", Name: mlFieldName},
		Grams:     []ml.Gram{{Text: mlGram, Share: 2.07}, {Text: "'", Share: 0.71}},
		Excerpt:   mlExcerpt,
		Rules:     []ml.RuleHit{{Rule: ml.RulePath, Name: "vcs"}, {Rule: ml.RulePath, Name: "backup"}},
		Skipped:   []ml.Field{{Location: "cookie", Name: "mq"}},
		Inspected: "complete",
	}
	rec.FoundBy = []string{"rules", "ml"}
	rec.AlertBy = []string{"rules", "ml"}
	return rec
}

// mlOnly is an alert of the ML layer alone: no rule, a score of 0.
func mlOnly(t *testing.T) *record.Request {
	t.Helper()
	rec := mlRecord(t)
	rec.Findings = nil
	rec.Score.Total, rec.Score.Exceeded = 0, false
	rec.ML.Rules = nil
	rec.FoundBy, rec.AlertBy = []string{"ml"}, []string{"ml"}
	return rec
}

// TestMLForms pins the ML parts of an alert (section 6.5 of
// docs/ml/build-plan-ml-layer.md) in the summary, CEF and the chat text,
// and checks that the summary never holds the field's name, the excerpt
// or a piece of text.
func TestMLForms(t *testing.T) {
	var out []byte
	for _, rec := range []*record.Request{mlRecord(t), mlOnly(t)} {
		ev := testSource.FromRecord(rec, FormSummary)
		summary, err := encodeJSON(ev)
		if err != nil {
			t.Fatal(err)
		}
		for _, never := range []string{mlFieldName, mlExcerpt, mlGram, `"mq"`, "vcs"} {
			if bytes.Contains(summary, []byte(never)) {
				t.Errorf("the summary holds %q", never)
			}
		}
		cef := CEF(ev)
		for _, never := range []string{mlFieldName, mlExcerpt, mlGram} {
			if strings.Contains(cef, never) {
				t.Errorf("the CEF line holds %q", never)
			}
		}
		// Each custom field once: a second cs3 would hide the link.
		for _, key := range []string{"cs1", "cs2", "cs3", "cs4", "cs5", "cs6", "cn1", "cn2", "cfp1", "cfp2"} {
			if n := strings.Count(cef, " "+key+"Label="); n > 1 {
				t.Errorf("the CEF line has %sLabel %d times", key, n)
			}
		}
		chat := ChatText(ev)
		out = append(out, summary...)
		out = append(append(out, cef...), '\n')
		out = append(append(out, chat...), "\n\n"...)
	}
	golden(t, "ml.txt", out)

	// The record form carries the record as it is.
	whole, err := encodeJSON(testSource.FromRecord(mlRecord(t), FormRecord))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(whole, []byte(mlExcerpt)) || !bytes.Contains(whole, []byte(`"found_by":["rules","ml"]`)) {
		t.Errorf("the record form lost the ML section: %s", whole)
	}

	// A record of a run without the layer gives the events it gave
	// before: TestForms pins them.
	if ev := testSource.FromRecord(testRecord(t), FormSummary); ev.ML != nil || ev.FoundBy != nil {
		t.Errorf("an event of a record without ML has %+v, %v", ev.ML, ev.FoundBy)
	}
}

// TestMLFound: what counts as the ML layer's finding in the texts.
func TestMLFound(t *testing.T) {
	score := 0.5
	for _, tc := range []struct {
		m    *ML
		want bool
		text string
	}{
		{nil, false, ""},
		{&ML{Model: "m 1", Score: &score, Threshold: 1}, false, "m 1: score 0.50, threshold 1.00"},
		{&ML{Model: "m 1", Score: &score, Threshold: 0.25, Exceeded: true, Location: "body-json"}, true, "m 1: score 0.50 over the threshold 0.25, in body-json"},
		{&ML{Model: "m 1", Threshold: 1, Rules: []string{"deser"}}, true, "m 1: no field scored; side rules: deser"},
	} {
		if got := tc.m.Found(); got != tc.want {
			t.Errorf("%+v: found %v", tc.m, got)
		}
		if tc.m != nil {
			if got := tc.m.Text(2); got != tc.text {
				t.Errorf("text %q, want %q", got, tc.text)
			}
		}
	}
}

// TestMLFit: the steps of AO12 cut the excerpt, then leave out the pieces
// of text and the skipped fields, and never change the record they came
// from.
func TestMLFit(t *testing.T) {
	rec := mlRecord(t)
	rec.ML.Excerpt = strings.Repeat("x", 300)
	full := testSource.FromRecord(rec, FormRecord)
	b, _ := encodeJSON(full)
	var seen []string
	for limit := len(b) - 1; limit > 0; limit -= 25 {
		got, ev, err := Fit(testSource.FromRecord(rec, FormRecord), rec, limit, encodeJSON)
		if err != nil {
			break
		}
		if ev.Form != FormRecord {
			break
		}
		var back Event
		if err := json.Unmarshal(got, &back); err != nil {
			t.Fatal(err)
		}
		m := back.Record.ML
		switch ev.Shortened {
		case ShortTexts:
			if len(m.Excerpt) > 64+len("…") || len(m.Grams) == 0 {
				t.Fatalf("after %s: excerpt %d bytes, %d grams", ev.Shortened, len(m.Excerpt), len(m.Grams))
			}
		case ShortLists:
			if len(m.Grams) != 0 || len(m.Skipped) != 0 || m.Score == nil {
				t.Fatalf("after %s: %+v", ev.Shortened, m)
			}
		}
		if len(seen) == 0 || seen[len(seen)-1] != ev.Shortened {
			seen = append(seen, ev.Shortened)
		}
	}
	if strings.Join(seen, " ") != ShortTexts+" "+ShortLists {
		t.Errorf("steps %v", seen)
	}
	if len(rec.ML.Excerpt) != 300 || len(rec.ML.Grams) != 2 {
		t.Error("Fit changed the record")
	}
}
