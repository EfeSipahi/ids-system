package record

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/EfeSipahi/ids-system/internal/analysis"
	"github.com/EfeSipahi/ids-system/internal/httpmodel"
	"github.com/EfeSipahi/ids-system/internal/ml"
	_ "github.com/EfeSipahi/ids-system/internal/ml/ngramlr"
	"github.com/EfeSipahi/ids-system/internal/profile"
)

// testLayer opens the repository's v6 package with a mode; the package is
// checked once per process.
func testLayer(t testing.TB, mode string) *ml.Layer {
	t.Helper()
	l, err := ml.NewLayer(filepath.Join("..", "..", "models"), &ml.Settings{Model: &ml.Ref{Name: "lorica", Version: "6"}, Mode: mode})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// buildML builds the record of req with the rules of testRules and the ML
// layer l, as the Recorder does without applications.
func buildML(t *testing.T, l *ml.Layer, req *httpmodel.Request) (Request, []byte) {
	t.Helper()
	o := analysis.Run(analysis.Layers{Rules: loadRules(t), ML: l}, req, nil)
	b := testBuilder(true)
	b.engine = b.engine.WithML(l)
	rec := b.build(o.Rules.Request, o, nil, "id3", "run1", time.Date(2026, 12, 17, 10, 15, 2, 0, time.UTC))
	line, err := marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	return rec, line
}

// mlRequest has an attack in a plain parameter, a sensitive path, and
// secrets in a cookie, the Authorization header and the Referer's query.
func mlRequest() *httpmodel.Request {
	return httpmodel.New(httpmodel.Received{
		Method:     "GET",
		Target:     "/.git/config?q=1%27%20or%20%271%27%3D%271&page=2",
		Version:    "HTTP/1.1",
		RemoteAddr: "203.0.113.7",
		RemotePort: 51234,
		LocalAddr:  "10.0.0.5",
		LocalPort:  443,
		Headers: []httpmodel.Header{
			{Name: "Host", Value: "shop.example.com"},
			{Name: "User-Agent", Value: "Mozilla/5.0"},
			{Name: "Referer", Value: "https://shop.example.com/reset?token=S3CR3T-3&page=2"},
			{Name: "Cookie", Value: "sid=S3CR3T-4; lang=en"},
			{Name: "Authorization", Value: "Bearer S3CR3T-5"},
		},
	})
}

// The record format with the ML layer: the ml section, found_by, the
// engine's model and decided_by; pinned as TestLineFormat pins the rest.
func TestLineFormatML(t *testing.T) {
	_, line := buildML(t, testLayer(t, profile.MLAlert), mlRequest())
	if strings.Contains(string(line), "S3CR3T") {
		t.Fatalf("a secret is in the record:\n%s", line)
	}
	golden := filepath.Join("testdata", "request-record-ml.json")
	if *update {
		var pretty bytes.Buffer
		if err := json.Indent(&pretty, line, "", "  "); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(golden, append(pretty.Bytes(), '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, want); err != nil {
		t.Fatal(err)
	}
	compact.WriteByte('\n')
	if !bytes.Equal(compact.Bytes(), line) {
		t.Errorf("the record line changed:\n got %s\nwant %s", line, compact.Bytes())
	}
}

func TestMLRecord(t *testing.T) {
	l := testLayer(t, profile.MLMonitor)
	rec, _ := buildML(t, l, mlRequest())
	m := rec.ML
	if m == nil || m.Model != "lorica 6" || m.Mode != profile.MLMonitor || !m.Exceeded || m.Score == nil || m.Threshold != l.Main.Manifest.Threshold {
		t.Fatalf("ml %+v", m)
	}
	if *m.Field != (ml.Field{Location: "query", Name: "q"}) || m.Masked || m.Excerpt != "1' or '1'='1" || len(m.Grams) != 8 || m.Grams[0].Text != "'" {
		t.Errorf("field %+v, masked %v, excerpt %q, grams %v", m.Field, m.Masked, m.Excerpt, m.Grams)
	}
	if len(m.Rules) != 1 || m.Rules[0].Rule != ml.RulePath || m.Rules[0].Name != "vcs" || m.Inspected != InspectedComplete {
		t.Errorf("rules %+v, inspected %q", m.Rules, m.Inspected)
	}
	// Monitor: found, but no alert by ML, and the rules decide.
	if !reflect.DeepEqual(rec.FoundBy, []string{"ml"}) || rec.Alert || len(rec.AlertBy) != 0 || rec.DecidedBy != DecidedBy || rec.Engine.Model != "lorica 6" {
		t.Errorf("found by %v, alert %v by %v, decided by %q, engine %+v", rec.FoundBy, rec.Alert, rec.AlertBy, rec.DecidedBy, rec.Engine)
	}

	// Alert: the ML layer makes the alert.
	rec, _ = buildML(t, testLayer(t, profile.MLAlert), mlRequest())
	if !rec.Alert || !reflect.DeepEqual(rec.AlertBy, []string{"ml"}) || rec.DecidedBy != DecidedByML {
		t.Errorf("alert %v by %v, decided by %q", rec.Alert, rec.AlertBy, rec.DecidedBy)
	}

	// A normal request: the section is there below the threshold too.
	rec, _ = buildML(t, l, httpmodel.New(httpmodel.Received{Method: "GET", Target: "/products/shoes?page=2", Headers: []httpmodel.Header{{Name: "User-Agent", Value: "Mozilla/5.0"}}}))
	if rec.ML == nil || rec.ML.Exceeded || rec.ML.Score == nil || rec.FoundBy != nil || rec.Alert {
		t.Errorf("normal: ml %+v, found by %v, alert %v", rec.ML, rec.FoundBy, rec.Alert)
	}
}

// ML6: the explanation is masked at a secret place, and when its field
// holds a secret in another form than the masker knows.
func TestMLExplanationMasked(t *testing.T) {
	l := testLayer(t, profile.MLAlert)
	for _, tc := range []struct {
		name    string
		rec     httpmodel.Received
		field   ml.Field
		masked  bool
		excerpt string
	}{
		{"password parameter", httpmodel.Received{Method: "GET", Target: "/login?password=S3CR3T%27%20or%20%271%27%3D%271"},
			ml.Field{Location: "query", Name: "password"}, true, ""},
		{"cookie", httpmodel.Received{Method: "GET", Target: "/", Headers: []httpmodel.Header{{Name: "Cookie", Value: "pref=S3CR3T<script>alert(document.cookie)</script>"}}},
			ml.Field{Location: "cookie", Name: "pref"}, true, ""},
		{"authorization", httpmodel.Received{Method: "GET", Target: "/", Headers: []httpmodel.Header{{Name: "Authorization", Value: "Bearer S3CR3T' or '1'='1' union select password from users--"}}},
			ml.Field{Location: "header", Name: "Authorization"}, true, ""},
		{"json password", httpmodel.Received{Method: "POST", Target: "/api", Headers: []httpmodel.Header{{Name: "Content-Type", Value: "application/json"}},
			Body: []byte(`{"user": {"password": "S3CR3T' or '1'='1' union select password from users--"}}`)},
			ml.Field{Location: "body-json", Name: "user.password"}, true, ""},
		{"plain parameter", httpmodel.Received{Method: "GET", Target: "/s?q=1%27%20or%20%271%27%3D%271"},
			ml.Field{Location: "query", Name: "q"}, false, "1' or '1'='1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec, line := buildML(t, l, httpmodel.New(tc.rec))
			if strings.Contains(strings.ToLower(string(line)), "s3cr3t") {
				t.Fatalf("a secret is in the record:\n%s", line)
			}
			m := rec.ML
			if m == nil || m.Field == nil || *m.Field != tc.field {
				t.Fatalf("ml %+v", m)
			}
			if tc.masked {
				if !m.Masked || m.Excerpt != Masked || m.Grams != nil {
					t.Errorf("masked %v, excerpt %q, grams %v", m.Masked, m.Excerpt, m.Grams)
				}
			} else if m.Masked || m.Excerpt != tc.excerpt || len(m.Grams) == 0 {
				t.Errorf("masked %v, excerpt %q, grams %v", m.Masked, m.Excerpt, m.Grams)
			}
		})
	}
}

// A Referer that can't be split is one field, "referer", holding a token;
// the model's text of it holds the token lower-cased with its two spaces
// made one, a form the masker does not hold, so the field's explanation is
// masked whole.
func TestMLFieldWithSecretMasked(t *testing.T) {
	req := httpmodel.New(httpmodel.Received{Method: "GET", Target: "/", Headers: []httpmodel.Header{
		{Name: "Referer", Value: "http://[::1/r?token=S3CR3T%20%20TOKEN-x&q=<script>alert(1)</script>"},
		{Name: "User-Agent", Value: "S3CR3T  TOKEN-x"},
		{Name: "Accept", Value: "text/html"},
	}})
	b := testBuilder(false)
	s := b.collect(req)
	explained := func(f ml.Field) *ML {
		r := ml.Result{Scored: true, Score: 5, Field: f}
		r.SetExplain(func() ([]ml.Gram, string) {
			return []ml.Gram{{Text: "s3cr3t token", Share: 1}}, "http://[::1/r?token=s3cr3t token-x&q=<script>alert(1)</script>"
		})
		return b.mlSection(req, &ml.Outcome{Model: "lorica 6", Mode: profile.MLAlert, Threshold: 1, Exceeded: true, Result: r}, s)
	}
	// The User-Agent holds the token's decoded value; a field the splitter
	// does not give can't be checked.
	for _, f := range []ml.Field{{Location: "referer"}, {Location: "header", Name: "User-Agent"}, {Location: "query", Name: "nothing"}} {
		m := explained(f)
		if !m.Masked || m.Excerpt != Masked || m.Grams != nil {
			t.Errorf("%+v: masked %v, excerpt %q, grams %v", f, m.Masked, m.Excerpt, m.Grams)
		}
	}
	// A field that holds no secret keeps its explanation; here the text
	// is not the field's, so the secret would show: the test only shows
	// that the decision is the field's.
	if m := explained(ml.Field{Location: "header", Name: "Accept"}); m.Masked || m.Excerpt == Masked {
		t.Errorf("Accept masked: %+v", m)
	}
}

// A run with the ML layer: the start record's ml, records of R1 and of
// ML4, and the histograms in counts.
func TestRecorderML(t *testing.T) {
	rs := loadRules(t)
	l := testLayer(t, profile.MLMonitor)
	dir := filepath.Join(t.TempDir(), "records")
	c := &clock{t: time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)}
	r, err := open(Config{Dir: dir}, testEngine.WithML(l), rs.Statuses(), nil, nil, c.now, c.now)
	if err != nil {
		t.Fatal(err)
	}
	add := func(rec httpmodel.Received) {
		req := httpmodel.New(rec)
		if err := r.AddOutcome(analysis.Run(analysis.Layers{Rules: rs, ML: l}, req, nil), nil); err != nil {
			t.Fatal(err)
		}
	}
	add(httpmodel.Received{Method: "GET", Target: "/?q=1+union+select+2"})                                   // rules and ML
	add(httpmodel.Received{Method: "GET", Target: "/?q=books"})                                              // neither: counted only
	add(httpmodel.Received{Method: "GET", Target: "/s?q=%3Cscript%3Ealert(document.cookie)%3C%2Fscript%3E"}) // ML only
	add(httpmodel.Received{Method: "GET", Target: "/?" + manyFields(140)})                                   // read partly
	c.add(time.Second)
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	lines := readLines(t, filepath.Join(dir, CurrentFile))
	var types []string
	for _, l := range lines {
		types = append(types, l["type"].(string))
	}
	if want := []string{"start", "request", "request", "request", "counts"}; !reflect.DeepEqual(types, want) {
		t.Fatalf("types = %v, want %v", types, want)
	}
	start := lines[0]["ml"].(map[string]any)
	if start["model"] != "lorica 6" || start["engine"] != "ngram-logreg" || start["mode"] != "monitor" || start["sha256"] != l.Main.SHA256 || start["max_chars"] != float64(ml.DefaultMaxChars) {
		t.Errorf("start ml = %v", start)
	}
	if e := lines[0]["engine"].(map[string]any); e["model"] != "lorica 6" {
		t.Errorf("start engine = %v", e)
	}
	third := lines[2]
	if third["alert"] != false || !reflect.DeepEqual(third["found_by"], []any{"ml"}) {
		t.Errorf("ML only: alert %v, found by %v", third["alert"], third["found_by"])
	}
	partly := lines[3]
	if m := partly["ml"].(map[string]any); m["inspected"] != InspectedPartly || !strings.Contains(m["reason"].(string), "budget of 262144 characters") {
		t.Errorf("partly: %v", m)
	}
	if a := partly["analysis"].(map[string]any); a["complete"] != false {
		t.Errorf("partly analysis = %v", a)
	}
	counts := lines[4]
	if counts["analysed"] != 4.0 || counts["recorded"] != 3.0 || counts["incomplete"] != 1.0 {
		t.Errorf("counts = %v", counts)
	}
	h := counts["ml_scores"].(map[string]any)[profile.NoApplication].(map[string]any)
	total := h["under"].(float64) + h["over"].(float64) + h["unscored"].(float64)
	for _, n := range h["bins"].([]any) {
		total += n.(float64)
	}
	if total != 4 || h["from"] != -4.0 || h["width"] != 0.25 || len(h["bins"].([]any)) != 40 {
		t.Errorf("histogram = %v (total %v)", h, total)
	}
}

// manyFields is a query of n different fields of about 2,100 characters:
// the model cuts each to 2,048 and scores a value it saw once, so 129 of
// them pass the budget of 262,144.
func manyFields(n int) string {
	var b strings.Builder
	for i := range n {
		if i > 0 {
			b.WriteByte('&')
		}
		fmt.Fprintf(&b, "a%d=%d%s", i, i, strings.Repeat("ab+", 700))
	}
	return b.String()
}

// Without an ML layer the outcome's records are those of before: no ml,
// found_by or model.
func TestNoMLNoChange(t *testing.T) {
	_, with := build(t, secretRequest(), true)
	o := analysis.Run(analysis.Layers{Rules: loadRules(t)}, secretRequest(), nil)
	if o.ML != nil {
		t.Fatal("an ML outcome without a layer")
	}
	for _, key := range []string{`"ml"`, `"found_by"`, `"model"`} {
		if bytes.Contains(with, []byte(key)) {
			t.Errorf("%s is in a record without ML", key)
		}
	}
}
