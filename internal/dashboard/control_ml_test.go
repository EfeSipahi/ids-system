package dashboard

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/EfeSipahi/ids-system/internal/config"
	"github.com/EfeSipahi/ids-system/internal/ml"
	"github.com/EfeSipahi/ids-system/internal/profile"
	"github.com/EfeSipahi/ids-system/internal/record"
)

// linkModels puts the repository's models folder at dir/models.
func linkModels(t *testing.T, dir string) {
	t.Helper()
	repo, _ := filepath.Abs("../../models")
	if err := os.Symlink(repo, filepath.Join(dir, "models")); err != nil {
		t.Fatal(err)
	}
}

func threshold(f float64) *float64 { return &f }

// The ML layer's changes (section 6.4 of docs/ml/build-plan-ml-layer.md):
// the policy's model, try model and mode; an application's mode,
// threshold and exceptions in its profile; and taking each back.
func TestControlML(t *testing.T) {
	path := idsCopy(t)
	linkModels(t, filepath.Join(filepath.Dir(path), ".."))
	profilePath := filepath.Join(filepath.Dir(path), "..", "profiles", "csic-shop.json")
	origProfile, origConfig := read(t, profilePath), read(t, path)
	c := newControl(path, t.TempDir(), newClock().now)
	const app = "app:csic-shop"

	// Before a model, nothing else of the layer can be set.
	for _, ch := range []pendingChange{{Kind: kindMLTry, Name: "lorica", Version: "6"}, {Kind: kindMLDefaultMode, Mode: "alert"}} {
		if _, err := c.add(objectGlobal, ch); err == nil || !strings.Contains(err.Error(), "the policy has no ML layer") {
			t.Errorf("%s without a model: %v", ch.Kind, err)
		}
	}
	if _, err := c.add(objectGlobal, pendingChange{Kind: kindMLModel, Name: "lorica", Version: "9"}); err == nil || !strings.Contains(err.Error(), "model lorica 9 is not on this machine") {
		t.Errorf("a missing model: %v", err)
	}
	for _, ch := range []pendingChange{
		{Kind: kindMLModel, Name: "lorica", Version: "6"},
		{Kind: kindMLDefaultMode, Mode: "alert"},
	} {
		got, err := c.add(objectGlobal, ch)
		if err != nil {
			t.Fatalf("%s: %v", ch.Kind, err)
		}
		if got.What == "" {
			t.Errorf("%s has no text", ch.Kind)
		}
	}
	if _, err := c.apply(objectGlobal, "admin", "the ML layer"); err != nil {
		t.Fatal(err)
	}
	p, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if p.ML == nil || p.ML.Model.String() != "lorica 6" || p.ML.Mode != "alert" || p.ML.Try != nil {
		t.Fatalf("policy ml %+v", p.ML)
	}
	if !strings.Contains(read(t, path), `"ml": {`) {
		t.Errorf("the configuration:\n%s", read(t, path))
	}

	// The application's settings, in its profile.
	whats := map[string]string{}
	for _, ch := range []pendingChange{
		{Kind: kindMLMode, Mode: "monitor"},
		{Kind: kindMLThreshold, MLThreshold: threshold(2.5)},
		{Kind: kindMLException, MLException: &profile.MLException{Location: "cookie", Name: "JSESSIONID", Paths: []string{"/tienda1/*"}}, Reason: "a session cookie"},
		{Kind: kindMLException, MLException: &profile.MLException{Location: "path"}, Reason: "product names"},
	} {
		got, err := c.add(app, ch)
		if err != nil {
			t.Fatalf("%s: %v", ch.Kind, err)
		}
		whats[ch.Kind] += got.What
	}
	if whats[kindMLThreshold] != "ML threshold 2.5 for csic-shop" || whats[kindMLMode] != "ML mode monitor for csic-shop" ||
		!strings.Contains(whats[kindMLException], "The model skips cookie JSESSIONID on /tienda1/* for csic-shop") {
		t.Errorf("texts %q", whats)
	}
	if _, err := c.apply(app, "admin", "the shop's ML"); err != nil {
		t.Fatal(err)
	}
	if p, err = config.Load(path); err != nil {
		t.Fatal(err)
	}
	m := p.Applications[0].Loaded.ML
	if m == nil || m.Mode != "monitor" || *m.Threshold != 2.5 || len(m.Exceptions) != 2 || m.Exceptions[0].Reason != "a session cookie" {
		t.Fatalf("profile ml %+v", m)
	}
	if read(t, path) == origConfig {
		t.Error("the configuration did not change")
	}

	// The same exception again replaces it; one that is not there can't
	// be taken back.
	if _, err := c.add(app, pendingChange{Kind: kindMLException, MLException: &profile.MLException{Location: "path"}, Reason: "file names"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.add(app, pendingChange{Kind: kindMLExceptionRemove, MLException: &profile.MLException{Location: "cookie", Name: "other"}}); err == nil || !strings.Contains(err.Error(), "has no ML exception to take back") {
		t.Errorf("taking back a missing exception: %v", err)
	}
	if _, err := c.apply(app, "admin", "r"); err != nil {
		t.Fatal(err)
	}
	if p, _ = config.Load(path); len(p.Applications[0].Loaded.ML.Exceptions) != 2 || p.Applications[0].Loaded.ML.Exceptions[1].Reason != "file names" {
		t.Errorf("exceptions %+v", p.Applications[0].Loaded.ML.Exceptions)
	}

	// Taken back one by one, the profile is as it was.
	for _, ch := range []pendingChange{
		{Kind: kindMLExceptionRemove, MLException: &profile.MLException{Location: "cookie", Name: "JSESSIONID", Paths: []string{"/tienda1/*"}}},
		{Kind: kindMLExceptionRemove, MLException: &profile.MLException{Location: "path"}},
		{Kind: kindMLThreshold},
		{Kind: kindMLMode},
	} {
		if _, err := c.add(app, ch); err != nil {
			t.Fatalf("%s: %v", ch.Kind, err)
		}
	}
	if _, err := c.apply(app, "admin", "back"); err != nil {
		t.Fatal(err)
	}
	if got := read(t, profilePath); got != origProfile {
		t.Errorf("the profile is not as it was:\n%s", got)
	}

	// A try model of the same package is refused by the policy's check.
	if _, err := c.add(objectGlobal, pendingChange{Kind: kindMLTry, Name: "lorica", Version: "6"}); err == nil || !strings.Contains(err.Error(), "try names the model itself") {
		t.Errorf("try of the model itself: %v", err)
	}
	// No ML layer: the section goes.
	if _, err := c.add(objectGlobal, pendingChange{Kind: kindMLModel}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.apply(objectGlobal, "admin", "off"); err != nil {
		t.Fatal(err)
	}
	if got := read(t, path); got != origConfig {
		t.Errorf("the configuration is not as it was:\n%s", got)
	}
}

func TestControlMLRefused(t *testing.T) {
	for _, tc := range []struct {
		object string
		ch     pendingChange
		want   string
	}{
		{"app:a", pendingChange{Kind: kindMLMode, Mode: "loud"}, `mode "loud" is not off, monitor or alert`},
		{objectGlobal, pendingChange{Kind: kindMLDefaultMode}, `mode "" is not off, monitor or alert`},
		{"app:a", pendingChange{Kind: kindMLThreshold, MLThreshold: threshold(math.NaN())}, "give a threshold of -1000 to 1000"},
		{"app:a", pendingChange{Kind: kindMLThreshold, MLThreshold: threshold(5000)}, "give a threshold of -1000 to 1000"},
		{"app:a", pendingChange{Kind: kindMLException, MLException: &profile.MLException{Location: "cookie", Name: "x"}}, "give a reason"},
		{"app:a", pendingChange{Kind: kindMLException, Reason: "r"}, "give the field the model should skip"},
		{"app:a", pendingChange{Kind: kindMLException, MLException: &profile.MLException{Location: "cookies", Name: "x"}, Reason: "r"}, `location "cookies" is not one of`},
		{"app:a", pendingChange{Kind: kindMLException, MLException: &profile.MLException{Location: "header"}, Reason: "r"}, "name is missing"},
		{"app:a", pendingChange{Kind: kindMLException, MLException: &profile.MLException{Location: "query", Name: "q", Paths: []string{"x"}}, Reason: "r"}, `paths[0] "x"`},
		{objectGlobal, pendingChange{Kind: kindMLModel, Name: "Lorica", Version: "6"}, `model name "Lorica"`},
		{objectGlobal, pendingChange{Kind: kindMLTry, Name: "lorica"}, `model version ""`},
		{"app:a", pendingChange{Kind: kindMLModel, Name: "lorica", Version: "6"}, "is not a change for a"},
		{objectGlobal, pendingChange{Kind: kindMLThreshold}, "is not a change for every application"},
	} {
		if err := checkChange(tc.object, &tc.ch); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s %+v: %v; want %q", tc.object, tc.ch, err, tc.want)
		}
	}
	// An analyst may propose a threshold and an exception, not a mode or
	// the model (section 5, item 2).
	for kind, may := range map[string]bool{kindMLThreshold: true, kindMLException: true, kindMLMode: false, kindMLExceptionRemove: false} {
		if got := analystMay("app:a", pendingChange{Kind: kind}); got != may {
			t.Errorf("analyst may %s: %v", kind, got)
		}
	}
	for _, kind := range []string{kindMLModel, kindMLTry, kindMLDefaultMode} {
		if analystMay(objectGlobal, pendingChange{Kind: kind}) {
			t.Errorf("an analyst may %s", kind)
		}
	}
}

// mlRecord is a record of shop with an ML section: a score from a field,
// and a path rule's hit when hit is set.
func mlRecord(id string, score float64, field ml.Field, hit bool, rulesScore int, findings ...at) record.Request {
	r := appRecord(id, t0.Add(-10*time.Minute), "shop", 1, rulesScore, nil, findings...)
	r.HTTP.Path = "/shop/" + id
	r.ML = &record.ML{Model: "lorica 6", Mode: "alert", Score: &score, Threshold: 1.2164098837086992, Exceeded: score > 1.2164098837086992, Field: &field, Inspected: record.InspectedComplete}
	if hit {
		r.ML.Rules = []ml.RuleHit{{Rule: ml.RulePath, Name: "vcs"}}
	}
	return r
}

// The preview of the ML layer's changes from the records: what a higher
// threshold, another mode, an exception or the layer off would do, and
// the threshold preview from records and histograms.
func TestPreviewML(t *testing.T) {
	s, dir := newTestStore(t)
	st := startRecord("run1", t0.Add(-time.Hour), "sha256:ml")
	st.ML = &record.StartML{Model: "lorica 6", Engine: "ngram-logreg", Threshold: 1.2164098837086992, Mode: "monitor", MaxChars: ml.DefaultMaxChars, Histogram: ml.Histogram{From: -4, To: 6, Width: 0.25}}
	counts := countsRecord("run1", t0.Add(-5*time.Minute), 120, 4, 4)
	bins := make([]int, 40)
	bins[0], bins[20], bins[21] = 100, 7, 2 // [-4, -3.75), [1, 1.25), [1.25, 1.5)
	counts.MLScores = map[string]*record.MLHistogram{"shop": {From: -4, Width: 0.25, Bins: bins}}
	appendLines(t, filepath.Join(dir, record.CurrentFile), st,
		mlRecord("m1", 3.0, ml.Field{Location: "query", Name: "q"}, false, 0),
		mlRecord("m2", 1.5, ml.Field{Location: "cookie", Name: "mq"}, false, 0),
		mlRecord("m3", 0.5, ml.Field{Location: "query", Name: "q"}, false, 5, at{942100, "ARGS:q"}),
		mlRecord("m4", -1.0, ml.Field{Location: "header", Name: "Accept"}, true, 0),
		counts)
	refresh(t, s)

	base := t.TempDir()
	conf := filepath.Join(base, "configs")
	if err := os.Mkdir(conf, 0o755); err != nil {
		t.Fatal(err)
	}
	linkModels(t, base)
	write := func(name, text string) {
		if err := os.WriteFile(filepath.Join(conf, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("REQUEST-942-APPLICATION-ATTACK-SQLI.conf", `SecRule ARGS "@rx select" "id:942100,phase:2,log,pass,severity:'CRITICAL',tag:'attack-sqli',tag:'paranoia-level/1'"`)
	product := func(policyML, shopML string) *config.Product {
		t.Helper()
		write("ids.json", `{"files": ["REQUEST-942-APPLICATION-ATTACK-SQLI.conf"], "ml": `+policyML+`,
			"applications": [{"name": "shop", "hosts": ["shop.example.com"], "profile": "shop.json"}]}`)
		write("shop.json", `{"endpoints": [{"methods": ["GET"], "path": "/*", "other_params": "allow"}], "ml": `+shopML+`}`)
		p, err := config.Load(filepath.Join(conf, "ids.json"))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	const six = `{"model": {"name": "lorica", "version": "6"}}`
	before := product(six, `{"mode": "alert"}`)
	for _, tc := range []struct {
		name                          string
		after                         *config.Product
		removed, byML, added, records int
		untested                      string
	}{
		{"nothing", product(six, `{"mode": "alert"}`), 0, 0, 0, 0, ""},
		{"threshold 2", product(six, `{"mode": "alert", "threshold": 2}`), 1, 1, 0, 1, ""},
		{"monitor", product(six, `{"mode": "monitor"}`), 3, 3, 0, 0, ""},
		{"policy's mode, monitor", product(six, `{}`), 3, 3, 0, 0, ""},
		{"skip the cookie", product(six, `{"mode": "alert", "exceptions": [{"location": "cookie", "name": "mq", "reason": "r"}]}`), 1, 1, 0, 1, "A new ML exception for shop"},
		{"skip the cookie elsewhere", product(six, `{"mode": "alert", "exceptions": [{"location": "cookie", "name": "mq", "paths": ["/blog/*"], "reason": "r"}]}`), 0, 0, 0, 0, "A new ML exception for shop"},
		{"skip the path", product(six, `{"mode": "alert", "exceptions": [{"location": "path", "reason": "r"}]}`), 1, 1, 0, 1, "A new ML exception for shop"},
		{"lower threshold", product(six, `{"mode": "alert", "threshold": 0.4}`), 0, 0, 0, 0, "The ML threshold for shop goes down from 1.2164098837086992 to 0.4"},
		{"off", product(six, `{"mode": "off"}`), 3, 3, 0, 3, ""},
		{"no layer", product("null", `{"mode": "alert"}`), 3, 3, 0, 3, ""},
	} {
		p := s.previewChanges("app:shop", before, tc.after, nil, nil)
		if p.Error != "" || p.Alerts != 4 || p.AlertsRemoved != tc.removed || p.AlertsRemovedByML != tc.byML || p.AlertsAdded != tc.added || p.RecordsRemoved != tc.records {
			t.Errorf("%s: %d alerts, %d removed (%d by ML), %d added, %d records removed; want %d, %d, %d, %d; error %q", tc.name, p.Alerts, p.AlertsRemoved, p.AlertsRemovedByML, p.AlertsAdded, p.RecordsRemoved, tc.removed, tc.byML, tc.added, tc.records, p.Error)
		}
		if tc.untested != "" && !strings.Contains(strings.Join(p.Untested, "\n"), tc.untested) {
			t.Errorf("%s: untested %q", tc.name, p.Untested)
		}
	}

	// From monitor to alert: the ML layer's findings become alerts.
	if p := s.previewChanges("app:shop", product(six, `{"mode": "monitor"}`), before, nil, nil); p.Alerts != 1 || p.AlertsAdded != 3 || p.AlertsAddedByML != 3 {
		t.Errorf("to alert: %d alerts, %d added (%d by ML)", p.Alerts, p.AlertsAdded, p.AlertsAddedByML)
	}
	// Another model: nothing is counted, and the preview says why.
	if p := s.previewChanges(objectGlobal, before, product(`{"model": {"name": "lorica", "version": "7"}}`, `{"mode": "alert"}`), nil, nil); p.Error == "" || !strings.Contains(p.Error, "model lorica 7 is not on this machine") {
		t.Errorf("a missing model: %q", p.Error)
	}

	// The threshold preview: up to 2, exact from the records; down to 1,
	// a range from the histogram's bin [1, 1.25).
	up := s.previewChanges("app:shop", before, product(six, `{"mode": "alert", "threshold": 2}`), nil, nil).mlChange
	if up == nil || up.app != "shop" || up.from != 1.2164098837086992 || up.to != 2 {
		t.Fatalf("threshold change %+v", up)
	}
	tp := s.mlThresholdPreview(*up, t0)
	if len(tp.Periods) != 3 {
		t.Fatalf("periods %+v", tp.Periods)
	}
	if p := tp.Periods[0]; p.Period != "1h" || p.Scored != 109 || p.Now != 2 || p.Low != 1 || p.High != 1 || !p.Exact {
		t.Errorf("up, 1h: %+v", p)
	}
	down := s.previewChanges("app:shop", before, product(six, `{"mode": "alert", "threshold": 1}`), nil, nil).mlChange
	tp = s.mlThresholdPreview(*down, t0)
	if p := tp.Periods[2]; p.Period != "7d" || p.Now != 2 || p.Low != 2 || p.High != 9 || p.Exact {
		t.Errorf("down, 7d: %+v", p)
	}
	// An hour later the records and counts are out of the first period.
	if p := s.mlThresholdPreview(*down, t0.Add(2*time.Hour)).Periods[0]; p.Scored != 0 || p.Now != 0 || p.High != 0 {
		t.Errorf("2 hours later, 1h: %+v", p)
	}
	if s.previewChanges("app:shop", before, product(six, `{"mode": "monitor"}`), nil, nil).mlChange != nil {
		t.Error("a threshold change without one")
	}
}
