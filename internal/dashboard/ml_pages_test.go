package dashboard

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/EfeSipahi/ids-system/internal/ml"
	"github.com/EfeSipahi/ids-system/internal/profile"
	"github.com/EfeSipahi/ids-system/internal/record"
	"github.com/EfeSipahi/ids-system/internal/result"
)

// mlPageRecords are one run of lorica 6 with a try model:
//
//	r1: rules and ML, alert by both (shop, alert mode)
//	m1: ML alone, alert by it (shop, alert mode), the try model too
//	m2: ML alone in monitor mode (blog), the try model not
//	p1: the rules alone (shop); the try model alone
//
// and a counts record with shop's histogram.
func mlPageRecords(t *testing.T, dir string) {
	t.Helper()
	st := startRecord("run1", t0.Add(-time.Hour), "sha256:ml")
	st.ML = &record.StartML{Model: "lorica 6", Engine: "ngram-logreg", Threshold: 1.2164098837086992, Mode: "monitor", MaxChars: ml.DefaultMaxChars,
		Histogram: ml.Histogram{From: -4, To: 6, Width: 0.25}, Try: &record.StartMLTry{Model: "lorica 7", Engine: "ngram-logreg", Threshold: 1.5}}
	rec := func(id, app, mode string, score float64, rulesScore int, foundBy []string, tryFound bool) record.Request {
		r := mlRecord(id, score, ml.Field{Location: "query", Name: "q"}, false, rulesScore)
		r.Application.Name = app
		r.ML.Mode = mode
		r.FoundBy = foundBy
		r.ML.Try = &result.MLTry{Model: "lorica 7", Threshold: 1.5, Exceeded: tryFound}
		r.AlertBy = nil
		if r.Score.Exceeded {
			r.AlertBy = append(r.AlertBy, result.AlertByRules)
		}
		if mode == profile.MLAlert && score > 1.2164098837086992 {
			r.AlertBy = append(r.AlertBy, result.AlertByML)
		}
		r.Alert = len(r.AlertBy) > 0
		return r
	}
	r1 := rec("r1", "shop", "alert", 4, 5, []string{"rules", "ml"}, true)
	r1.Score.Exceeded = true
	m1 := rec("m1", "shop", "alert", 3, 0, []string{"ml"}, true)
	m2 := rec("m2", "blog", "monitor", 2, 0, []string{"ml"}, false)
	p1 := rec("p1", "shop", "alert", 0.5, 5, []string{"rules"}, true)
	p1.Score.Exceeded = true
	// A record without ML of an older run: found_by worked out from it.
	old := appRecord("o1", t0.Add(-20*time.Minute), "shop", 1, 5, nil)
	old.Score.Exceeded = true
	counts := countsRecord("run1", t0.Add(-5*time.Minute), 200, 4, 3)
	bins := make([]int, 40)
	bins[2], bins[22], bins[28] = 190, 3, 2
	counts.MLScores = map[string]*record.MLHistogram{"shop": {From: -4, Width: 0.25, Bins: bins, Unscored: 5}, "blog": {From: -4, Width: 0.25, Bins: make([]int, 40), Over: 1}}
	appendLines(t, filepath.Join(dir, record.CurrentFile), startRecord("run0", t0.Add(-2*time.Hour), "sha256:old"), old, st, r1, m1, m2, p1, counts)
}

// The ML layer's parts of the lists, the Overview and the Engine page,
// from the records (ML11).
func TestMLInTheLists(t *testing.T) {
	s, dir := newTestStore(t)
	mlPageRecords(t, dir)
	refresh(t, s)
	r, _ := parseRange("all", t0)

	for _, tc := range []struct {
		foundBy string
		want    []string
	}{
		{"", []string{"r1", "m1", "m2", "p1", "o1"}},
		{"rules", []string{"p1", "o1"}},
		{"ml", []string{"m1", "m2"}},
		{"both", []string{"r1"}},
	} {
		l := s.list(filter{Range: r, Kind: "all", Sort: "time", Page: 1, FoundBy: tc.foundBy})
		var got []string
		for _, row := range l.Rows {
			got = append(got, row.ID)
		}
		if strings.Join(got, " ") != strings.Join(tc.want, " ") || !l.ML {
			t.Errorf("found_by %q: %v, ml %v; want %v", tc.foundBy, got, l.ML, tc.want)
		}
	}
	l := s.list(filter{Range: r, Kind: "all", Sort: "time", Page: 1, FoundBy: "both"})
	if row := l.Rows[0]; strings.Join(row.FoundBy, ",") != "rules,ml" || row.MLScore == nil || *row.MLScore != 4 {
		t.Errorf("row %+v", row)
	}
	if _, err := parseFilter(url.Values{"found_by": {"profile"}}, t0); err == nil || !strings.Contains(err.Error(), "found_by \"profile\" is not one of rules, ml, both") {
		t.Errorf("a bad found_by: %v", err)
	}

	o := s.overviewFor(r, "")
	if o.ML == nil || o.ML.Model != "lorica 6" || o.ML.Found != 3 || o.ML.Alerts != 2 || o.ML.OnlyML != 2 || len(o.ML.Monitor) != 1 || o.ML.Monitor[0] != (item{Key: "blog", Count: 1}) {
		t.Errorf("overview ml %+v", o.ML)
	}
	if o := s.overviewFor(r, "shop"); o.ML == nil || o.ML.Found != 2 || len(o.ML.Monitor) != 0 {
		t.Errorf("shop's overview ml %+v", o.ML)
	}

	e := s.enginePageAt(t0)
	if e.Latest == nil || e.Latest.ML == nil || e.Latest.ML.Model != "lorica 6" || e.Latest.ML.Try.Model != "lorica 7" {
		t.Errorf("engine page's latest run %+v", e.Latest)
	}

	// The Model page's counts: the records by what found them, the try
	// model against the model, the histograms of the period.
	p := modelPage{Range: r, Model: &modelFacts{Name: "lorica", Version: "6", Threshold: 1.2164098837086992}, Try: &modelFacts{Name: "lorica", Version: "7"}}
	s.modelCounts(&p)
	if p.FoundBy != (foundByCounts{RulesOnly: 2, MLOnly: 2, Both: 1, MLAlerts: 2, Scored: 4}) {
		t.Errorf("found by %+v", p.FoundBy)
	}
	if p.TryCounts == nil || *p.TryCounts != (tryCounts{Model: "lorica 7", Records: 4, Both: 2, MainOnly: 1, TryOnly: 1}) {
		t.Errorf("try counts %+v", p.TryCounts)
	}
	if h := p.Scores; h == nil || h.Scored != 196 || h.Unscored != 5 || h.Over != 1 || h.Bins[22] != 3 || h.Threshold != 1.2164098837086992 {
		t.Errorf("scores %+v", p.Scores)
	}
	p = modelPage{Range: r, Application: "shop", Model: p.Model}
	if s.modelCounts(&p); p.Scores == nil || p.Scores.Scored != 195 || p.TryCounts == nil || p.TryCounts.Records != 3 {
		t.Errorf("shop's scores %+v, try %+v", p.Scores, p.TryCounts)
	}
	// Another period has none of it.
	p = modelPage{Range: timeRange{From: t0.Add(time.Hour), To: t0.Add(2 * time.Hour)}, Model: p.Model}
	if s.modelCounts(&p); p.Scores != nil || p.FoundBy != (foundByCounts{}) || p.TryCounts != nil {
		t.Errorf("an empty period: %+v", p)
	}
}

// mlConfig gives a copy of csic-shop an ML layer: lorica 6 in monitor for
// every application, alert mode, a threshold and an exception for
// csic-shop. It returns the configuration's path.
func mlConfig(t *testing.T) string {
	t.Helper()
	path := idsCopy(t)
	base := filepath.Join(filepath.Dir(path), "..")
	linkModels(t, base)
	prepend := func(file, text string) {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		s := strings.TrimLeft(string(raw), " \n")
		if !strings.HasPrefix(s, "{") {
			t.Fatalf("%s does not start with {", file)
		}
		if err := os.WriteFile(file, []byte("{"+text+","+s[1:]), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	prepend(path, `"ml": {"model": {"name": "lorica", "version": "6"}, "mode": "monitor"}`)
	prepend(filepath.Join(base, "profiles", "csic-shop.json"), `"ml": {"mode": "alert", "threshold": 2.5, "exceptions": [{"location": "cookie", "name": "JSESSIONID", "reason": "a session cookie"}]}`)
	return path
}

// The ML layer's settings and the Model page through the API.
func TestMLSettingsAndModelAPI(t *testing.T) {
	dir := t.TempDir()
	mlPageRecords(t, dir)
	d := newDashboard(t, dir)
	d.srv.control = newControl(mlConfig(t), d.cfg.StateDir, d.clock.now)
	session := d.login(t, "admin", d.password)

	var sp settingsPage
	decode(t, d.do("GET", "/api/settings", nil, session), &sp)
	if m := sp.ML; m == nil || m.Model == nil || m.Model.Name != "lorica" || m.Mode != "monitor" || m.MaxChars != ml.DefaultMaxChars || m.Try != nil ||
		len(m.Models) == 0 || m.Models[0].Name != "lorica" || m.Models[0].Threshold != 1.2164098837086992 || m.Models[0].Error != "" {
		t.Errorf("settings ml %+v", sp.ML)
	}

	var as appSettings
	decode(t, d.do("GET", "/api/applications/csic-shop/settings", nil, session), &as)
	if m := as.ML; m == nil || m.Model != "lorica 6" || m.Threshold != 1.2164098837086992 || m.Default != "monitor" || m.Mode != "alert" ||
		m.Own == nil || *m.Own != 2.5 || len(m.Exceptions) != 1 || m.Exceptions[0].Name != "JSESSIONID" || len(m.Locations) != 11 {
		t.Errorf("application ml %+v", as.ML)
	}

	var mp modelPage
	w := d.do("GET", "/api/model?range=all", nil, session)
	decode(t, w, &mp)
	if w.Code != http.StatusOK || mp.Error != "" || mp.Model == nil || mp.Model.Engine != "ngram-logreg" || mp.Model.Results["validation"] == "" ||
		!strings.Contains(mp.Model.Data, "open-appsec") || len(mp.Model.Licences) < 5 || strings.Join(mp.Model.Rules, ",") != "deser,path" || mp.Try != nil {
		t.Errorf("model page %d: %+v", w.Code, mp.Model)
	}
	if len(mp.Applications) != 1 || mp.Applications[0] != (modelApp{Name: "csic-shop", Mode: "alert", Threshold: 2.5, Own: true, Exceptions: 1}) {
		t.Errorf("applications %+v", mp.Applications)
	}
	if mp.FoundBy.Both != 1 || mp.Scores == nil || mp.Scores.Scored != 196 {
		t.Errorf("model page counts %+v %+v", mp.FoundBy, mp.Scores)
	}
	if w := d.do("GET", "/api/model?range=week", nil, session); w.Code != http.StatusBadRequest {
		t.Errorf("a bad range: %d", w.Code)
	}
	if w := d.do("GET", "/model", nil, session); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `data-page="model"`) {
		t.Errorf("the Model page: %d", w.Code)
	}

	// Without a configuration, the page still counts the records.
	d.srv.control = newControl("", d.cfg.StateDir, d.clock.now)
	var none modelPage
	decode(t, d.do("GET", "/api/model?range=all", nil, session), &none)
	if none.Error == "" || none.Model != nil || none.Settings == nil || none.FoundBy.Both != 1 || none.Scores == nil {
		t.Errorf("without a configuration: %+v", none)
	}
}

// A mix may run the configuration's ML layer with a threshold of its own:
// its finding makes the request an alert of the mix (ML11).
func TestSandboxML(t *testing.T) {
	d, sessions := sandboxDashboard(t)
	session := sessions[RoleAnalyst]
	base := t.TempDir()
	for _, sub := range []string{"configs"} {
		if err := os.Mkdir(filepath.Join(base, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	repo, _ := filepath.Abs("../..")
	if err := os.Symlink(filepath.Join(repo, "coreruleset-4.30.0"), filepath.Join(base, "coreruleset-4.30.0")); err != nil {
		t.Fatal(err)
	}
	linkModels(t, base)
	raw, err := os.ReadFile(crsFirst)
	if err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(base, "configs", "crs-ml.json")
	if err := os.WriteFile(cfg, []byte(`{"ml": {"model": {"name": "lorica", "version": "6"}, "mode": "off"},`+strings.TrimPrefix(strings.TrimSpace(string(raw)), "{")), 0o644); err != nil {
		t.Fatal(err)
	}
	d.srv.test = newTestTester(t, crsFirst, cfg)

	m := newMix(t, d, session, map[string]string{"name": "ml", "config": "crs-ml.json"})
	// No rule: what the mix finds is the ML layer's.
	m.Rules = []int{}
	m.Requests = []sandboxRequest{{Name: "union", Text: unionText}, {Name: "plain", Text: plainText}}
	m = saveMix(t, d, session, m)
	var cat sandboxCatalogue
	decode(t, d.do("GET", "/api/sandbox/"+m.ID+"/catalogue", nil, session), &cat)
	if cat.MLModel != "lorica 6" || cat.MLThreshold != 1.2164098837086992 {
		t.Errorf("catalogue ml %q %v", cat.MLModel, cat.MLThreshold)
	}

	// Without ML, the mix finds nothing; the IDS's side has the layer in
	// "off", so no ML result.
	a := runSandbox(t, d, session, m.ID)
	if a.Rows[0].Mix.Alert || a.Rows[0].Mix.ML != nil || a.Rows[0].IDS.ML != nil {
		t.Errorf("without ML: mix %+v, IDS %+v", a.Rows[0].Mix, a.Rows[0].IDS)
	}
	m.ML = true
	m = saveMix(t, d, session, m)
	a = runSandbox(t, d, session, m.ID)
	union, plain := a.Rows[0].Mix, a.Rows[1].Mix
	if union.ML == nil || !union.MLFound || !union.Alert || union.MLThreshold != 1.2164098837086992 || plain.ML == nil || plain.MLFound || plain.Alert {
		t.Fatalf("with ML: union %+v, plain %+v", union, plain)
	}
	// A threshold above the union's score: no longer found.
	high := *union.ML + 1
	m.MLThreshold = &high
	m = saveMix(t, d, session, m)
	if a = runSandbox(t, d, session, m.ID); a.Rows[0].Mix.MLFound || a.Rows[0].Mix.Alert || a.Rows[0].Mix.MLThreshold != high {
		t.Errorf("with a threshold of %v: %+v", high, a.Rows[0].Mix)
	}
	bad := 5000.0
	m.MLThreshold = &bad
	if w := d.sendJSON("PUT", "/api/sandbox/"+m.ID, m, session); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "the ML threshold is a number of -1000 to 1000") {
		t.Errorf("a threshold of 5000: %d %s", w.Code, w.Body)
	}

	// A configuration without an ML layer: the mix says so.
	m2 := newMix(t, d, session, map[string]string{"name": "no ml", "config": filepath.Base(crsFirst)})
	m2.ML = true
	m2.Requests = []sandboxRequest{{Name: "union", Text: unionText}}
	m2 = saveMix(t, d, session, m2)
	if a := runSandbox(t, d, session, m2.ID); a.Rows[0].Mix.ML != nil || !strings.Contains(strings.Join(a.Notes, "\n"), "has no ML layer") {
		t.Errorf("without a layer: %+v, notes %q", a.Rows[0].Mix, a.Notes)
	}
}
