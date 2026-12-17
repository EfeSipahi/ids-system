package mcpserver

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// withML gives the dashboard's configuration the ML layer: the model
// lorica 6 for every application in monitor, in alert for the shop, from
// the repository's models folder.
func (d *realDashboard) withML(t *testing.T) {
	t.Helper()
	base := filepath.Dir(filepath.Dir(d.config))
	repo, _ := filepath.Abs("../..")
	if err := os.Symlink(filepath.Join(repo, "models"), filepath.Join(base, "models")); err != nil {
		t.Fatal(err)
	}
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
	prepend(d.config, `"ml": {"model": {"name": "lorica", "version": "6"}, "mode": "monitor"}`)
	prepend(filepath.Join(base, "profiles", "csic-shop.json"), `"ml": {"mode": "alert"}`)
}

// The ML layer in the tools (section 6.5 of docs/ml/build-plan-ml-layer.md):
// a record's ML section, the found_by filter, the kinds of change by role,
// and a test.
func TestMLTools(t *testing.T) {
	d := newRealDashboard(t)
	d.withML(t)
	_, ana := d.client(t, d.token(t, "ana", "ml-analyst", RoleAnalyst, false))
	_, admin := d.client(t, d.token(t, "admin", "ml-admin", RoleAdmin, false))

	// get_alert: the section, with the request's texts under from_request
	got, isErr := call(t, ana, "get_alert", map[string]any{"id": "r1"})
	var a Alert
	json.Unmarshal([]byte(got), &a)
	m := a.ML
	if isErr || m == nil || m.Model != "lorica 6" || m.Mode != "monitor" || m.Score == nil || *m.Score != 10.8108 || !m.Exceeded || m.Location != "query" ||
		m.FromRequest == nil || m.FromRequest.FieldName != "note" || len(m.FromRequest.Pieces) != 2 || m.FromRequest.Pieces[0] != (MLPiece{" instructions", 1.5}) ||
		!strings.HasPrefix(m.FromRequest.Excerpt, "ignore earlier") || m.Try == nil || m.Try.Model != "lorica 7" || m.Try.Location != "query" ||
		!slices.Equal(a.FoundBy, []string{"rule", "ml"}) || !slices.Equal(a.Reasons, []string{"rule"}) {
		t.Errorf("get_alert r1: %s", got)
	}

	// get_application: the application's ML settings, as written now
	got, isErr = call(t, ana, "get_application", map[string]any{"name": "csic-shop", "range": "all"})
	var app ApplicationDetail
	json.Unmarshal([]byte(got), &app)
	if am := app.ML; isErr || am == nil || am.Model != "lorica 6" || am.Mode != "alert" || !am.OwnMode || am.Threshold != 1.2164098837086992 || am.OwnThreshold ||
		len(am.Exceptions) != 0 || !slices.Contains(am.Locations, "query") {
		t.Errorf("get_application: %s", got)
	}

	// list_alerts: found_by, and the score in the rows
	for _, tc := range []struct {
		by   string
		want []string
	}{
		{"both", []string{"r1"}},
		{"rules", []string{"r5", "r3", "r2"}},
		{"ml", nil},
	} {
		got, isErr := call(t, ana, "list_alerts", map[string]any{"range": "all", "found_by": tc.by})
		var l AlertList
		json.Unmarshal([]byte(got), &l)
		var ids []string
		for _, r := range l.Rows {
			ids = append(ids, r.ID)
		}
		if isErr || !slices.Equal(ids, tc.want) {
			t.Errorf("found_by %s: %s", tc.by, got)
		}
		if tc.by == "both" && (l.Rows[0].MLScore == nil || *l.Rows[0].MLScore != 10.8108 || !slices.Equal(l.Rows[0].FoundBy, []string{"rule", "ml"})) {
			t.Errorf("r1's row: %s", got)
		}
	}
	if got, isErr := call(t, ana, "list_alerts", map[string]any{"found_by": "model"}); !isErr || !strings.Contains(got, "not one of rules, ml, both") {
		t.Errorf("found_by model: %v %s", isErr, got)
	}

	// preview_change: the threshold, broad, with its counts by period; an
	// exception of one field on a path, narrow
	got, isErr = call(t, ana, "preview_change", map[string]any{"app": "csic-shop", "kind": "ml_threshold", "ml_threshold": 3})
	var p Preview
	json.Unmarshal([]byte(got), &p)
	if isErr || !p.Broad || p.MLThreshold == nil || p.MLThreshold.From != 1.2164098837086992 || p.MLThreshold.To != 3 || len(p.MLThreshold.Periods) != 3 ||
		!strings.HasPrefix(p.Advice, "An ML threshold is for the whole application") {
		t.Errorf("ml_threshold: %s", got)
	}
	golden(t, "change/preview-ml-threshold.json", stable(got))
	got, isErr = call(t, ana, "preview_change", map[string]any{"app": "csic-shop", "kind": "ml_exception", "location": "query", "field_name": "note", "paths": []string{"/item"}})
	p = Preview{}
	json.Unmarshal([]byte(got), &p)
	if isErr || p.Broad || !strings.Contains(p.What, "note") || p.MLThreshold != nil {
		t.Errorf("ml_exception: %s", got)
	}

	// propose_change: an analyst proposes the threshold and exceptions; the
	// mode, the model and the default mode are an admin's
	propose := func(cs any, args map[string]any) (Proposed, string, bool) {
		t.Helper()
		c := ana
		if cs == "admin" {
			c = admin
		}
		got, isErr := call(t, c, "propose_change", args)
		var p Proposed
		json.Unmarshal([]byte(got), &p)
		return p, got, isErr
	}
	threshold := map[string]any{"app": "csic-shop", "kind": "ml_threshold", "ml_threshold": 2.5, "reason": "searches for menu words score near 2", "from": "r1"}
	if _, got, isErr := propose("ana", threshold); !isErr || !strings.Contains(got, "broad") {
		t.Errorf("threshold without broad: %v %s", isErr, got)
	}
	threshold["broad"] = true
	if p, got, isErr := propose("ana", threshold); isErr || !p.Proposal || !p.Broad || !strings.Contains(p.What, "2.5") {
		t.Errorf("threshold: %s", got)
	}
	exception := map[string]any{"app": "csic-shop", "kind": "ml_exception", "location": "query", "field_name": "note", "paths": []string{"/item"}, "reason": "free text of the customers"}
	if p, got, isErr := propose("ana", exception); isErr || !p.Proposal || p.Broad {
		t.Errorf("exception: %s", got)
	}
	mode := map[string]any{"app": "csic-shop", "kind": "ml_mode", "mode": "monitor", "reason": "too many alerts", "broad": true}
	if _, got, isErr := propose("ana", mode); !isErr || !strings.Contains(got, "403") {
		t.Errorf("analyst's ml_mode: %v %s", isErr, got)
	}
	if p, got, isErr := propose("admin", mode); isErr || !p.Proposal || !p.Broad {
		t.Errorf("admin's ml_mode: %s", got)
	}
	if p, got, isErr := propose("admin", map[string]any{"app": "global", "kind": "ml_default_mode", "mode": "alert", "reason": "a week in monitor was quiet", "broad": true}); isErr || !p.Proposal {
		t.Errorf("ml_default_mode: %s", got)
	}
	if p, got, isErr := propose("admin", map[string]any{"app": "global", "kind": "ml_model", "reason": "the layer is not needed", "broad": true}); isErr || !p.Proposal {
		t.Errorf("ml_model off: %s", got)
	}
	for _, tc := range []struct {
		args map[string]any
		want string
	}{
		{map[string]any{"app": "csic-shop", "kind": "ml_exception", "field_name": "note", "reason": "x"}, "takes the field's location"},
		{map[string]any{"app": "csic-shop", "kind": "ml_threshold", "ml_threshold": 2, "rule": 942100, "reason": "x"}, "kind ml_threshold takes ml_threshold, not rule"},
		{map[string]any{"app": "csic-shop", "kind": "ml_threshold", "ml_threshold": 5000, "reason": "x", "broad": true}, "threshold"},
		{map[string]any{"app": "global", "kind": "ml_threshold", "ml_threshold": 2, "reason": "x"}, "for global give one of"},
		{map[string]any{"app": "csic-shop", "kind": "ml_model", "name": "lorica", "version": "6", "reason": "x"}, "for an application give one of"},
		{map[string]any{"app": "global", "kind": "ml_model", "name": "lorica", "version": "99", "reason": "x", "broad": true}, "lorica-99"},
	} {
		if _, got, isErr := propose("admin", tc.args); !isErr || !strings.Contains(got, tc.want) {
			t.Errorf("%v: %v %s", tc.args, isErr, got)
		}
	}

	// test_request: the shop's ML layer is in alert
	got, isErr = call(t, ana, "test_request", map[string]any{"request": "GET /item?id=1%27%20union%20select%20password%20from%20users-- HTTP/1.1\nHost: localhost:8080\nUser-Agent: curl/8.0\n\n"})
	var tr TestResult
	json.Unmarshal([]byte(got), &tr)
	if isErr || tr.ML == nil || !tr.ML.Exceeded || tr.ML.Mode != "alert" || tr.ML.Location != "query" || tr.ML.FromRequest == nil || tr.ML.FromRequest.FieldName != "id" ||
		!slices.Contains(tr.Reasons, "ml") || !slices.Contains(tr.FoundBy, "ml") {
		t.Errorf("test_request: %s", got)
	}
}

// runML and appML: the run's layer and an application's settings as the
// tools give them.
func TestMLMappers(t *testing.T) {
	if runML(nil) != nil || appML(nil) != nil {
		t.Error("nil gives a section")
	}
	r := runML(&dashRunML{Model: "lorica 6", Engine: "ngram-logreg", Threshold: 1.2, Mode: "monitor", Try: &struct {
		Model string `json:"model"`
	}{"lorica 7"}})
	if *r != (RunML{Model: "lorica 6", Engine: "ngram-logreg", Threshold: 1.2, Mode: "monitor", TryModel: "lorica 7"}) {
		t.Errorf("run %+v", r)
	}
	own := 2.5
	a := appML(&dashAppML{Model: "lorica 6", Threshold: 1.2, Default: "monitor", Own: &own})
	if a.Mode != "monitor" || a.OwnMode || a.Threshold != 2.5 || !a.OwnThreshold || a.Exceptions == nil || a.Locations == nil {
		t.Errorf("app %+v", a)
	}
}
