package dashboard

import (
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/EfeSipahi/ids-system/internal/profile"
	"github.com/EfeSipahi/ids-system/internal/record"
	"github.com/EfeSipahi/ids-system/internal/result"
)

// responseRecord is a record whose response leaked an SQL error: CRS's
// rule 951120 on the response's side, an outbound score of 5 against 4
// (docs/engine/development-plan-response-rules.md, B6, B7).
func responseRecord(id string, when time.Time, inbound int, findings ...at) record.Request {
	r := requestRecord(id, "run1", when, "203.0.113.9", inbound, findings...)
	r.Findings = append(r.Findings,
		record.Finding{RuleID: 951120, Severity: "CRITICAL", Location: "RESPONSE_BODY", Side: result.SideResponse, Matched: "ORA-00933", Message: "Oracle", Action: "pass"},
		record.Finding{RuleID: 959100, Location: "TX:BLOCKING_OUTBOUND_ANOMALY_SCORE", Side: result.SideResponse, Message: "Outbound score", Action: "deny"})
	r.Outbound = &result.Score{Total: 5, Threshold: 4, Exceeded: true}
	r.Response = &record.Response{Status: 500, Analysis: "inspected"}
	r.Alert = true
	return r
}

// B10: the alerts list says which records a response rule found
// something in, with the outbound score, and filters by the side.
func TestResponsesInTheList(t *testing.T) {
	s, dir := newTestStore(t)
	appendLines(t, filepath.Join(dir, record.CurrentFile),
		startRecord("run1", t0.Add(-time.Hour), "sha256:one"),
		requestRecord("req", "run1", t0.Add(-30*time.Minute), "203.0.113.1", 5, at{942100, "ARGS:id"}),
		responseRecord("resp", t0.Add(-20*time.Minute), 0),
		responseRecord("both", t0.Add(-10*time.Minute), 5, at{942100, "ARGS:id"}),
	)
	refresh(t, s)
	for query, want := range map[string][]string{
		"kind=all":                {"both", "resp", "req"},
		"kind=all&side=response":  {"both", "resp"},
		"kind=all&side=request":   {"both", "req"},
		"group=SQL error leakage": {"both", "resp"},
	} {
		if got := listIDs(t, s, query); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", query, got, want)
		}
	}
	q := map[string][]string{"kind": {"all"}}
	f, _ := parseFilter(q, t0)
	for _, r := range s.list(f).Rows {
		if r.Response != (r.ID != "req") || r.Response && r.Outbound != 5 || !r.Alert {
			t.Errorf("row %s: response %v, outbound %d, alert %v", r.ID, r.Response, r.Outbound, r.Alert)
		}
		if r.ID == "resp" && !slices.Contains(r.Groups, "SQL error leakage") {
			t.Errorf("row resp: groups %v", r.Groups)
		}
	}
	if _, err := parseFilter(map[string][]string{"side": {"both"}}, t0); err == nil {
		t.Error("side=both was taken")
	}
}

// The preview works out a response rule's change on the outbound score:
// switching 951120 off for the shop takes away the alert it made.
func TestPreviewOfAResponseRule(t *testing.T) {
	dir := t.TempDir()
	shopRecords(t, dir)
	// A newer run, whose start record lists the response rules too, as
	// a real run's does: the preview finds a finding's rule there.
	st := startRecord("run2", t0.Add(-8*time.Minute), "sha256:shop")
	st.Applications = []result.AppStartup{{Name: "csic-shop", Hosts: []string{"localhost:8080"}, Profile: "csic-shop.json", Mode: profile.ModeMonitor, ParanoiaLevel: 2, Exceptions: []profile.ExceptionStatus{}}}
	st.Rules = append(st.Rules,
		record.Rule{ID: 951120, File: "RESPONSE-951-DATA-LEAKAGES-SQL.conf", Line: 50, Phase: 4, ParanoiaLevel: 1, Active: true},
		record.Rule{ID: 959100, File: "RESPONSE-959-BLOCKING-EVALUATION.conf", Line: 60, Phase: 4, Active: true})
	r5 := responseRecord("r5", t0.Add(-5*time.Minute), 0)
	r5.Run = "run2"
	r5.Application = &result.Application{Name: "csic-shop", ParanoiaLevel: 2}
	r5.Profile = &record.Profile{BodyChecked: true}
	appendLines(t, filepath.Join(dir, record.CurrentFile), st, r5)
	d := newDashboard(t, dir)
	// The shop's policy of format 1, whose rule set by version has the
	// response files; idsCopy's file of format 0 lists the request files
	// only.
	path := idsCopy(t)
	data, err := os.ReadFile("../../configs/csic-shop.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	d.srv.cfg.IDSConfig = path
	d.srv.control = newControl(path, d.cfg.StateDir, d.clock.now)
	admin := d.login(t, "admin", d.password)
	ch := pendingChange{Kind: kindRuleOff, Rule: 951120, Reason: "the error page of the shop"}
	if w := d.postJSON("/api/changes", changeRequest{Action: "add", Object: "app:csic-shop", Change: &ch}, admin); w.Code != 200 {
		t.Fatalf("add: %d %s", w.Code, w.Body)
	}
	var p preview
	decode(t, d.do("GET", "/api/changes/preview?object=app:csic-shop", nil, admin), &p)
	if p.Error != "" || p.AlertsRemoved != 1 || len(p.Examples) != 1 || p.Examples[0].ID != "r5" {
		t.Errorf("preview: %+v", p)
	}
}

// B10: the Test tab takes a response after the request; the answer has
// the response's findings and score.
func TestTestAPIWithResponse(t *testing.T) {
	d := newDashboard(t, t.TempDir())
	d.srv.test = newTestTester(t, crsFirst)
	session := d.login(t, "admin", d.password)
	post := func(query, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "https://127.0.0.1/api/test?"+query, strings.NewReader(body))
		r.Header.Set("Content-Type", "text/plain; charset=utf-8")
		r.AddCookie(session)
		w := httptest.NewRecorder()
		d.h.ServeHTTP(w, r)
		return w
	}
	request := "GET /item?id=1 HTTP/1.1\nHost: shop.example.com\n"
	response := "HTTP/1.1 500 Internal Server Error\nContent-Type: text/html\n\n<p>java.sql.SQLException: ORA-00933: SQL command not properly ended</p>"
	w := post(fmt.Sprintf("config=0&response=%d", len(response)), request+response)
	var a testAnswer
	decode(t, w, &a)
	if w.Code != 200 || a.Result.Outbound == nil || !a.Result.Outbound.Exceeded || a.Result.Response == nil || a.Result.Response.Status != 500 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	found := false
	for _, f := range a.Result.Findings {
		if f.RuleID == 951120 {
			found = f.Side == result.SideResponse && f.Value != nil && strings.Contains(*f.Value, "ORA-00933")
		}
	}
	if !found {
		t.Errorf("no response finding of 951120: %s", w.Body)
	}
	// The request alone has no response and no outbound score.
	var plain testAnswer
	decode(t, post("config=0", request), &plain)
	if plain.Result.Outbound != nil || plain.Result.Response != nil {
		t.Errorf("without a response: %+v", plain.Result)
	}
	for query, body := range map[string]string{
		fmt.Sprintf("response=%d", len(request)+len(response)+1): request + response,
		"response=x": request,
		fmt.Sprintf("response=%d", len("HTTP/1.1 xx")): request + "HTTP/1.1 xx",
	} {
		if w := post(query, body); w.Code != 400 {
			t.Errorf("%s: %d %s", query, w.Code, w.Body)
		}
	}
}
