package dashboard

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/EfeSipahi/ids-system/internal/record"
)

// analyseForm posts the form of an analysis.
func (d *testDashboard) analyseForm(t *testing.T, session *http.Cookie, fields map[string][]string, files map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	return d.analyseWith(t, func(r *http.Request) { r.AddCookie(session) }, fields, files)
}

// analyseWith posts the form of an analysis with the credentials auth
// gives the request: a session, or an access token.
func (d *testDashboard) analyseWith(t *testing.T, auth func(*http.Request), fields map[string][]string, files map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for k, vs := range fields {
		for _, v := range vs {
			mw.WriteField(k, v)
		}
	}
	for name, content := range files {
		fw, _ := mw.CreateFormFile("files", name)
		fw.Write([]byte(content))
	}
	mw.Close()
	r := httptest.NewRequest("POST", "https://127.0.0.1/api/analyse", &body)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	auth(r)
	w := httptest.NewRecorder()
	d.h.ServeHTTP(w, r)
	return w
}

// waitJob waits for the analysis to end and returns it.
func (d *testDashboard) waitJob(t *testing.T, session *http.Cookie) *job {
	t.Helper()
	for end := time.Now().Add(60 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		var p analysePage
		decode(t, d.do("GET", "/api/analyse", nil, session), &p)
		if p.Job != nil && !p.Job.Running {
			return p.Job
		}
	}
	t.Fatal("the analysis does not end")
	return nil
}

// W14: every CRS test, analysed from the dashboard with the first
// configuration at level 1, gives ids-offline's numbers: 2,998 of 5,174
// flagged, the 2,916 of the 5,072 request tests as before and 82 of the
// 102 response tests (docs/engine/development-plan-response-rules.md).
func TestAnalyseGivesIDSOfflinesNumbers(t *testing.T) {
	d := newDashboard(t, "")
	d.srv.test = newTestTester(t, crsFirst)
	d.srv.cfg.TestConfigs = []string{crsFirst}
	session := d.login(t, "admin", d.password)
	w := d.analyseForm(t, session, map[string][]string{"config": {"0"}, "level": {"1"}, "folder": {"*"}}, nil)
	if w.Code != http.StatusAccepted {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	// One analysis at a time.
	if w := d.analyseForm(t, session, map[string][]string{"config": {"0"}, "folder": {"920100"}}, nil); w.Code != http.StatusConflict && w.Code != http.StatusAccepted {
		t.Errorf("a second analysis: %d", w.Code)
	}
	j := d.waitJob(t, session)
	if j.Error != "" || j.Requests != 5174 {
		t.Fatalf("job: %s, %d requests", j.Error, j.Requests)
	}
	flagged := 0
	for _, g := range j.Summary {
		flagged += g.Flagged
	}
	if flagged != 2998 || len(j.Summary) != 324 || len(j.Rows) != maxAnalyseRows {
		t.Errorf("%d flagged of %d, %d files, %d rows", flagged, j.Requests, len(j.Summary), len(j.Rows))
	}
	if entries, _ := os.ReadDir(d.cfg.RecordsDir); len(entries) != 0 {
		t.Errorf("records were written without asking: %v", entries)
	}
}

// X13: Analyse files runs a mix's rules, at every level, for every
// request; its expectations count as for the IDS; nothing is written.
func TestAnalyseWithAMix(t *testing.T) {
	d := newDashboard(t, "")
	d.srv.test = newTestTester(t, crsFirst)
	d.srv.cfg.TestConfigs = []string{crsFirst}
	session := d.login(t, "admin", d.password)
	only := newMix(t, d, session, map[string]string{"name": "only 942100", "from": "empty"})
	only.Rules = []int{942100}
	only = saveMix(t, d, session, only)
	empty := newMix(t, d, session, map[string]string{"name": "nothing", "from": "empty"})

	var p analysePage
	decode(t, d.do("GET", "/api/analyse", nil, session), &p)
	if len(p.Mixes) != 2 || p.Mixes[0].Name != "only 942100" || p.Mixes[0].Rules != 1 || p.Mixes[0].Config != filepath.Base(crsFirst) {
		t.Errorf("the mixes: %+v", p.Mixes)
	}
	analyse := func(mix string) *job {
		t.Helper()
		w := d.analyseForm(t, session, map[string][]string{"config": {"0"}, "mix": {mix}, "folder": {"942100", "941100"}}, nil)
		if w.Code != http.StatusAccepted {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		return d.waitJob(t, session)
	}
	j := analyse(only.ID)
	if j.Error != "" || j.Mix != "only 942100" || j.MixRules != 1 || j.Config != filepath.Base(crsFirst) || j.Requests == 0 || j.Profiled {
		t.Fatalf("the job: %+v", j)
	}
	if !slices.ContainsFunc(j.Notes, func(n string) bool { return strings.Contains(n, "the expectations count as for the IDS") }) {
		t.Errorf("the notes: %q", j.Notes)
	}
	flagged, status := map[string]int{}, map[string]string{}
	for _, g := range j.Summary {
		flagged[g.Source], status[g.Source] = g.Flagged, g.RuleStatus
	}
	if flagged["942100"] == 0 || flagged["941100"] != 0 || status["942100"] != "active" || status["941100"] != "not in the mix" {
		t.Errorf("by file: flagged %v, rule %v", flagged, status)
	}
	for _, r := range j.Rows {
		for _, id := range r.Rules {
			if id >= 911000 && id < 949000 && id != 942100 {
				t.Fatalf("request %d matched %d, outside the mix", r.Index, id)
			}
		}
		if r.Application != "" {
			t.Errorf("request %d has an application: %s", r.Index, r.Application)
		}
	}
	if j := analyse(empty.ID); j.Error != "" || j.Alerts != 0 || j.Unmet == 0 {
		t.Errorf("an empty mix: %d alerts, %d unmet, %s", j.Alerts, j.Unmet, j.Error)
	}

	for name, tc := range map[string]struct {
		fields map[string][]string
		code   int
	}{
		"a level":       {map[string][]string{"config": {"0"}, "mix": {only.ID}, "level": {"2"}, "folder": {"942100"}}, http.StatusBadRequest},
		"records":       {map[string][]string{"config": {"0"}, "mix": {only.ID}, "write": {"records"}, "folder": {"942100"}}, http.StatusBadRequest},
		"no such mix":   {map[string][]string{"config": {"0"}, "mix": {"nope"}, "folder": {"942100"}}, http.StatusNotFound},
		"another's mix": {map[string][]string{"config": {"0"}, "mix": {only.ID}, "folder": {"942100"}}, http.StatusNotFound},
	} {
		s := session
		if name == "another's mix" {
			password, err := AddUser(d.cfg.StateDir, "ana", RoleAnalyst)
			if err != nil {
				t.Fatal(err)
			}
			s = d.login(t, "ana", password)
		}
		if w := d.analyseForm(t, s, tc.fields, nil); w.Code != tc.code {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	if entries, _ := os.ReadDir(d.cfg.RecordsDir); len(entries) != 0 {
		t.Errorf("records were written: %v", entries)
	}
}

// Uploaded files, an analyst, and records written by an admin only, and
// only while no other program writes the records folder.
func TestAnalyseUploadsAndRecords(t *testing.T) {
	d, sessions, _ := controlDashboard(t)
	d.srv.test = newTestTester(t, crsFirst)
	d.srv.cfg.TestConfigs = []string{crsFirst}
	file := `[{"name": "sqli", "method": "GET", "uri": "/?id=1%27%20union%20select%201,2--", "headers": [["Host", "localhost:8080"]]},
		{"name": "plain", "method": "GET", "uri": "/tienda1/index.jsp", "headers": [["Host", "localhost:8080"]], "time": "2026-11-20T10:00:00Z"}]`
	analyst := sessions[RoleAnalyst]
	if w := d.analyseForm(t, analyst, map[string][]string{"config": {"0"}, "write": {"records"}}, map[string]string{"mine.json": file}); w.Code != http.StatusForbidden {
		t.Errorf("analyst writes records: %d %s", w.Code, w.Body)
	}
	if w := d.analyseForm(t, analyst, map[string][]string{"config": {"0"}}, map[string]string{"mine.json": file}); w.Code != http.StatusAccepted {
		t.Fatalf("analyst: %d %s", w.Code, w.Body)
	}
	j := d.waitJob(t, analyst)
	if j.Error != "" || j.Requests != 2 || j.Alerts != 1 || j.Files[0] != "mine" || j.Rows[0].Application != "csic-shop" || !j.Profiled {
		t.Fatalf("job: %+v", j)
	}
	if w := d.analyseForm(t, analyst, map[string][]string{"config": {"0"}, "write": {"replay"}}, map[string]string{"mine.json": file}); w.Code != http.StatusForbidden {
		t.Errorf("analyst replays: %d", w.Code)
	}
	admin := sessions[RoleAdmin]
	if w := d.analyseForm(t, admin, map[string][]string{"config": {"0"}, "write": {"replay"}}, map[string]string{"mine.json": file}); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "has no time") {
		t.Errorf("replay without times: %d %s", w.Code, w.Body)
	}
	// While another program writes the records folder, nothing is
	// written and the error says why.
	lock, err := record.Open(record.Config{Dir: d.cfg.RecordsDir}, record.Engine{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	d.analyseForm(t, admin, map[string][]string{"config": {"0"}, "write": {"records"}}, map[string]string{"mine.json": file})
	if j := d.waitJob(t, admin); !strings.Contains(j.Error, "ids-live writes the records folder") {
		t.Errorf("locked: %+v", j.Error)
	}
	lock.Close()
	before, _ := os.ReadFile(filepath.Join(d.cfg.RecordsDir, record.CurrentFile))
	d.analyseForm(t, admin, map[string][]string{"config": {"0"}, "write": {"records"}}, map[string]string{"mine.json": file})
	j = d.waitJob(t, admin)
	after, _ := os.ReadFile(filepath.Join(d.cfg.RecordsDir, record.CurrentFile))
	if j.Error != "" || j.RecordRun == "" || j.Written != 2 || !bytes.Contains(after[len(before):], []byte(j.RecordRun)) {
		t.Errorf("records: %+v", j)
	}

	// The pending changes tried on these requests (W8): the rule that
	// found the injection, off for the shop, takes its alert away.
	ch := pendingChange{Kind: kindRuleOff, Rule: 942100, Reason: "x"}
	for _, id := range j.Rows[0].Rules {
		if id >= 942000 && id < 943000 && id != 942100 {
			ch.Rule = id
		}
	}
	if w := d.postJSON("/api/changes", changeRequest{Action: "add", Object: "app:csic-shop", Change: &ch}, admin); w.Code != 200 {
		t.Fatalf("add: %d %s", w.Code, w.Body)
	}
	var tr tryResult
	w := d.postJSON("/api/analyse/try", map[string]string{"object": "app:csic-shop"}, admin)
	decode(t, w, &tr)
	if w.Code != 200 || tr.Requests != 2 || tr.AlertsBefore != 1 {
		t.Errorf("try: %d %s", w.Code, w.Body)
	}
	// The Profile tab counts the requests of the analysis.
	var p profilePage
	decode(t, d.do("GET", "/api/applications/csic-shop/profile", nil, admin), &p)
	if len(p.Files) != 1 || p.Files[0] != "mine" {
		t.Errorf("profile tab files: %+v", p.Files)
	}

	// N8 of docs/engine/development-plan-own-rules.md: a pending own rule, tried
	// on these requests, finds what it is written for.
	own := ownForm{Msg: "The shop's pages", Severity: "CRITICAL", Applications: []string{"csic-shop"},
		Conditions: []ownCondition{{Place: "REQUEST_FILENAME", Test: "beginsWith", Value: "/tienda1/"}}}
	if w := d.postJSON("/api/changes", changeRequest{Action: "add", Object: objectGlobal, Change: &pendingChange{Kind: kindOwnRuleAdd, Own: &own}}, admin); w.Code != 200 {
		t.Fatalf("own rule: %d %s", w.Code, w.Body)
	}
	tr = tryResult{}
	w = d.postJSON("/api/analyse/try", map[string]string{"object": objectGlobal}, admin)
	decode(t, w, &tr)
	if w.Code != 200 || tr.Added != 1 || tr.AlertsAfter != 2 || len(tr.Examples) != 1 || tr.Examples[0].Name != "plain" || !slices.Contains(tr.Examples[0].Rules, 1000) {
		t.Errorf("own rule tried: %d %s", w.Code, w.Body)
	}
}

// TestAnalyseTokens (MA6 of docs/mcp/development-plan-mcp-2.md): an
// analyst's token analyses request files, marked as the assistant's; it
// never writes records, an admin's token neither; it starts only while no
// analysis runs, at most 6 an hour; it stops only its owner's tokens'
// analyses; the try is heavy. The own rule draft takes the form only.
func TestAnalyseTokens(t *testing.T) {
	d, _, _ := controlDashboard(t)
	d.srv.test = newTestTester(t, crsFirst)
	d.srv.cfg.TestConfigs = []string{crsFirst}
	d.nowClock()
	password, err := AddUser(d.cfg.StateDir, "bo", RoleAnalyst)
	if err != nil {
		t.Fatal(err)
	}
	bo := d.login(t, "bo", password)
	admin := d.login(t, "admin", d.password)
	secret, _ := d.token(t, "bo", "claude", RoleAnalyst)
	adminSecret, _ := d.token(t, "admin", "claude-admin", RoleAdmin)
	bearer := func(s string) func(*http.Request) {
		return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+s) }
	}
	file := `[{"name": "sqli", "method": "GET", "uri": "/?id=1%27%20union%20select%201,2--", "headers": [["Host", "localhost:8080"]]},
		{"name": "plain", "method": "GET", "uri": "/tienda1/index.jsp", "headers": [["Host", "localhost:8080"]]}]`
	form := map[string][]string{"config": {"0"}}
	files := map[string]string{"assistant.json": file}

	var p analysePage
	decode(t, d.bearerDo("GET", "/api/analyse", adminSecret, nil, nil), &p)
	if p.Write {
		t.Error("an admin's token is offered writing records")
	}
	for _, write := range []string{"records", "replay"} {
		if w := d.analyseWith(t, bearer(adminSecret), map[string][]string{"config": {"0"}, "write": {write}}, files); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "never writes records") {
			t.Errorf("an admin's token writes %s: %d %s", write, w.Code, w.Body)
		}
	}
	if w := d.analyseWith(t, bearer(secret), form, files); w.Code != http.StatusAccepted {
		t.Fatalf("start: %d %s", w.Code, w.Body)
	}
	j := d.waitJob(t, bo)
	if j.Error != "" || j.User != "bo" || j.Via != "claude" || j.Requests != 2 || j.Alerts != 1 {
		t.Fatalf("job: %+v", j)
	}

	// A person's analysis runs: the token waits, and can't stop it.
	d.srv.analyse.mu.Lock()
	d.srv.analyse.job = &job{ID: "x", User: "admin", Running: true, Started: d.clock.now(), Total: 10, cancel: func() {}}
	d.srv.analyse.mu.Unlock()
	if w := d.analyseWith(t, bearer(secret), form, files); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "started by admin") {
		t.Errorf("while a person's runs: %d %s", w.Code, w.Body)
	}
	if w := d.bearerDo("POST", "/api/analyse/stop", secret, map[string]string{}, nil); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "started by admin") {
		t.Errorf("stop a person's: %d %s", w.Code, w.Body)
	}
	// Another user's assistant's neither; bo's own assistant's, yes.
	d.srv.analyse.mu.Lock()
	d.srv.analyse.job.Via = "claude-admin"
	d.srv.analyse.mu.Unlock()
	if w := d.bearerDo("POST", "/api/analyse/stop", secret, map[string]string{}, nil); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "with the access token claude-admin") {
		t.Errorf("stop another user's assistant's: %d %s", w.Code, w.Body)
	}
	d.srv.analyse.mu.Lock()
	d.srv.analyse.job.User = "bo"
	d.srv.analyse.mu.Unlock()
	if w := d.bearerDo("POST", "/api/analyse/stop", secret, map[string]string{}, nil); w.Code != 200 {
		t.Errorf("stop bo's assistant's: %d %s", w.Code, w.Body)
	}
	d.srv.analyse.mu.Lock()
	d.srv.analyse.job.Running = false
	d.srv.analyse.mu.Unlock()

	// Refused starts cost nothing: 5 more, then the limit of 6 an hour.
	if w := d.analyseWith(t, bearer(secret), map[string][]string{"config": {"9"}}, files); w.Code != http.StatusBadRequest {
		t.Errorf("a configuration that doesn't exist: %d", w.Code)
	}
	for i := range 5 {
		if w := d.analyseWith(t, bearer(secret), form, files); w.Code != http.StatusAccepted {
			t.Fatalf("start %d: %d %s", i+2, w.Code, w.Body)
		}
		d.waitJob(t, bo)
	}
	if w := d.analyseWith(t, bearer(secret), form, files); w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), "6 analyses an hour") {
		t.Errorf("the 7th: %d %s", w.Code, w.Body)
	}
	// A person's starts are not limited.
	if w := d.analyseForm(t, bo, form, files); w.Code != http.StatusAccepted {
		t.Errorf("bo: %d %s", w.Code, w.Body)
	}
	if j := d.waitJob(t, bo); j.Via != "" {
		t.Errorf("bo's job: %+v", j)
	}

	// The try, with a change for the shop.
	ch := pendingChange{Kind: kindRuleOff, Rule: 942100, Reason: "x"}
	if w := d.postJSON("/api/changes", changeRequest{Action: "add", Object: "app:csic-shop", Change: &ch}, admin); w.Code != 200 {
		t.Fatalf("add: %d %s", w.Code, w.Body)
	}
	var tr tryResult
	w := d.bearerDo("POST", "/api/analyse/try", secret, map[string]string{"object": "app:csic-shop"}, nil)
	decode(t, w, &tr)
	if w.Code != 200 || tr.Requests != 2 {
		t.Errorf("try: %d %s", w.Code, w.Body)
	}

	// The own rule draft: the form, never text, an admin's token too.
	own := &ownForm{Msg: "the admin page", Severity: "CRITICAL", Conditions: []ownCondition{{Place: "REQUEST_FILENAME", Test: "contains", Value: "/admin"}}}
	var a map[string]any
	w = d.bearerDo("POST", "/api/own-rules/draft", secret, ownDraft{Own: own}, nil)
	decode(t, w, &a)
	if w.Code != 200 || a["error"] != nil || a["text"] == "" {
		t.Errorf("draft by form: %d %s", w.Code, w.Body)
	}
	text := `SecRule REQUEST_FILENAME "@contains /admin" "id:99990,phase:1,block,msg:'x',severity:'CRITICAL',setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}'"`
	for _, s := range []string{secret, adminSecret} {
		if w := d.bearerDo("POST", "/api/own-rules/draft", s, ownDraft{Text: text}, nil); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "with the form") {
			t.Errorf("draft as text: %d %s", w.Code, w.Body)
		}
	}
}
