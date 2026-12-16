package dashboard

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/EfeSipahi/ids-system/internal/engine"
	"github.com/EfeSipahi/ids-system/internal/offline"
	"github.com/EfeSipahi/ids-system/internal/result"
)

func (d *testDashboard) sendJSON(method, path string, v any, session *http.Cookie) *httptest.ResponseRecorder {
	data, _ := json.Marshal(v)
	r := httptest.NewRequest(method, "https://127.0.0.1"+path, strings.NewReader(string(data)))
	r.Header.Set("Content-Type", "application/json")
	if session != nil {
		r.AddCookie(session)
	}
	w := httptest.NewRecorder()
	d.h.ServeHTTP(w, r)
	return w
}

// The requests of the sandbox's tests.
const (
	unionText    = "GET /?id=1%27%20union%20select%201,2-- HTTP/1.1\nHost: localhost:8080\nUser-Agent: curl/8.0\n"
	plainText    = "GET /index.html HTTP/1.1\nHost: localhost:8080\nUser-Agent: curl/8.0\nAccept: text/html\n"
	noAcceptText = "GET /index.html HTTP/1.1\nHost: localhost:8080\nUser-Agent: curl/8.0\n"
)

func sandboxDashboard(t *testing.T) (*testDashboard, map[string]*http.Cookie) {
	t.Helper()
	d := newDashboard(t, "")
	d.srv.test = newTestTester(t, crsFirst)
	sessions := map[string]*http.Cookie{RoleAdmin: d.login(t, "admin", d.password)}
	for _, role := range []string{RoleAnalyst, RoleViewer} {
		password, err := AddUser(d.cfg.StateDir, role, role)
		if err != nil {
			t.Fatal(err)
		}
		sessions[role] = d.login(t, role, password)
	}
	return d, sessions
}

func newMix(t *testing.T, d *testDashboard, session *http.Cookie, in map[string]string) sandboxMix {
	t.Helper()
	w := d.postJSON("/api/sandbox", in, session)
	var m sandboxMix
	decode(t, w, &m)
	if w.Code != 200 {
		t.Fatalf("new mix %v: %d %s", in, w.Code, w.Body)
	}
	return m
}

func saveMix(t *testing.T, d *testDashboard, session *http.Cookie, m sandboxMix) sandboxMix {
	t.Helper()
	w := d.sendJSON("PUT", "/api/sandbox/"+m.ID, m, session)
	var saved sandboxMix
	decode(t, w, &saved)
	if w.Code != 200 {
		t.Fatalf("save: %d %s", w.Code, w.Body)
	}
	return saved
}

func runSandbox(t *testing.T, d *testDashboard, session *http.Cookie, id string) sandboxRunAnswer {
	t.Helper()
	w := d.postJSON("/api/sandbox/"+id+"/run", struct{}{}, session)
	var a sandboxRunAnswer
	decode(t, w, &a)
	if w.Code != 200 {
		t.Fatalf("run: %d %s", w.Code, w.Body)
	}
	return a
}

// X3, X6, X7: a user's mixes start from the IDS's rules, empty or one
// attack file; rules are added and removed; only detection rules can be
// in a mix; nobody else sees them; and there are at most 20.
func TestSandboxMixes(t *testing.T) {
	d, sessions := sandboxDashboard(t)
	admin := sessions[RoleAdmin]

	var page sandboxPage
	page = sandboxPage{}
	decode(t, d.do("GET", "/api/sandbox", nil, admin), &page)
	if len(page.Mixes) != 0 || len(page.Configs) != 1 || page.Configs[0].Name != "crs-first-engine.json" || page.MaxMixes != maxMixes {
		t.Fatalf("an empty sandbox: %+v", page)
	}

	ids := newMix(t, d, admin, map[string]string{"name": " The IDS's rules "})
	// 160 request rules and 54 response rules of level 1 (B10 of
	// docs/engine/development-plan-response-rules.md).
	if ids.Name != "The IDS's rules" || ids.Config != "crs-first-engine.json" || len(ids.Rules) != 214 {
		t.Errorf("from the IDS's rules: %q %q, %d rules", ids.Name, ids.Config, len(ids.Rules))
	}
	sqli := newMix(t, d, admin, map[string]string{"name": "SQL injection", "from": "file:942"})
	levels := map[int]int{}
	var cat sandboxCatalogue
	decode(t, d.do("GET", "/api/sandbox/"+sqli.ID+"/catalogue", nil, admin), &cat)
	kinds := map[string]int{}
	for _, r := range cat.Rules {
		kinds[r.Kind]++
		if r.Kind == ruleMixable {
			levels[r.ID] = r.Level
		}
	}
	// 286 request rules and 59 response rules; the 4 rules of file 901
	// and 13 of file 980 are not loaded.
	if cat.Level != 1 || kinds[ruleMixable] != 345 || kinds[ruleAlways] == 0 || kinds[ruleNotLoaded] != 17 {
		t.Errorf("the catalogue: level %d, %v", cat.Level, kinds)
	}
	for _, id := range sqli.Rules {
		if id/1000 != 942 || levels[id] == 0 {
			t.Errorf("rule %d in a mix of file 942", id)
		}
	}
	if !slices.Contains(sqli.Rules, 942101) || len(sqli.Rules) < 40 {
		t.Errorf("file 942 at every level: %d rules", len(sqli.Rules))
	}

	empty := newMix(t, d, admin, map[string]string{"name": "Mine", "from": "empty"})
	add := func(body map[string]any) (int, string) {
		w := d.postJSON("/api/sandbox/"+empty.ID+"/rules", body, admin)
		return w.Code, w.Body.String()
	}
	if code, body := add(map[string]any{"add": []int{942100, 920300, 942100}}); code != 200 || !strings.Contains(body, `"added":2`) {
		t.Errorf("add: %d %s", code, body)
	}
	for _, rule := range []int{949110, 901100, 942011, 999999, 901320} {
		if code, body := add(map[string]any{"add": []int{rule}}); code != 400 || !strings.Contains(body, "not a detection rule") {
			t.Errorf("add %d: %d %s", rule, code, body)
		}
	}
	if code, body := add(map[string]any{"file": "999"}); code != 400 || !strings.Contains(body, "no detection rules of file") {
		t.Errorf("add a file the configuration doesn't have: %d %s", code, body)
	}
	if code, body := add(map[string]any{"file": "913", "remove": []int{920300}}); code != 200 {
		t.Errorf("add a file: %d %s", code, body)
	}
	var m sandboxMix
	decode(t, d.do("GET", "/api/sandbox/"+empty.ID, nil, admin), &m)
	if m.Rules[0] != 913100 || slices.Contains(m.Rules, 920300) || !slices.Contains(m.Rules, 942100) {
		t.Errorf("after adding file 913: %v", m.Rules)
	}

	copied := newMix(t, d, admin, map[string]string{"from": "copy:" + empty.ID})
	if copied.Name != "Mine (copy)" || !reflect.DeepEqual(copied.Rules, m.Rules) || copied.ID == empty.ID {
		t.Errorf("a copy: %+v", copied)
	}
	for _, in := range []map[string]string{
		{"name": ""}, {"name": "x", "from": "file:999"}, {"name": "x", "from": "somewhere"},
		{"name": "x", "config": "other.json"}, {"name": strings.Repeat("x", 81)}, {"name": "a\nb"},
	} {
		if w := d.postJSON("/api/sandbox", in, admin); w.Code != 400 {
			t.Errorf("new mix %v: %d %s", in, w.Code, w.Body)
		}
	}

	// The open mix is the last one made or changed, or the one chosen.
	page = sandboxPage{}
	decode(t, d.do("GET", "/api/sandbox", nil, admin), &page)
	if page.Open != copied.ID || len(page.Mixes) != 4 || page.Mixes[2].Rules != len(m.Rules) {
		t.Errorf("the list: %+v", page)
	}
	if w := d.postJSON("/api/sandbox/open", map[string]string{"id": sqli.ID}, admin); w.Code != 200 || !strings.Contains(w.Body.String(), sqli.ID) {
		t.Errorf("open: %d %s", w.Code, w.Body)
	}
	page = sandboxPage{}
	decode(t, d.do("GET", "/api/sandbox", nil, admin), &page)
	if page.Open != sqli.ID {
		t.Errorf("open is %s, not %s", page.Open, sqli.ID)
	}
	// The navigation names the open mix, for its user only.
	nav := fmt.Sprintf(`href="/sandbox?mix=%s" title="The open mix of the sandbox: the Rules tab adds to it">SQL injection · %d rules</a>`, sqli.ID, len(sqli.Rules))
	if body := d.do("GET", "/rules", nil, admin).Body.String(); !strings.Contains(body, nav) {
		t.Errorf("the navigation does not name the open mix: %s", nav)
	}
	if body := d.do("GET", "/rules", nil, sessions[RoleAnalyst]).Body.String(); !strings.Contains(body, `<a class="side-mix" id="side-mix" href="/sandbox" hidden></a>`) {
		t.Error("the analyst's navigation names a mix")
	}
	if body := d.do("GET", "/rules", nil, sessions[RoleViewer]).Body.String(); strings.Contains(body, "side-mix") {
		t.Error("a viewer's navigation has the sandbox's mix")
	}
	if w := d.postJSON("/api/sandbox/open", map[string]string{"id": "nothere"}, admin); w.Code != 404 {
		t.Errorf("open a mix that isn't there: %d", w.Code)
	}

	// Only the user who made a mix sees it; viewers have no sandbox.
	analyst := sessions[RoleAnalyst]
	page = sandboxPage{}
	decode(t, d.do("GET", "/api/sandbox", nil, analyst), &page)
	if len(page.Mixes) != 0 {
		t.Errorf("the analyst sees the admin's mixes: %+v", page.Mixes)
	}
	for _, w := range []*httptest.ResponseRecorder{
		d.do("GET", "/api/sandbox/"+sqli.ID, nil, analyst),
		d.postJSON("/api/sandbox/"+sqli.ID+"/run", struct{}{}, analyst),
		d.sendJSON("DELETE", "/api/sandbox/"+sqli.ID, nil, analyst),
	} {
		if w.Code != 404 {
			t.Errorf("the analyst reaches the admin's mix: %d %s", w.Code, w.Body)
		}
	}
	if w := d.do("GET", "/api/sandbox", nil, sessions[RoleViewer]); w.Code != http.StatusForbidden {
		t.Errorf("a viewer: %d", w.Code)
	}

	if w := d.sendJSON("DELETE", "/api/sandbox/"+sqli.ID, nil, admin); w.Code != 200 {
		t.Errorf("delete: %d %s", w.Code, w.Body)
	}
	page = sandboxPage{}
	decode(t, d.do("GET", "/api/sandbox", nil, admin), &page)
	if page.Open != "" || len(page.Mixes) != 3 {
		t.Errorf("after delete: %+v", page)
	}
	if info, err := os.Stat(filepath.Join(d.cfg.StateDir, sandboxFolder, "admin.json")); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the admin's file: %v", err)
	}

	for i := len(page.Mixes); i < maxMixes; i++ {
		newMix(t, d, admin, map[string]string{"name": fmt.Sprint("mix ", i), "from": "empty"})
	}
	if w := d.postJSON("/api/sandbox", map[string]string{"name": "one more", "from": "empty"}, admin); w.Code != http.StatusConflict {
		t.Errorf("mix %d: %d %s", maxMixes+1, w.Code, w.Body)
	}
}

// X7, X8, X11: what a mix may hold is checked when it is saved.
func TestSandboxChecks(t *testing.T) {
	d, sessions := sandboxDashboard(t)
	admin := sessions[RoleAdmin]
	m := newMix(t, d, admin, map[string]string{"name": "checks", "from": "empty"})
	request := func(q sandboxRequest) sandboxMix {
		c := m
		c.Requests = []sandboxRequest{q}
		return c
	}
	for name, c := range map[string]sandboxMix{
		"a setting":           func() sandboxMix { c := m; c.Settings = map[string]string{"paranoia_level": "4"}; return c }(),
		"a flag":              func() sandboxMix { c := m; c.Settings = map[string]string{"crs_validate_utf8_encoding": "2"}; return c }(),
		"a number":            func() sandboxMix { c := m; c.Settings = map[string]string{"arg_length": "4k"}; return c }(),
		"a threshold":         func() sandboxMix { c := m; c.Threshold = -1; return c }(),
		"an exception rule":   func() sandboxMix { c := m; c.Skips = map[string][]string{"x": {"ARGS:id"}}; return c }(),
		"an exception target": func() sandboxMix { c := m; c.Skips = map[string][]string{"942100": {"NOPE:id"}}; return c }(),
		"pending changes":     func() sandboxMix { c := m; c.Pending = true; return c }(),
		"a request's name":    request(sandboxRequest{Text: plainText}),
		"a client":            request(sandboxRequest{Name: "x", Text: plainText, Client: "localhost"}),
		"an expectation":      request(sandboxRequest{Name: "x", Text: plainText, Expect: "maybe"}),
		"too many requests":   func() sandboxMix { c := m; c.Requests = make([]sandboxRequest, maxMixRequests+1); return c }(),
		"a draft":             func() sandboxMix { c := m; c.Drafts = []sandboxDraft{{ID: 99999, Text: "x"}}; return c }(),
	} {
		if w := d.sendJSON("PUT", "/api/sandbox/"+m.ID, c, admin); w.Code != 400 {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	if w := d.sendJSON("PUT", "/api/sandbox/"+m.ID, request(sandboxRequest{Name: "long", Text: strings.Repeat("a", maxTestText+1)}), admin); w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("a long request: %d", w.Code)
	}

	// A mix changed since it was opened is not saved over.
	opened := m
	d.clock.advance(time.Minute)
	if w := d.postJSON("/api/sandbox/"+m.ID+"/rules", map[string]any{"add": []int{942100}}, admin); w.Code != 200 {
		t.Fatalf("add: %d %s", w.Code, w.Body)
	}
	opened.Name = "renamed"
	if w := d.sendJSON("PUT", "/api/sandbox/"+m.ID, opened, admin); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "changed elsewhere") {
		t.Errorf("a stale save: %d %s", w.Code, w.Body)
	}
	decode(t, d.do("GET", "/api/sandbox/"+m.ID, nil, admin), &m)
	if m.Name != "checks" || !slices.Equal(m.Rules, []int{942100}) {
		t.Errorf("after a stale save: %+v", m)
	}

	// The mixes of one user take at most 4 MB.
	big := m
	for i := range 3 {
		big.Requests = append(big.Requests, sandboxRequest{Name: fmt.Sprint("big ", i), Text: strings.Repeat("a", maxTestText)})
	}
	saveMix(t, d, admin, big)
	other := newMix(t, d, admin, map[string]string{"name": "other", "from": "empty"})
	other.Requests = big.Requests
	if w := d.sendJSON("PUT", "/api/sandbox/"+other.ID, other, admin); w.Code != http.StatusRequestEntityTooLarge || !strings.Contains(w.Body.String(), "4 MB") {
		t.Errorf("more than 4 MB: %d %s", w.Code, w.Body)
	}
}

// X4, X5, X8–X11: a mix runs its own rules at every level and no others,
// beside the IDS's rules at the IDS's level; it counts what each rule
// matched, tries a threshold and an exception, and traces a request.
func TestSandboxRun(t *testing.T) {
	d, sessions := sandboxDashboard(t)
	analyst := sessions[RoleAnalyst]
	m := newMix(t, d, analyst, map[string]string{"name": "two rules", "from": "empty"})
	m.Rules = []int{942100, 920300}
	m.Requests = []sandboxRequest{
		{Name: "union", Text: unionText, Expect: "alert", ExpectIDs: []int{942100}},
		{Name: "plain", Text: plainText, Expect: "no alert"},
		{Name: "no Accept", Text: noAcceptText, ExpectIDs: []int{920300, 942190}, NoExpectIDs: []int{942100}},
		{Name: "unread", Text: "GET / HTTP/1.1\nnot a header\n"},
		{Name: "unexpected", Text: plainText},
	}
	m = saveMix(t, d, analyst, m)

	a := runSandbox(t, d, analyst, m.ID)
	if len(a.Rows) != 5 || a.Level != 1 || a.Config != "crs-first-engine.json" {
		t.Fatalf("run: %+v", a)
	}
	union, plain, noAccept := a.Rows[0], a.Rows[1], a.Rows[2]
	for _, row := range a.Rows[:3] {
		for _, id := range row.Mix.Rules {
			if id != 942100 && id != 920300 && id/1000 != 949 && id/1000 != 980 {
				t.Errorf("%s: rule %d outside the mix matched", row.Name, id)
			}
		}
	}
	if !union.Mix.Alert || !slices.Contains(union.Mix.Rules, 942100) || !slices.Contains(union.Mix.Rules, 920300) || union.Met == nil || !*union.Met {
		t.Errorf("union with the mix: %+v, met %v %v", union.Mix, union.Met, union.Missed)
	}
	if !union.IDS.Alert || len(union.IDS.Rules) <= 2 || slices.Contains(union.IDS.Rules, 920300) || union.IDS.Threshold != 5 {
		t.Errorf("union as the IDS runs it: %+v", union.IDS)
	}
	if plain.Mix.Alert || len(plain.Mix.Rules) != 0 || plain.Mix.Score != 0 || !*plain.Met {
		t.Errorf("plain: %+v", plain.Mix)
	}
	// 920300 is a level 3 rule: the mix runs it, the IDS at level 1 doesn't.
	if noAccept.Mix.Score != 2 || noAccept.Mix.Alert || noAccept.IDS.Score != 0 || *noAccept.Met ||
		!reflect.DeepEqual(noAccept.Missed, []string{"rule 942190 is not in the mix"}) {
		t.Errorf("no Accept: %+v %+v, %v", noAccept.Mix, noAccept.IDS, noAccept.Missed)
	}
	if a.Rows[3].Error == "" || a.Rows[3].Mix != nil || a.Rows[4].Met != nil {
		t.Errorf("unread and unexpected: %+v %+v", a.Rows[3], a.Rows[4])
	}
	want := []sandboxCount{
		{ID: 920300, Msg: "Request Missing an Accept Header", Level: 3, Group: "920", Matched: 2, Alone: 1},
		{ID: 942100, Msg: "SQL Injection Attack Detected via libinjection", Level: 1, Group: "942", Matched: 1},
	}
	if !reflect.DeepEqual(a.Counts, want) {
		t.Errorf("counts: %+v", a.Counts)
	}

	// The trace of a request covers the mix's rules; their scores add up
	// to the request's.
	w := d.postJSON("/api/sandbox/"+m.ID+"/trace", map[string]int{"request": 0}, analyst)
	var tr sandboxTraceAnswer
	decode(t, w, &tr)
	if w.Code != 200 {
		t.Fatalf("trace: %d %s", w.Code, w.Body)
	}
	sum := 0
	for _, p := range tr.BuildUp {
		sum += p.Score
	}
	traced := []int{}
	for _, r := range tr.Trace {
		traced = append(traced, r.ID)
	}
	slices.Sort(traced)
	if sum != tr.Row.Mix.Score || sum != union.Mix.Score || len(tr.BuildUp) != 2 || !reflect.DeepEqual(slices.Compact(traced), []int{920300, 942100}) ||
		tr.Read.Params[0].Name != "id" || len(tr.Findings) == 0 {
		t.Errorf("trace: build-up %+v, traced %v, %+v", tr.BuildUp, traced, tr.Row)
	}
	if w := d.postJSON("/api/sandbox/"+m.ID+"/trace", map[string]int{"request": 5}, analyst); w.Code != 404 {
		t.Errorf("trace of request 6: %d", w.Code)
	}

	// A threshold, an exception and a CRS setting, with nothing rebuilt.
	m.Threshold = 100
	m.Skips = map[string][]string{"942100": {"ARGS:id"}, "942200": {"ARGS"}}
	m = saveMix(t, d, analyst, m)
	a = runSandbox(t, d, analyst, m.ID)
	union = a.Rows[0]
	if union.Mix.Threshold != 100 || union.Mix.Alert || slices.Contains(union.Mix.Rules, 942100) || *union.Met ||
		!reflect.DeepEqual(union.Missed, []string{"no alert", "rule 942100 did not match"}) || union.IDS.Threshold != 5 {
		t.Errorf("threshold 100 and an exception: %+v %v", union.Mix, union.Missed)
	}
	if !slices.Contains(a.Notes, "the exception of rule 942200 does nothing: the rule is not in the mix") {
		t.Errorf("notes: %q", a.Notes)
	}
	m.Skips, m.Threshold = nil, 0
	m.Settings = map[string]string{"restricted_extensions": ".html/"}
	m.Rules = append(m.Rules, 920440)
	m = saveMix(t, d, analyst, m)
	if a = runSandbox(t, d, analyst, m.ID); !slices.Contains(a.Rows[1].Mix.Rules, 920440) || slices.Contains(a.Rows[1].IDS.Rules, 920440) {
		t.Errorf("restricted .html: %+v %+v", a.Rows[1].Mix, a.Rows[1].IDS)
	}
}

// X2: with the pending changes for every application, a proposed own rule
// can be in a mix; there it runs for every request, whatever its
// applications. Nothing is written but the user's mixes.
func TestSandboxPendingOwnRule(t *testing.T) {
	d, sessions, path := controlDashboard(t)
	analyst := sessions[RoleAnalyst]
	var err error
	if d.srv.test, err = newTester(path, []string{path, crsFirst}, "", d.clock.now); err != nil {
		t.Fatal(err)
	}
	before := read(t, path)
	w := d.postJSON("/api/changes", changeRequest{Action: "add", Object: objectGlobal, Change: &pendingChange{Kind: kindOwnRuleAdd, Own: ptr(adminForm("csic-shop"))}}, analyst)
	var proposed pendingChange
	decode(t, w, &proposed)
	if w.Code != 200 {
		t.Fatalf("proposal: %d %s", w.Code, w.Body)
	}

	onDisk := newMix(t, d, analyst, map[string]string{"name": "on disk", "from": "empty"})
	if onDisk.Config != "csic-shop.json" {
		t.Errorf("a new mix's configuration: %s", onDisk.Config)
	}
	if w := d.postJSON("/api/sandbox/"+onDisk.ID+"/rules", map[string]any{"add": []int{1000}}, analyst); w.Code != 400 {
		t.Errorf("a pending rule in a mix of the configuration on disk: %d %s", w.Code, w.Body)
	}

	m := onDisk
	m.Pending = true
	m.Requests = []sandboxRequest{
		{Name: "shop", Text: "GET /admin HTTP/1.1\nHost: localhost:8080\nAccept: */*\n", Client: "203.0.113.5", ExpectIDs: []int{1000}},
		{Name: "elsewhere", Text: "GET /admin HTTP/1.1\nHost: other.example\nAccept: */*\n", Client: "203.0.113.5", ExpectIDs: []int{1000}},
		{Name: "office", Text: "GET /admin HTTP/1.1\nHost: localhost:8080\nAccept: */*\n", Client: "10.1.2.3", NoExpectIDs: []int{1000}},
	}
	m = saveMix(t, d, analyst, m)
	var cat sandboxCatalogue
	decode(t, d.do("GET", "/api/sandbox/"+m.ID+"/catalogue", nil, analyst), &cat)
	i := slices.IndexFunc(cat.Rules, func(r sandboxRule) bool { return r.ID == 1000 })
	if i < 0 || !cat.Rules[i].Pending || !cat.Rules[i].Own || cat.Rules[i].Group != "own" || cat.Rules[i].Kind != ruleMixable ||
		!reflect.DeepEqual(cat.Rules[i].Applications, []string{"csic-shop"}) {
		t.Fatalf("the pending rule in the catalogue: %+v", cat.Rules[max(i, 0)])
	}
	if w := d.postJSON("/api/sandbox/"+m.ID+"/rules", map[string]any{"add": []int{1000}}, analyst); w.Code != 200 {
		t.Fatalf("add the pending rule: %d %s", w.Code, w.Body)
	}
	a := runSandbox(t, d, analyst, m.ID)
	for _, row := range a.Rows {
		if row.Met == nil || !*row.Met || slices.Contains(row.IDS.Rules, 1000) {
			t.Errorf("%s: %+v %+v, missed %v", row.Name, row.Mix, row.IDS, row.Missed)
		}
	}
	if a.Rows[0].IDS.Application != "csic-shop" || a.Rows[1].IDS.Application != "" || !a.Rows[0].Mix.Alert {
		t.Errorf("applications: %+v %+v", a.Rows[0], a.Rows[1])
	}
	if read(t, path) != before {
		t.Error("the configuration changed")
	}

	// A draft can't take the number of the pending own rule, nor name an
	// application the configuration lacks; one of its own number for
	// csic-shop runs beside it.
	decode(t, d.do("GET", "/api/sandbox/"+m.ID, nil, analyst), &m)
	draft := func(form ownForm, id int) sandboxDraft {
		text, err := ownText(id, form)
		if err != nil {
			t.Fatal(err)
		}
		return sandboxDraft{ID: id, Text: text}
	}
	for name, c := range map[string]struct {
		draft sandboxDraft
		want  string
	}{
		"the pending rule's number": {draft(adminForm(), 1000), "csic-shop.json has an own rule of this number"},
		"an unknown application":    {draft(adminForm("nope"), 99999), "the application nope, which csic-shop.json does not have"},
	} {
		c2 := m
		c2.Drafts = []sandboxDraft{c.draft}
		if w := d.sendJSON("PUT", "/api/sandbox/"+m.ID, c2, analyst); w.Code != 400 || !strings.Contains(w.Body.String(), c.want) {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	m.Drafts = []sandboxDraft{draft(adminForm("csic-shop"), 99999)}
	m.Requests[0].ExpectIDs = []int{1000, 99999}
	m = saveMix(t, d, analyst, m)
	if a := runSandbox(t, d, analyst, m.ID); !*a.Rows[0].Met || a.Rows[0].Mix.Score != 10 {
		t.Errorf("a draft beside the pending rule: %+v, missed %v", a.Rows[0].Mix, a.Rows[0].Missed)
	}
	if read(t, path) != before {
		t.Error("the configuration changed")
	}
	m.Drafts = nil
	m.Requests[0].ExpectIDs = []int{1000}
	m = saveMix(t, d, analyst, m)

	// Once the changes are dropped, the mix says so and runs without the
	// rule.
	if w := d.postJSON("/api/changes", changeRequest{Action: "drop", Object: objectGlobal, ID: proposed.ID, Reason: "not now"}, sessions[RoleAdmin]); w.Code != 200 {
		t.Fatalf("drop: %d %s", w.Code, w.Body)
	}
	a = runSandbox(t, d, analyst, m.ID)
	if !slices.Contains(a.Missing, 1000) || len(a.Notes) == 0 || *a.Rows[0].Met {
		t.Errorf("after the drop: missing %v, notes %q", a.Missing, a.Notes)
	}
}

// X2, stage 5: draft rules, written with the own-rule form or as text,
// checked as own rules are, run in their mix only and never anywhere else.
func TestSandboxDrafts(t *testing.T) {
	d, sessions := sandboxDashboard(t)
	analyst := sessions[RoleAnalyst]
	m := newMix(t, d, analyst, map[string]string{"name": "drafts", "from": "file:942"})
	type draftAnswer struct {
		Rule  int      `json:"rule"`
		Text  string   `json:"text"`
		Form  *ownForm `json:"form"`
		What  string   `json:"what"`
		Error string   `json:"error"`
	}
	ask := func(in ownDraft) draftAnswer {
		t.Helper()
		w := d.postJSON("/api/sandbox/"+m.ID+"/draft", in, analyst)
		var a draftAnswer
		decode(t, w, &a)
		if w.Code != 200 {
			t.Fatalf("draft %+v: %d %s", in, w.Code, w.Body)
		}
		return a
	}

	// The form's rule takes the highest free number; a second one the next
	// down, once the first is in the mix.
	form := adminForm()
	first := ask(ownDraft{Own: &form})
	if first.Error != "" || first.Rule != 99999 || !strings.Contains(first.Text, "id:99999,") || first.Form == nil ||
		first.What != "Draft rule 99999, CRITICAL, for every request: Admin pages reached from outside the office" {
		t.Fatalf("a draft of the form: %+v", first)
	}
	m.Drafts = []sandboxDraft{{ID: first.Rule, Text: first.Text}}
	m.Rules = append(m.Rules, 99999)
	m.Requests = []sandboxRequest{
		{Name: "admin", Text: "GET /admin/users HTTP/1.1\nHost: localhost:8080\nUser-Agent: curl/8.0\nAccept: */*\n", Client: "203.0.113.5", Expect: "alert", ExpectIDs: []int{99999}},
		{Name: "office", Text: "GET /admin/users HTTP/1.1\nHost: localhost:8080\nUser-Agent: curl/8.0\nAccept: */*\n", Client: "10.1.2.3", Expect: "no alert", NoExpectIDs: []int{99999}},
		{Name: "union", Text: unionText, Expect: "alert"},
	}
	m = saveMix(t, d, analyst, m)
	if slices.Contains(m.Rules, 99999) || len(m.Rules) != 60 {
		t.Errorf("a draft's number among the mix's rules: %d rules", len(m.Rules))
	}
	second := ask(ownDraft{Own: &ownForm{Msg: "a path", Severity: "WARNING", Conditions: []ownCondition{{Place: "REQUEST_FILENAME", Test: "contains", Value: "secret"}}}})
	if second.Rule != 99998 || second.Error != "" {
		t.Errorf("the second draft: %+v", second)
	}
	// Changing a draft keeps its number; a text that changes it is refused.
	form.Severity = "WARNING"
	if a := ask(ownDraft{Rule: 99999, Own: &form}); a.Rule != 99999 || !strings.Contains(a.Text, "severity:'WARNING'") || a.Error != "" {
		t.Errorf("a draft changed: %+v", a)
	}
	if a := ask(ownDraft{Rule: 99999, Text: second.Text}); !strings.Contains(a.Error, "its text is rule 99998; a draft keeps its number") {
		t.Errorf("a draft's text of another number: %+v", a)
	}
	if w := d.postJSON("/api/sandbox/"+m.ID+"/draft", ownDraft{Rule: 12345, Own: &form}, analyst); w.Code != 404 {
		t.Errorf("a draft the mix lacks: %d %s", w.Code, w.Body)
	}
	// An analyst may write a draft as text; the check is the IDS's own.
	text := strings.Replace(second.Text, "99998", "5000", 1)
	if a := ask(ownDraft{Text: text}); a.Rule != 5000 || a.Error != "" || a.Form == nil {
		t.Errorf("a draft as text: %+v", a)
	}
	bad := strings.Replace(text, "msg:", "ctl:ruleRemoveById=942100,msg:", 1)
	if a := ask(ownDraft{Text: bad}); !strings.HasPrefix(a.Error, "draft rule 5000: line 1: ctl is not allowed in own rules") {
		t.Errorf("a draft with ctl: %+v", a)
	}

	// The catalogue lists the drafts; the run finds them, and the IDS never.
	m.Drafts = append(m.Drafts, sandboxDraft{ID: second.Rule, Text: second.Text})
	m = saveMix(t, d, analyst, m)
	var cat sandboxCatalogue
	decode(t, d.do("GET", "/api/sandbox/"+m.ID+"/catalogue", nil, analyst), &cat)
	i := slices.IndexFunc(cat.Rules, func(r sandboxRule) bool { return r.ID == 99999 })
	if i < 0 || !cat.Rules[i].Draft || cat.Rules[i].Group != "own" || cat.Rules[i].Kind != ruleMixable || cat.Rules[i].Pending ||
		len(cat.Drafts) != 2 || cat.Drafts[0].Form == nil || cat.Drafts[0].Msg != "Admin pages reached from outside the office" || len(cat.Form.Places) == 0 {
		t.Fatalf("the catalogue: %+v, drafts %+v", cat.Rules[max(i, 0)], cat.Drafts)
	}
	// A request is written from a draft's form (X8), when the form's
	// conditions say what it holds: not for a "not".
	if q := cat.Drafts[1].Request; q == nil || !strings.Contains(strings.SplitN(q.Text, "\n", 2)[0], "secret") || !slices.Equal(q.ExpectIDs, []int{99998}) {
		t.Errorf("the second draft's request: %+v, why %q", q, cat.Drafts[1].Why)
	}
	if cat.Drafts[0].Request != nil || !strings.Contains(cat.Drafts[0].Why, `"not"`) {
		t.Errorf("the first draft's request: %+v, why %q", cat.Drafts[0].Request, cat.Drafts[0].Why)
	}
	if w := d.postJSON("/api/sandbox/"+m.ID+"/rules", map[string]any{"add": []int{99999}}, analyst); w.Code != 400 || !strings.Contains(w.Body.String(), "a draft of the mix") {
		t.Errorf("a draft added as a rule: %d %s", w.Code, w.Body)
	}
	a := runSandbox(t, d, analyst, m.ID)
	for _, row := range a.Rows {
		if row.Met == nil || !*row.Met || slices.Contains(row.IDS.Rules, 99999) {
			t.Errorf("%s: %+v, the IDS %+v, missed %v", row.Name, row.Mix, row.IDS, row.Missed)
		}
	}
	if a.Rows[0].Mix.Score != 5 || a.Rows[0].IDS.Alert {
		t.Errorf("the draft's request: %+v, the IDS %+v", a.Rows[0].Mix, a.Rows[0].IDS)
	}
	c := slices.IndexFunc(a.Counts, func(c sandboxCount) bool { return c.ID == 99999 })
	if c < 0 || !a.Counts[c].Draft || a.Counts[c].Matched != 1 || a.Counts[c].Alone != 1 {
		t.Errorf("the draft's count: %+v", a.Counts[max(c, 0)])
	}
	var tr sandboxTraceAnswer
	decode(t, d.postJSON("/api/sandbox/"+m.ID+"/trace", map[string]int{"request": 0}, analyst), &tr)
	if !slices.ContainsFunc(tr.Findings, func(f result.Finding) bool { return f.RuleID == 99999 }) {
		t.Errorf("the trace's findings: %+v", tr.Findings)
	}

	// Saving checks every draft.
	for name, c := range map[string]struct {
		drafts []sandboxDraft
		want   string
	}{
		"ctl":             {[]sandboxDraft{{ID: 5000, Text: bad}}, "ctl is not allowed in own rules"},
		"another number":  {[]sandboxDraft{{ID: 99999, Text: second.Text}}, "its text is rule 99998"},
		"twice":           {[]sandboxDraft{{ID: 99998, Text: second.Text}, {ID: 99998, Text: second.Text}}, "two draft rules have the number 99998"},
		"two rules":       {[]sandboxDraft{{ID: 99998, Text: second.Text + "\n" + first.Text}}, "give one rule"},
		"an application":  {[]sandboxDraft{{ID: 99998, Text: strings.Replace(second.Text, "msg:", "tag:'application/shop',msg:", 1)}}, "the application shop, which crs-first-engine.json does not have"},
		"a CRS number":    {[]sandboxDraft{{ID: 942100, Text: strings.Replace(second.Text, "99998", "942100", 1)}}, "own rules use the numbers 1000 to 99999"},
		"too many drafts": {make([]sandboxDraft, maxMixDrafts+1), "at most 20 draft rules"},
	} {
		c2 := m
		c2.Drafts = c.drafts
		if w := d.sendJSON("PUT", "/api/sandbox/"+m.ID, c2, analyst); w.Code != 400 || !strings.Contains(w.Body.String(), c.want) {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}

	// Without drafts, the mix runs on the rules on disk again.
	m.Drafts = nil
	m.Requests = m.Requests[1:]
	m = saveMix(t, d, analyst, m)
	if a := runSandbox(t, d, analyst, m.ID); !*a.Rows[0].Met || slices.ContainsFunc(a.Counts, func(c sandboxCount) bool { return c.Draft }) {
		t.Errorf("without drafts: %+v", a)
	}
}

// X12: a mix's differences become changes through the change path: an
// analyst's proposals, an admin's pending changes; switching rules off is
// chosen only by the user, and the application's exceptions stay.
func TestSandboxPropose(t *testing.T) {
	d, sessions, path := controlDashboard(t)
	analyst, admin := sessions[RoleAnalyst], sessions[RoleAdmin]
	var err error
	if d.srv.test, err = newTester(path, []string{path, crsFirst}, "", d.clock.now); err != nil {
		t.Fatal(err)
	}
	before := read(t, path)
	m := newMix(t, d, analyst, map[string]string{"name": "shop"})
	// The mix starts at the configuration's level, 1; the shop runs 2.
	m.Rules = append(slices.DeleteFunc(m.Rules, func(id int) bool { return id == 942100 || id == 942190 }), 942200, 932350)
	m.Skips = map[string][]string{"942200": {"ARGS:q"}, "932350": {"ARGS_NAMES:id"}}
	m.Settings = map[string]string{"arg_length": "400", "crs_validate_utf8_encoding": "0"}
	m.Threshold = 10
	form := adminForm()
	text, err := ownText(99999, form)
	if err != nil {
		t.Fatal(err)
	}
	m.Drafts = []sandboxDraft{{ID: 99999, Text: text}}
	m = saveMix(t, d, analyst, m)

	type proposal struct {
		Changes []mixChange `json:"changes"`
		Notes   []string    `json:"notes"`
		Apps    []string    `json:"applications"`
	}
	list := func(session *http.Cookie, to string) proposal {
		t.Helper()
		w := d.do("GET", "/api/sandbox/"+m.ID+"/proposal?to="+to, nil, session)
		var p proposal
		decode(t, w, &p)
		if w.Code != 200 {
			t.Fatalf("proposal for %s: %d %s", to, w.Code, w.Body)
		}
		return p
	}
	find := func(p proposal, key string) *mixChange {
		for i := range p.Changes {
			if p.Changes[i].Key == key {
				return &p.Changes[i]
			}
		}
		return nil
	}

	// For the shop: its level-2 rules and the two left out are listed off,
	// not chosen; a skip only adds (932350 skips ARGS_NAMES:id already);
	// the settings that differ; the draft as a new own rule.
	shop := list(analyst, "app:csic-shop")
	if off := find(shop, "off:942100"); off == nil || off.Chosen || off.Change.Kind != kindRuleOff || off.Object != "app:csic-shop" || off.What != "Rule 942100 off for csic-shop" {
		t.Errorf("942100 off: %+v", off)
	}
	if skip := find(shop, "skip:942200"); skip == nil || !skip.Chosen || !slices.Equal(skip.Change.Targets, []string{"ARGS:q"}) {
		t.Errorf("942200's skip: %+v", skip)
	}
	if c := find(shop, "skip:932350"); c != nil {
		t.Errorf("a skip the shop has already: %+v", c)
	}
	if c := find(shop, "setting:arg_length"); c == nil || !c.Chosen || *c.Change.Value != "400" {
		t.Errorf("arg_length: %+v", c)
	}
	if c := find(shop, "setting:"+thresholdSetting); c != nil {
		t.Errorf("the threshold, which no profile sets: %+v", c)
	}
	if c := find(shop, "setting:crs_validate_utf8_encoding"); c != nil {
		t.Errorf("a setting the shop has already: %+v", c)
	}
	draft := find(shop, "draft:99999")
	if draft == nil || !draft.Chosen || draft.Object != objectGlobal || draft.Change.Own == nil || draft.Change.Text != "" || draft.Cannot != "" {
		t.Errorf("the draft: %+v", draft)
	}
	if !slices.ContainsFunc(shop.Notes, func(n string) bool {
		return strings.Contains(n, "the exceptions of csic-shop stay") && strings.Contains(n, "rule 932350 skips ARGS_NAMES:id, ARGS_NAMES:pwd")
	}) ||
		!slices.ContainsFunc(shop.Notes, func(n string) bool { return strings.Contains(n, "restricted_headers_extended") }) ||
		!slices.ContainsFunc(shop.Notes, func(n string) bool { return strings.Contains(n, "threshold of 10") }) {
		t.Errorf("the notes: %q", shop.Notes)
	}

	// For every application an analyst can't switch rules off.
	global := list(analyst, "global")
	if c := find(global, "off:942100"); c == nil || c.Change.Kind != kindExclude || c.Cannot == "" || c.Chosen {
		t.Errorf("942100 for every application: %+v", c)
	}
	if !slices.ContainsFunc(global.Notes, func(n string) bool { return strings.Contains(n, "are an application's") }) {
		t.Errorf("the notes for every application: %q", global.Notes)
	}

	propose := func(session *http.Cookie, to, reason string, keys ...string) (int, []mixProposed, string) {
		w := d.postJSON("/api/sandbox/"+m.ID+"/propose", map[string]any{"to": to, "keys": keys, "reason": reason}, session)
		var a struct {
			Done []mixProposed `json:"done"`
		}
		json.Unmarshal(w.Body.Bytes(), &a)
		return w.Code, a.Done, w.Body.String()
	}
	if code, _, body := propose(analyst, "app:csic-shop", "", "skip:942200"); code != 400 || !strings.Contains(body, "give a reason") {
		t.Errorf("no reason: %d %s", code, body)
	}
	if code, _, body := propose(analyst, "app:csic-shop", "x", "off:1"); code != 409 {
		t.Errorf("a key the list lacks: %d %s", code, body)
	}
	code, done, body := propose(analyst, "app:csic-shop", "Tried in the sandbox", "off:942100", "skip:942200", "setting:arg_length", "draft:99999")
	if code != 200 || len(done) != 4 {
		t.Fatalf("propose: %d %s", code, body)
	}
	for _, x := range done {
		if x.Error != "" || !x.Proposal {
			t.Errorf("proposed: %+v", x)
		}
	}
	if done[3].What != "Own rule 1000, CRITICAL, for every request: Admin pages reached from outside the office" || done[3].Object != objectGlobal {
		t.Errorf("the draft proposed: %+v", done[3])
	}
	shopPending, err := d.srv.control.pending("app:csic-shop")
	if err != nil || len(shopPending) != 3 || shopPending[0].Reason != "Tried in the sandbox" || shopPending[0].User != "ana" {
		t.Errorf("the shop's pending changes: %+v %v", shopPending, err)
	}
	if read(t, path) != before {
		t.Error("the configuration changed")
	}

	// An admin's changes are pending changes; a draft written as text
	// takes the next own-rule number.
	adminMix := newMix(t, d, admin, map[string]string{"name": "admin's"})
	asText := strings.Replace(strings.Replace(text, "99999", "99990", 1), "msg:'Admin pages", "msg:'Text admin pages", 1)
	if formed, _ := formOf(99990, asText); formed != nil {
		asText = strings.Replace(asText, "t:none,", "t:none,t:lowercase,", 1)
	}
	adminMix.Drafts = []sandboxDraft{{ID: 99990, Text: asText}}
	adminMix.Rules = slices.DeleteFunc(adminMix.Rules, func(id int) bool { return id == 942100 })
	adminMix = saveMix(t, d, admin, adminMix)
	m = adminMix
	ap := list(admin, "global")
	if c := find(ap, "draft:99990"); c == nil || c.Change.Own != nil || c.Cannot != "" {
		t.Fatalf("a text draft for an admin: %+v", c)
	}
	if c := find(ap, "off:942100"); c == nil || c.Cannot != "" {
		t.Errorf("942100 for every application, for an admin: %+v", c)
	}
	code, done, body = propose(admin, "global", "Tried", "off:942100", "draft:99990")
	if code != 200 || len(done) != 2 || done[0].Error != "" || done[0].Proposal || done[1].Error != "" {
		t.Fatalf("an admin's: %d %s", code, body)
	}
	global2, _ := d.srv.control.pending(objectGlobal)
	i := slices.IndexFunc(global2, func(c pendingChange) bool {
		return c.Kind == kindOwnRuleAdd && c.Text != "" && strings.Contains(c.Text, "Text admin pages")
	})
	if i < 0 || global2[i].Rule != 1001 || !strings.Contains(global2[i].Text, "id:1001") || strings.Contains(global2[i].Text, "99990") {
		t.Errorf("the text draft added: %+v", global2)
	}

	// Only the IDS's configuration's mixes.
	other := newMix(t, d, analyst, map[string]string{"name": "other", "config": "crs-first-engine.json", "from": "empty"})
	if w := d.do("GET", "/api/sandbox/"+other.ID+"/proposal?to=global", nil, analyst); w.Code != 409 || !strings.Contains(w.Body.String(), "only a mix of the IDS's configuration") {
		t.Errorf("another configuration's mix: %d %s", w.Code, w.Body)
	}
	if read(t, path) != before {
		t.Error("the configuration changed")
	}
}

// crsExamples are the CRS tests that raw text can hold, as the sandbox
// reads them.
func crsExamples(t *testing.T, rs *ruleSet) (list []offline.Example, texts []sandboxRequest) {
	t.Helper()
	files, err := filepath.Glob(crsFolder + "/*.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		examples, err := offline.LoadFileWith(file, rs.parsing)
		if err != nil {
			t.Fatal(err)
		}
		for _, ex := range examples {
			text, crlf, ok := offline.Raw(ex.Request.Received)
			if !ok {
				continue
			}
			// A response test's request carries its response as text
			// (docs/engine/development-plan-response-rules.md, B10).
			var response string
			if resp := ex.Request.Response; resp != nil {
				if response, ok = offline.RawResponse(resp.Received); !ok {
					continue
				}
			}
			list = append(list, ex)
			texts = append(texts, sandboxRequest{Name: ex.Name, Text: text, BodyCRLF: crlf, Client: ex.Request.Received.RemoteAddr, Response: response})
		}
	}
	return list, texts
}

// Check 5.3: a mix of the rules the IDS runs at its level gives, for every
// CRS test, the IDS's matches and score.
func TestSandboxMixOfTheIDSsRules(t *testing.T) {
	if testing.Short() {
		t.Skip("runs every CRS test twice")
	}
	tt := newTestTester(t, crsFirst)
	rs, err := tt.ruleSet(setKey{0, 0, ""}, nil)
	if err != nil {
		t.Fatal(err)
	}
	mix := sandboxMix{}
	for _, st := range rs.rules.Statuses() {
		if st.Active && st.ParanoiaLevel > 0 && st.ParanoiaLevel <= rs.level {
			mix.Rules = append(mix.Rules, st.ID)
		}
	}
	tuning, _, missing, notes, err := mixTuning(rs.rules, mix, nil)
	if err != nil || len(missing) != 0 || len(notes) != 0 {
		t.Fatalf("%v %v %q", err, missing, notes)
	}
	_, texts := crsExamples(t, rs)
	alerts := 0
	for _, q := range texts {
		rec, err := offline.ParseRaw(q.Text, q.BodyCRLF)
		if err != nil {
			t.Fatalf("%s: %v", q.Name, err)
		}
		rec.RemoteAddr = q.Client
		resp, err := readResponse(q.Response)
		if err != nil {
			t.Fatalf("%s: %v", q.Name, err)
		}
		got, _ := runOneMix(rs, tuning, rec, resp, nil)
		want := runAsIDS(rs, rec, resp)
		if got.Score != want.Score || got.Alert != want.Alert || !reflect.DeepEqual(got.Rules, want.Rules) {
			t.Errorf("%s: the mix gives %+v, the IDS %+v", q.Name, got, want)
		}
		if got.Alert {
			alerts++
		}
	}
	// 2,916 of the 5,072 CRS request tests are alerts at level 1; 5 of
	// them are among the 6 that raw text can't hold. Of the 102 response
	// tests, which text holds with their responses, 82 are alerts
	// (docs/engine/development-plan-response-rules.md).
	if len(texts) != 5168 || alerts != 2993 {
		t.Errorf("%d tests, %d alerts", len(texts), alerts)
	}
}

// Check 5.4: a mix of one rule matches that rule wherever the rule's CRS
// tests expect it, at every level; the 922 pairs come together, since the
// rules they need have no level and always run.
func TestSandboxMixOfOneRule(t *testing.T) {
	if testing.Short() {
		t.Skip("runs every CRS test")
	}
	tt := newTestTester(t, crsTests)
	rs, err := tt.ruleSet(setKey{0, 0, ""}, nil)
	if err != nil {
		t.Fatal(err)
	}
	mixable := map[int]bool{}
	for _, st := range rs.rules.Statuses() {
		if st.Active && st.ParanoiaLevel > 0 {
			mixable[st.ID] = true
		}
	}
	examples, texts := crsExamples(t, rs)
	tunings := map[int]*engine.Tuning{}
	checked, unmet := 0, 0
	for i, ex := range examples {
		rec, err := offline.ParseRaw(texts[i].Text, texts[i].BodyCRLF)
		if err != nil {
			t.Fatal(err)
		}
		rec.RemoteAddr = texts[i].Client
		resp, err := readResponse(texts[i].Response)
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range ex.ExpectIDs {
			if !mixable[id] {
				continue
			}
			if tunings[id] == nil {
				if tunings[id], _, _, _, err = mixTuning(rs.rules, sandboxMix{Rules: []int{id}}, nil); err != nil {
					t.Fatal(err)
				}
			}
			out, _ := runOneMix(rs, tunings[id], rec, resp, nil)
			checked++
			if !slices.Contains(out.Rules, id) {
				unmet++
				t.Errorf("%s: a mix of rule %d alone does not match it", ex.Name, id)
			}
		}
	}
	t.Logf("%d expectations checked, %d not met", checked, unmet)
	// 4,036 of the request tests and 80 of the response tests.
	if checked != 4116 {
		t.Errorf("only %d expectations checked", checked)
	}
}

// TestSandboxTokens (MA5 of docs/mcp/development-plan-mcp-2.md): an
// analyst's token works in its owner's sandbox, as the assistant. Its
// mixes say so, it leaves the open mix as it is, a client's pseudonym
// goes back to the address, runs count as heavy, and its proposals from a
// mix are a token's proposals.
func TestSandboxTokens(t *testing.T) {
	d, _, path := controlDashboard(t)
	var err error
	if d.srv.test, err = newTester(path, []string{path, crsFirst}, "", d.clock.now); err != nil {
		t.Fatal(err)
	}
	// Tokens are made at the clock's time, after their owner.
	d.nowClock()
	password, err := AddUser(d.cfg.StateDir, "bo", RoleAnalyst)
	if err != nil {
		t.Fatal(err)
	}
	bo := d.login(t, "bo", password)
	secret, st := d.token(t, "bo", "claude", RoleAnalyst)
	viewer, _ := d.token(t, "bo", "reader", RoleViewer)
	do := func(method, target string, body any) *httptest.ResponseRecorder {
		return d.bearerDo(method, target, secret, body, nil)
	}
	if w := d.bearerDo("GET", "/api/sandbox", viewer, nil, nil); w.Code != http.StatusForbidden {
		t.Errorf("a viewer's token: %d", w.Code)
	}
	mine := newMix(t, d, bo, map[string]string{"name": "mine", "from": "empty"})

	// The token's mix: made by the assistant; bo's stays the open one.
	var m sandboxMix
	w := do("POST", "/api/sandbox", map[string]string{"name": "the assistant's", "from": "ids", "config": filepath.Base(path)})
	decode(t, w, &m)
	if w.Code != 200 || m.Via != "claude" {
		t.Fatalf("new mix: %d %s", w.Code, w.Body)
	}
	var page sandboxPage
	decode(t, do("GET", "/api/sandbox", nil), &page)
	if page.Open != mine.ID || len(page.Mixes) != 2 || page.Mixes[1].Via != "claude" || page.Mixes[0].Via != "" {
		t.Errorf("the list: %+v", page)
	}
	if w := do("POST", "/api/sandbox/open", map[string]string{"id": m.ID}); w.Code != http.StatusForbidden {
		t.Errorf("a token opens a mix: %d", w.Code)
	}
	// bo's mix is bo's: the token copies it, and changes only the copy.
	for _, tc := range []struct {
		method, target string
		body           any
	}{
		{"PUT", "/api/sandbox/" + mine.ID, mine}, {"DELETE", "/api/sandbox/" + mine.ID, nil},
		{"POST", "/api/sandbox/" + mine.ID + "/rules", map[string]any{"add": []int{942100}}},
	} {
		if w := do(tc.method, tc.target, tc.body); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "copy:"+mine.ID) {
			t.Errorf("%s %s of bo's mix: %d %s", tc.method, tc.target, w.Code, w.Body)
		}
	}
	var copied sandboxMix
	w = do("POST", "/api/sandbox", map[string]string{"from": "copy:" + mine.ID})
	decode(t, w, &copied)
	if w.Code != 200 || copied.Via != "claude" || copied.Name != "mine (copy)" {
		t.Errorf("copy: %d %s", w.Code, w.Body)
	}
	if w := do("POST", "/api/sandbox/"+copied.ID+"/rules", map[string]any{"add": []int{942100}}); w.Code != 200 {
		t.Errorf("the copy's rules: %d %s", w.Code, w.Body)
	}

	// A request with the shop's client, saved by bo, comes to the token
	// with the client's pseudonym, which goes back to the address.
	m.Rules = append(slices.DeleteFunc(m.Rules, func(id int) bool { return id == 942100 }), 942200)
	m.Skips = map[string][]string{"942200": {"ARGS:q"}}
	m.Requests = []sandboxRequest{{Name: "union", Text: unionText, Client: "203.0.113.5", Expect: "alert"}}
	m = saveMix(t, d, bo, m)
	if m.Via != "claude" || m.ChangedVia != "" {
		t.Errorf("saved by bo: %q %q", m.Via, m.ChangedVia)
	}
	var got sandboxMix
	decode(t, do("GET", "/api/sandbox/"+m.ID, nil), &got)
	if got.Requests[0].Client != d.srv.pseudo.of("203.0.113.5") {
		t.Fatalf("the token sees the client %q", got.Requests[0].Client)
	}
	// bo's save opened the mix; bo opens theirs again, and the token's
	// save leaves it open.
	if w := d.postJSON("/api/sandbox/open", map[string]string{"id": mine.ID}, bo); w.Code != 200 {
		t.Fatal(w.Body)
	}
	got.Name = "the assistant's, renamed"
	d.clock.advance(time.Second)
	w = do("PUT", "/api/sandbox/"+m.ID, got)
	decode(t, w, &m)
	if w.Code != 200 || m.ChangedVia != "claude" || m.Via != "claude" {
		t.Fatalf("saved by the token: %d %s", w.Code, w.Body)
	}
	if sf, _ := d.srv.sandbox.read("bo"); sf.Mixes[sf.find(m.ID)].Requests[0].Client != "203.0.113.5" || sf.Open != mine.ID {
		t.Errorf("stored: %+v, open %s", sf.Mixes[1].Requests[0], sf.Open)
	}
	if w := do("PUT", "/api/sandbox/"+m.ID, got); w.Code != http.StatusConflict {
		t.Errorf("a stale save: %d %s", w.Code, w.Body)
	}
	got.Updated = m.Updated
	got.Requests[0].Client = "c-0000000000"
	if w := do("PUT", "/api/sandbox/"+m.ID, got); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "pseudonym") {
		t.Errorf("an unknown pseudonym: %d %s", w.Code, w.Body)
	}

	// Run, trace, the catalogue and a draft.
	for _, tc := range []struct{ method, target string }{
		{"POST", "/api/sandbox/" + m.ID + "/run"}, {"POST", "/api/sandbox/" + m.ID + "/trace"},
		{"GET", "/api/sandbox/" + m.ID + "/catalogue"}, {"GET", "/api/sandbox/" + m.ID + "/proposal?to=app:csic-shop"},
	} {
		if w := do(tc.method, tc.target, map[string]int{"request": 0}); w.Code != 200 {
			t.Errorf("%s %s: %d %s", tc.method, tc.target, w.Code, w.Body)
		}
	}
	w = do("POST", "/api/sandbox/"+m.ID+"/draft", map[string]any{"own": adminForm()})
	if w.Code != 200 || strings.Contains(w.Body.String(), `"error"`) {
		t.Errorf("draft: %d %s", w.Code, w.Body)
	}

	// Proposals from the mix: broad ones need broad; then they are the
	// token's proposals, never applied.
	propose := func(broad bool, keys ...string) []mixProposed {
		t.Helper()
		var a struct {
			Done []mixProposed `json:"done"`
		}
		w := do("POST", "/api/sandbox/"+m.ID+"/propose", map[string]any{"to": "app:csic-shop", "keys": keys, "reason": "the search box", "broad": broad})
		decode(t, w, &a)
		if w.Code != 200 || len(a.Done) != len(keys) {
			t.Fatalf("propose: %d %s", w.Code, w.Body)
		}
		return a.Done
	}
	// The changes go in the list's order: the rule off first.
	if done := propose(false, "skip:942200", "off:942100"); !strings.Contains(done[0].Error, "broad") || done[1].Error != "" || !done[1].Proposal {
		t.Errorf("without broad: %+v", done)
	}
	if done := propose(true, "off:942100"); done[0].Error != "" || !done[0].Proposal {
		t.Errorf("with broad: %+v", done)
	}
	list, _ := d.srv.control.pending("app:csic-shop")
	if len(list) != 2 || list[0].Via != "claude" || list[0].TokenID != st.ID || !list[0].Proposal || list[0].Broad || !list[1].Broad {
		t.Errorf("pending: %+v", list)
	}
	if c := changes(t, d.cfg.StateDir); c[len(c)-1].Via != "claude" || c[len(c)-1].Action != actionChangeProposed {
		t.Errorf("log: %+v", c[len(c)-1])
	}

	// Runs count as heavy.
	d.srv.tokens.buckets[st.ID].heavy.level = 0
	d.srv.tokens.buckets[st.ID].heavy.last = d.clock.now()
	if w := do("POST", "/api/sandbox/"+m.ID+"/run", struct{}{}); w.Code != http.StatusTooManyRequests {
		t.Errorf("heavy limit: %d %s", w.Code, w.Body)
	}
	if w := do("DELETE", "/api/sandbox/"+m.ID, nil); w.Code != 200 {
		t.Errorf("delete: %d %s", w.Code, w.Body)
	}
}
