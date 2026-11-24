package dashboard

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// ownCases are rules of the form, each with the request the Test tab
// writes for it, or why it writes none (N9). Each is added as own rule
// 1000 + its index.
var ownCases = []struct {
	name string
	form ownForm
	// text and client are the request written, or why says why there is
	// none.
	text, client, why string
}{
	{
		name: "a parameter of the query, as rule 1000 of the user meant",
		form: ownForm{Conditions: []ownCondition{{Place: "ARGS", Key: "user", Test: "contains", Value: `' admin OR "1" = "1"`}}},
		text: "GET /?user=%27+admin+OR+%221%22+%3D+%221%22 HTTP/1.1\nHost: localhost:8080\n",
	},
	{
		name: "a path and a header, for csic-shop",
		form: ownForm{Applications: []string{"csic-shop"}, Conditions: []ownCondition{
			{Place: "REQUEST_FILENAME", Test: "beginsWith", Value: "/admin"},
			{Place: "REQUEST_FILENAME", Test: "endsWith", Value: ".php"},
			{Place: "REQUEST_HEADERS", Key: "User-Agent", Test: "contains", Value: "evil scanner", IgnoreCase: true}}},
		text: "GET /admin.php HTTP/1.1\nHost: localhost:8080\nUser-Agent: evil scanner\n",
	},
	{
		name: "a client in a range",
		form: ownForm{Conditions: []ownCondition{{Place: "REMOTE_ADDR", Test: "ipMatch", Value: "10.0.0.0/8, 192.168.1.5"}}},
		text: "GET / HTTP/1.1\nHost: localhost:8080\n", client: "10.0.0.1",
	},
	{
		name: "a body",
		form: ownForm{Conditions: []ownCondition{{Place: "REQUEST_BODY", Test: "contains", Value: "drop table"}}},
		text: "POST / HTTP/1.1\nHost: localhost:8080\nContent-Type: application/x-www-form-urlencoded\nContent-Length: 10\n\ndrop table",
	},
	{
		name: "a method and a cookie",
		form: ownForm{Conditions: []ownCondition{
			{Place: "REQUEST_METHOD", Test: "streq", Value: "DELETE"},
			{Place: "REQUEST_COOKIES", Key: "session", Test: "beginsWith", Value: "debug-"}}},
		text: "DELETE / HTTP/1.1\nHost: localhost:8080\nCookie: session=debug-\n",
	},
	{
		name: "a parameter's name, one of the words",
		form: ownForm{Conditions: []ownCondition{{Place: "ARGS_NAMES", Test: "pm", Value: "debug trace"}}},
		text: "GET /?debug=1 HTTP/1.1\nHost: localhost:8080\n",
	},
	{
		name: "the path with the query, for requests of no application",
		form: ownForm{Applications: []string{"none"}, Conditions: []ownCondition{{Place: "REQUEST_URI", Test: "contains", Value: "/.env"}}},
		text: "GET /.env HTTP/1.1\nHost: no-application.invalid\n",
	},
	{
		name: "rule 1000 of the user as written: the path is a value without its /",
		form: ownForm{Conditions: []ownCondition{{Place: "REQUEST_FILENAME", Test: "streq", Value: `' admin OR "1" = "1"`}}},
		why:  "its condition on the path wants a value that does not start with /, which a request's path always does",
	},
	{
		name: "two values of one place",
		form: ownForm{Conditions: []ownCondition{
			{Place: "REQUEST_METHOD", Test: "streq", Value: "GET"},
			{Place: "REQUEST_METHOD", Test: "streq", Value: "POST"}}},
		why: "two of its conditions want different values of the method",
	},
	{
		name: "not",
		form: adminForm("csic-shop"),
		why:  `a condition has "not"`,
	},
	{
		name: "a regular expression",
		form: ownForm{Conditions: []ownCondition{{Place: "ARGS", Test: "rx", Value: "^[0-9]{6}$"}}},
		why:  "a condition tests a regular expression",
	},
}

// textOnly is an own rule the form can't show: its transformation is not
// one the form writes.
const textOnly = `SecRule ARGS "@contains <script" \
    "id:1099,\
    phase:2,\
    block,\
    msg:'Written by hand',\
    severity:'WARNING',\
    tag:'paranoia-level/1',\
    t:none,t:urlDecodeUni,\
    setvar:'tx.inbound_anomaly_score_pl1=+%{tx.warning_anomaly_score}'"
`

// ownConfig is a copy of csic-shop.json with ownCases and textOnly as its
// own rules.
func ownConfig(t *testing.T) string {
	t.Helper()
	path := idsCopy(t)
	var texts []string
	for i, c := range ownCases {
		f := c.form
		if f.Msg == "" {
			f.Msg, f.Severity = c.name, "CRITICAL"
		}
		text, err := ownText(1000+i, f)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		texts = append(texts, text)
	}
	texts = append(texts, textOnly)
	own := filepath.Join(filepath.Dir(path), "..", "own-rules", "csic-shop.conf")
	os.MkdirAll(filepath.Dir(own), 0o755)
	if err := os.WriteFile(own, []byte(strings.Join(texts, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(read(t, path)), &cfg); err != nil {
		t.Fatal(err)
	}
	cfg["own_rules"] = "../own-rules/csic-shop.conf"
	data, _ := json.MarshalIndent(cfg, "", "  ")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// N9: the Test tab writes a request from an own rule's conditions, the
// rule matches it, and the tab expects the rule; rules it can't write a
// request for say why.
func TestOwnRuleRequests(t *testing.T) {
	path := ownConfig(t)
	tt, err := newTester(path, []string{crsFirst}, "", time.Now)
	if err != nil {
		t.Fatal(err)
	}

	p := tt.page("")
	if p.OwnError != "" || len(p.Own) != len(ownCases)+1 || p.Own[0].ID != 1000 || p.Own[len(ownCases)].ID != 1099 ||
		!reflect.DeepEqual(p.Own[6].Applications, []string{"none"}) {
		t.Fatalf("the picker's own rules: %q %+v", p.OwnError, p.Own)
	}

	for i, c := range ownCases {
		id := 1000 + i
		ex, err := tt.ownExample(context.Background(), id)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if c.why != "" {
			if ex.Example != nil || ex.Why != c.why {
				t.Errorf("%s: why %q, example %+v", c.name, ex.Why, ex.Example)
			}
			continue
		}
		if ex.Example == nil {
			t.Errorf("%s: no request: %s", c.name, ex.Why)
			continue
		}
		if ex.Example.Text != c.text || ex.Example.Client != c.client || !ex.Example.Writable || !reflect.DeepEqual(ex.Example.ExpectIDs, []int{id}) {
			t.Errorf("%s: wrote %q from %q, expects %v", c.name, ex.Example.Text, ex.Example.Client, ex.Example.ExpectIDs)
		}
		// The rule matches the request, as the tab runs it.
		a, err := tt.run(context.Background(), testRequest{Config: 0, Text: ex.Example.Text, Client: ex.Example.Client}, "")
		if err != nil || !matched(a, id) {
			t.Errorf("%s: rule %d does not match: %v", c.name, id, err)
		}
	}

	if ex, err := tt.ownExample(context.Background(), 1099); err != nil || ex.Example != nil || ex.Why != "it is written as text" || ex.Msg != "Written by hand" {
		t.Errorf("a rule written as text: %v %+v", err, ex)
	}
	var te *testError
	if _, err := tt.ownExample(context.Background(), 1200); err == nil || !asTestError(err, &te) || te.status != http.StatusNotFound {
		t.Errorf("a rule that is not there: %v", err)
	}

	// Without the IDS's configuration there are no own rules to choose.
	other, _ := newTester("", []string{path}, "", time.Now)
	if p := other.page(""); len(p.Own) != 0 {
		t.Errorf("own rules of a configuration that is not the IDS's: %+v", p.Own)
	}
	if _, err := other.ownExample(context.Background(), 1000); err == nil || !asTestError(err, &te) || te.status != http.StatusNotFound {
		t.Errorf("own rules without the IDS's configuration: %v", err)
	}
}

func matched(a testAnswer, id int) bool {
	for _, f := range a.Result.Findings {
		if f.RuleID == id {
			return true
		}
	}
	return false
}

func asTestError(err error, te **testError) bool {
	e, ok := err.(*testError)
	*te = e
	return ok
}

// The tab's own-rule answer, by role.
func TestOwnRuleRequestAPI(t *testing.T) {
	d, sessions, _ := controlDashboard(t)
	password, err := AddUser(d.cfg.StateDir, "vera", RoleViewer)
	if err != nil {
		t.Fatal(err)
	}
	sessions[RoleViewer] = d.login(t, "vera", password)
	path := ownConfig(t)
	if d.srv.test, err = newTester(path, nil, "", d.clock.now); err != nil {
		t.Fatal(err)
	}
	var p testPage
	decode(t, d.do("GET", "/api/test", nil, sessions[RoleAnalyst]), &p)
	if len(p.Own) != len(ownCases)+1 {
		t.Errorf("the page's own rules: %+v", p.Own)
	}
	w := d.do("GET", "/api/test/own/1000", nil, sessions[RoleAnalyst])
	var ex testOwnExample
	decode(t, w, &ex)
	if w.Code != 200 || ex.Rule != 1000 || ex.Example == nil || ex.Example.Text != ownCases[0].text {
		t.Errorf("rule 1000: %d %s", w.Code, w.Body)
	}
	for _, c := range []struct {
		url    string
		role   string
		status int
	}{
		{"/api/test/own/1000", RoleViewer, http.StatusForbidden},
		{"/api/test/own/1200", RoleAnalyst, http.StatusNotFound},
		{"/api/test/own/x", RoleAnalyst, http.StatusBadRequest},
	} {
		if w := d.do("GET", c.url, nil, sessions[c.role]); w.Code != c.status {
			t.Errorf("%s as %s: %d, want %d: %s", c.url, c.role, w.Code, c.status, w.Body)
		}
	}
}
