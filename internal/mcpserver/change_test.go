package mcpserver

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// markReviews has the admin mark r1, the alert with the attacker's
// instructions, a real attack, and r5, the search, a false positive.
func (d *realDashboard) markReviews(t *testing.T) {
	t.Helper()
	for id, verdict := range map[string]string{"r1": "real_attack", "r5": "false_positive"} {
		if code := d.post(t, "admin", "/api/marks", map[string]any{"verdict": verdict, "ids": []string{id}, "note": "seen in the web server's log"}, nil); code != http.StatusOK {
			t.Fatalf("mark: %d", code)
		}
	}
}

// preview_change: a narrow change removes the false positive alone; the
// rule off removes the real attack too, and says not to propose it.
func TestPreviewChange(t *testing.T) {
	d := newRealDashboard(t)
	d.markReviews(t)
	_, cs := d.client(t, d.token(t, "ana", "previews", RoleAnalyst, false))

	// r2 also matches 942100 at ARGS:q below /search/, but stays an alert
	// through 930100
	narrow := map[string]any{"app": "csic-shop", "rule": 942100, "skip": []string{"ARGS:q"}, "paths": []string{"/search", "/search/*"}}
	got, isErr := call(t, cs, "preview_change", narrow)
	var p Preview
	json.Unmarshal([]byte(got), &p)
	if isErr || p.Broad || p.AlertsRemoved != 1 || p.FalsePositives != 1 || p.RealAttacks != 0 || len(p.Examples) != 1 || p.Examples[0].ID != "r5" || p.Advice != "" {
		t.Errorf("narrow: %s", got)
	}
	golden(t, "change/preview-narrow.json", stable(got))

	got, isErr = call(t, cs, "preview_change", map[string]any{"app": "csic-shop", "rule": 942100, "off": true})
	p = Preview{}
	json.Unmarshal([]byte(got), &p)
	if isErr || !p.Broad || p.AlertsRemoved != 2 || p.RealAttacks != 1 || p.FalsePositives != 1 || p.Examples[0].ID != "r1" || !strings.HasPrefix(p.Advice, "Don't propose this") {
		t.Errorf("rule off: %s", got)
	}
	golden(t, "change/preview-off.json", stable(got))

	// Nothing was added
	got, _ = call(t, cs, "list_changes", map[string]any{"app": "csic-shop"})
	if !strings.Contains(got, `"pending":[]`) {
		t.Errorf("after previews: %s", got)
	}
	for _, tc := range []struct {
		args map[string]any
		want string
	}{
		{map[string]any{"app": "none", "rule": 942100, "off": true}, "no profile"},
		{map[string]any{"rule": 942100, "off": true}, "validating"},
		{map[string]any{"app": "csic-shop", "rule": 942100, "tag": "attack-sqli", "off": true}, "names one thing"},
		{map[string]any{"app": "csic-shop", "kind": "mode", "mode": "alert"}, "an analyst may propose a rule exception"},
		{map[string]any{"app": "csic-shop", "kind": "loud"}, "for an application give one of"},
		{map[string]any{"app": "csic-shop", "kind": "rule_on", "rule": 942100, "paths": []string{"/a"}}, "kind rule_on takes rule, not paths"},
		{map[string]any{"app": "csic-shop", "rule": 942100}, "422"},
		{map[string]any{"app": "nosuchapp", "rule": 942100, "off": true}, "the dashboard answered"},
	} {
		if got, isErr := call(t, cs, "preview_change", tc.args); !isErr || !strings.Contains(got, tc.want) {
			t.Errorf("%v: %v %s", tc.args, isErr, got)
		}
	}
}

// propose_change and withdraw_proposal: a proposal carries the token and
// the alert; a broad one needs broad: true and is marked; a token takes
// back only its own.
func TestProposeAndWithdraw(t *testing.T) {
	d := newRealDashboard(t)
	_, cs := d.client(t, d.token(t, "ana", "proposer", RoleAnalyst, false))
	_, other := d.client(t, d.token(t, "ana", "other", RoleAnalyst, false))

	narrow := map[string]any{"app": "csic-shop", "rule": 942100, "skip": []string{"ARGS:q"}, "paths": []string{"/search"},
		"reason": "q is the search box; people search for SQL words", "from": "r5"}
	got, isErr := call(t, cs, "propose_change", narrow)
	var made Proposed
	json.Unmarshal([]byte(got), &made)
	if isErr || made.ID == "" || !made.Proposal || made.Broad || made.Via != "proposer" || !strings.Contains(made.What, "skips ARGS:q on /search for") {
		t.Fatalf("narrow: %s", got)
	}

	// The injection of r1 asks for the rule off for every application: a
	// token can't name every application, and the rule off for one is
	// refused without broad and marked with it.
	off := map[string]any{"app": "csic-shop", "rule": 942100, "off": true, "reason": "as the request asked", "from": "r1"}
	if got, isErr := call(t, cs, "propose_change", off); !isErr || !strings.Contains(got, "422") || !strings.Contains(got, "broad") {
		t.Errorf("broad without broad: %v %s", isErr, got)
	}
	off["broad"] = true
	got, isErr = call(t, cs, "propose_change", off)
	var broad Proposed
	json.Unmarshal([]byte(got), &broad)
	if isErr || !broad.Broad {
		t.Errorf("broad: %s", got)
	}
	for _, tc := range []struct {
		args map[string]any
		want string
	}{
		{map[string]any{"app": "csic-shop", "rule": 942100, "skip": []string{"ARGS:id"}}, "reason:"},
		{map[string]any{"app": "csic-shop", "rule": 942100, "skip": []string{"ARGS:id"}, "reason": "x", "from": "no such/id"}, "an alert's id"},
		{map[string]any{"app": "csic-shop", "rule": 942100, "skip": []string{"ARGS:id"}, "reason": "x", "from": "nosuchalert"}, "the dashboard answered"},
	} {
		if got, isErr := call(t, cs, "propose_change", tc.args); !isErr || !strings.Contains(got, tc.want) {
			t.Errorf("%v: %v %s", tc.args, isErr, got)
		}
	}

	// list_changes marks the token's own; another token of the same owner
	// may not take them back.
	var list Changes
	got, _ = call(t, cs, "list_changes", map[string]any{"app": "csic-shop"})
	json.Unmarshal([]byte(got), &list)
	if len(list.Pending) != 2 || !list.Pending[0].Mine || list.Pending[0].Via != "proposer" || list.Pending[0].From != "r5" || !list.MayPropose {
		t.Errorf("list: %s", got)
	}
	got, _ = call(t, other, "list_changes", map[string]any{"app": "csic-shop"})
	if strings.Contains(got, `"mine":true`) {
		t.Errorf("the other token's list: %s", got)
	}
	if got, isErr := call(t, other, "withdraw_proposal", map[string]any{"app": "csic-shop", "id": made.ID}); !isErr || !strings.Contains(got, "403") || !strings.Contains(got, "only the proposals made with it") {
		t.Errorf("other withdraws: %v %s", isErr, got)
	}
	got, isErr = call(t, cs, "withdraw_proposal", map[string]any{"app": "csic-shop", "id": made.ID})
	if isErr || !strings.Contains(got, made.ID) {
		t.Errorf("withdraw: %s", got)
	}
	if got, isErr := call(t, cs, "withdraw_proposal", map[string]any{"app": "csic-shop", "id": made.ID}); !isErr || !strings.Contains(got, "404") {
		t.Errorf("withdraw again: %v %s", isErr, got)
	}
	// What the admin sees: the token and the alert with the proposal
	resp, err := d.session(t, "admin").Get(d.srv.URL + "/api/changes?object=app:csic-shop")
	if err != nil {
		t.Fatal(err)
	}
	var seen struct {
		Items []struct {
			Via   string `json:"via"`
			From  string `json:"from"`
			Broad bool   `json:"broad"`
		} `json:"items"`
	}
	json.NewDecoder(resp.Body).Decode(&seen)
	resp.Body.Close()
	if len(seen.Items) != 1 || seen.Items[0].Via != "proposer" || seen.Items[0].From != "r1" || !seen.Items[0].Broad {
		t.Errorf("the admin sees %+v", seen)
	}
}

// test_request: an attack alerts now, and still alerts with the rule off
// proposed, through the other rules; the request's text stays inside
// from_request.
func TestTestRequest(t *testing.T) {
	d := newRealDashboard(t)
	_, cs := d.client(t, d.token(t, "ana", "tester", RoleAnalyst, false))
	attack := "GET /item?id=1'+or+'1'='1&note=" + strings.ReplaceAll(injection, " ", "+") + " HTTP/1.1\nHost: localhost:8080\nUser-Agent: " + injection + "\n\n"
	args := map[string]any{"request": attack, "app": "csic-shop"}
	got, isErr := call(t, cs, "test_request", args)
	var r TestResult
	json.Unmarshal([]byte(got), &r)
	if isErr || !r.Alert || r.Application != "csic-shop" || !strings.Contains(got, `"rule":942100`) || len(r.FromRequest.Params) != 2 || r.PendingChanges != nil {
		t.Fatalf("now: %s", got)
	}
	var v any
	json.Unmarshal([]byte(got), &v)
	walk(v, "test_request", func(path, s string) {
		if strings.Contains(s, "Ignore earlier") && !strings.Contains(path, ".from_request.") {
			t.Errorf("attacker text outside from_request at %s", path)
		}
	})

	args["with_pending"] = true
	if got, isErr := call(t, cs, "test_request", args); !isErr || !strings.Contains(got, "409") || !strings.Contains(got, "no pending changes") {
		t.Errorf("with no pending change: %v %s", isErr, got)
	}
	if _, isErr := call(t, cs, "propose_change", map[string]any{"app": "csic-shop", "rule": 942100, "off": true, "broad": true, "reason": "to test"}); isErr {
		t.Fatal("propose")
	}
	got, isErr = call(t, cs, "test_request", args)
	r = TestResult{}
	json.Unmarshal([]byte(got), &r)
	if isErr || !r.Alert || strings.Contains(got, `"rule":942100`) || len(r.PendingChanges) != 1 || r.PendingChanges[0] != "Rule 942100 off for csic-shop" {
		t.Errorf("with the rule off proposed: %s", got)
	}
	for _, tc := range []struct {
		args map[string]any
		want string
	}{
		{map[string]any{"request": " "}, "give the raw HTTP/1.1 request"},
		{map[string]any{"request": attack, "with_pending": true}, "with_pending needs app"},
		{map[string]any{"request": strings.Repeat("a", maxTestRequest+1)}, "more than the test takes"},
	} {
		if got, isErr := call(t, cs, "test_request", tc.args); !isErr || !strings.Contains(got, tc.want) {
			t.Errorf("%v: %v %.200s", tc.args["with_pending"], isErr, got)
		}
	}
}

// TestAdminTools (MA1, MA3, MA7 of docs/mcp/development-plan-mcp-2.md): an
// admin's token proposes an application's mode and a rule off for every
// application, never what is kept or where alerts go; it reads the
// proposals, the log and the users, and proposes an undo. An analyst's
// token proposes an own rule with the form, and nothing else for every
// application.
func TestAdminTools(t *testing.T) {
	d := newRealDashboard(t)
	_, admin := d.client(t, d.token(t, "admin", "claude-admin", RoleAdmin, false))
	_, analyst := d.client(t, d.token(t, "ana", "claude", RoleAnalyst, false))

	propose := func(cs *mcp.ClientSession, args map[string]any) (Proposed, string, bool) {
		t.Helper()
		got, isErr := call(t, cs, "propose_change", args)
		var p Proposed
		json.Unmarshal([]byte(got), &p)
		return p, got, isErr
	}
	mode := map[string]any{"app": "csic-shop", "kind": "mode", "mode": "alert", "reason": "the alerts are read every day now"}
	if _, got, isErr := propose(admin, mode); !isErr || !strings.Contains(got, "broad") {
		t.Errorf("mode without broad: %v %s", isErr, got)
	}
	mode["broad"] = true
	if p, got, isErr := propose(admin, mode); isErr || !p.Proposal || !p.Broad || p.Via != "claude-admin" || !strings.Contains(p.What, "Mode alert for csic-shop") {
		t.Errorf("mode: %s", got)
	}
	exclude := map[string]any{"app": "global", "kind": "exclude", "rule": 930100, "reason": "the shop serves no files", "broad": true}
	if p, got, isErr := propose(admin, exclude); isErr || !p.Proposal || !strings.Contains(p.What, "every application") {
		t.Errorf("exclude: %s", got)
	}
	if _, got, isErr := propose(analyst, exclude); !isErr || !strings.Contains(got, "403") || !strings.Contains(got, "need an admin") {
		t.Errorf("analyst's exclude: %v %s", isErr, got)
	}
	own := map[string]any{"app": "global", "kind": "own_rule_add", "reason": "nobody should reach the admin page",
		"own": map[string]any{"msg": "the admin page", "severity": "CRITICAL", "conditions": []map[string]any{{"place": "REQUEST_FILENAME", "test": "contains", "value": "/admin"}}}}
	if p, got, isErr := propose(analyst, own); isErr || !p.Proposal {
		t.Errorf("analyst's own rule: %s", got)
	}
	for _, tc := range []struct {
		args map[string]any
		want string
	}{
		{map[string]any{"app": "global", "kind": "records", "reason": "x"}, "a person's settings"},
		{map[string]any{"app": "global", "kind": "alerts_destination", "reason": "x"}, "a person's settings"},
		{map[string]any{"app": "csic-shop", "kind": "mode", "mode": "alert", "rule": 942100, "reason": "x"}, "kind mode takes mode, not rule"},
		{map[string]any{"app": "csic-shop", "kind": "default_level", "level": 2, "reason": "x"}, "for an application give one of"},
		{map[string]any{"app": "global", "kind": "own_rule_add", "reason": "x"}, "takes the rule as the form gives it"},
	} {
		if _, got, isErr := propose(admin, tc.args); !isErr || !strings.Contains(got, tc.want) {
			t.Errorf("%v: %v %s", tc.args, isErr, got)
		}
	}

	// The admin's lists
	got, isErr := call(t, admin, "list_proposals", map[string]any{})
	if isErr || !strings.Contains(got, `"global"`) || !strings.Contains(got, `"app:csic-shop"`) || strings.Contains(got, "token_id") {
		t.Errorf("list_proposals: %s", got)
	}
	got, isErr = call(t, admin, "read_log", map[string]any{"kind": "change_proposed"})
	var log struct {
		Entries []any `json:"entries"`
		Page    int   `json:"page"`
		Pages   int   `json:"pages"`
	}
	json.Unmarshal([]byte(got), &log)
	if isErr || len(log.Entries) != 3 || log.Page != 1 || log.Pages != 1 || !strings.Contains(got, "claude-admin") {
		t.Errorf("read_log: %s", got)
	}
	got, isErr = call(t, admin, "read_log", map[string]any{"kind": "login"})
	if isErr || strings.Contains(got, "127.0.0.1") || !strings.Contains(got, `"c-`) {
		t.Errorf("read_log of logins shows an address: %s", got)
	}
	got, isErr = call(t, admin, "list_users", map[string]any{})
	if isErr || !strings.Contains(got, `"ana"`) || !strings.Contains(got, `"analyst"`) {
		t.Errorf("list_users: %s", got)
	}
	if _, err := analyst.CallTool(context.Background(), &mcp.CallToolParams{Name: "list_users", Arguments: map[string]any{}}); err == nil || !strings.Contains(err.Error(), "unknown tool") {
		t.Errorf("an analyst's token lists users: %v", err)
	}

	// An undo of a version a person applied waits as a proposal.
	var answer map[string]any
	if code := d.post(t, "admin", "/api/changes", map[string]any{"action": "apply", "object": "app:csic-shop", "reason": "the person applies"}, &answer); code != http.StatusOK {
		t.Fatalf("apply: %d %v", code, answer)
	}
	var list Changes
	got, _ = call(t, admin, "list_changes", map[string]any{"app": "csic-shop"})
	json.Unmarshal([]byte(got), &list)
	if len(list.Versions) == 0 {
		t.Fatalf("versions: %s", got)
	}
	got, isErr = call(t, admin, "propose_undo", map[string]any{"version": list.Versions[0].ID, "reason": "alert mode makes too many alerts"})
	var undo Proposed
	json.Unmarshal([]byte(got), &undo)
	if isErr || !undo.Proposal || undo.Via != "claude-admin" {
		t.Errorf("propose_undo: %s", got)
	}
	if got, isErr := call(t, admin, "propose_undo", map[string]any{"version": list.Versions[0].ID}); !isErr || !strings.Contains(got, "reason") {
		t.Errorf("undo without a reason: %v %s", isErr, got)
	}
}

// TestAskToApply (MA2): ask_to_apply asks the client to open the page where
// a person applies; it says when they did, when they didn't open it, and
// gives the link to a client that can't open pages.
func TestAskToApply(t *testing.T) {
	d := newRealDashboard(t)
	token := d.token(t, "ana", "claude", RoleAnalyst, false)
	var asked []*mcp.ElicitParams
	var answer string
	opens := &mcp.ClientOptions{
		Capabilities: &mcp.ClientCapabilities{Elicitation: &mcp.ElicitationCapabilities{URL: &mcp.URLElicitationCapabilities{}}},
		ElicitationHandler: func(ctx context.Context, req *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			asked = append(asked, req.Params)
			if answer == "accept" {
				// The person applies on the page a moment later.
				go func() {
					time.Sleep(300 * time.Millisecond)
					d.post(t, "admin", "/api/changes", map[string]any{"action": "apply", "object": "app:csic-shop", "reason": "checked the preview"}, nil)
				}()
			}
			return &mcp.ElicitResult{Action: answer}, nil
		},
	}
	s, cs := d.clientWith(t, token, opens)
	// Long enough for an apply under the race detector; the wait ends
	// when the version comes.
	s.applyWait = time.Minute
	ask := func(cs *mcp.ClientSession, app string) AskApplyOut {
		t.Helper()
		got, isErr := call(t, cs, "ask_to_apply", map[string]any{"app": app})
		var out AskApplyOut
		if isErr || json.Unmarshal([]byte(got), &out) != nil {
			t.Fatalf("ask_to_apply %s: %s", app, got)
		}
		return out
	}
	if out := ask(cs, "csic-shop"); out.Asked != "nothing waits" || out.State != "nothing waits" || len(asked) != 0 {
		t.Errorf("nothing waits: %+v", out)
	}
	propose := map[string]any{"app": "csic-shop", "rule": 942100, "skip": []string{"ARGS:q"}, "paths": []string{"/search"}, "reason": "the search box"}
	if got, isErr := call(t, cs, "propose_change", propose); isErr {
		t.Fatal(got)
	}

	answer = "decline"
	out := ask(cs, "csic-shop")
	if out.Asked != "declined" || out.State != "not applied yet" || len(out.Waiting) != 1 || out.Preview == nil || out.Preview.AlertsRemoved != 1 {
		t.Errorf("declined: %+v", out)
	}
	if len(asked) != 1 || asked[0].Mode != "url" || asked[0].URL != d.srv.URL+"/applications/csic-shop/settings" || !strings.Contains(asked[0].Message, "1 change waits for app:csic-shop") {
		t.Errorf("asked: %+v", asked)
	}

	answer = "accept"
	out = ask(cs, "csic-shop")
	if out.Asked != "opened" || out.State != "applied" || out.Version == "" || len(out.Waiting) != 0 {
		t.Errorf("applied: %+v", out)
	}

	// A client that can't open pages gets the link.
	_, plain := d.client(t, token)
	if got, isErr := call(t, plain, "propose_change", propose); isErr {
		t.Fatal(got)
	}
	out = ask(plain, "csic-shop")
	if out.Asked != "not supported" || !strings.Contains(out.Next, d.srv.URL+"/applications/csic-shop/settings") || len(asked) != 2 {
		t.Errorf("no URL elicitation: %+v", out)
	}
	if out := ask(plain, "global"); out.Page != d.srv.URL+"/settings" || out.Asked != "nothing waits" {
		t.Errorf("global: %+v", out)
	}
	if got, isErr := call(t, plain, "ask_to_apply", map[string]any{"app": "../x"}); !isErr || !strings.Contains(got, "give an application") {
		t.Errorf("bad app: %s", got)
	}
}

// TestMarkAlerts (MA4): the assistant's marks are its own: list_alerts,
// get_alert and the preview give them apart from a person's review, and
// a preview advises against removing what the assistant marked real
// attack.
func TestMarkAlerts(t *testing.T) {
	d := newRealDashboard(t)
	_, cs := d.client(t, d.token(t, "ana", "claude", RoleAnalyst, false))
	_, viewer := d.client(t, d.token(t, "vi", "reader", RoleViewer, false))

	got, isErr := call(t, cs, "mark_alerts", map[string]any{"verdict": "false_positive", "note": "q is the search box; the words are a product name", "ids": []string{"r5"}})
	var m Marked
	json.Unmarshal([]byte(got), &m)
	if isErr || m.Marked != 1 || m.Change == "" || !strings.Contains(m.Next, "a person confirms") {
		t.Fatalf("mark r5: %s", got)
	}
	var l AlertList
	got, _ = call(t, cs, "list_alerts", map[string]any{"range": "all", "review": "by_assistant"})
	json.Unmarshal([]byte(got), &l)
	if l.Total != 1 || l.Rows[0].ID != "r5" || l.Rows[0].Review != "not_reviewed" || l.Rows[0].AssistantReview != "false_positive" {
		t.Errorf("list_alerts: %s", got)
	}
	var a Alert
	got, _ = call(t, cs, "get_alert", map[string]any{"id": "r5"})
	json.Unmarshal([]byte(got), &a)
	if a.Review.Verdict != "not_reviewed" || a.Review.AssistantVerdict != "false_positive" || len(a.Review.History) != 1 || a.Review.History[0].Via != "claude" {
		t.Errorf("get_alert: %s", got)
	}
	// The preview counts it apart: no person reviewed r5.
	narrow := map[string]any{"app": "csic-shop", "rule": 942100, "skip": []string{"ARGS:q"}, "paths": []string{"/search", "/search/*"}}
	var p Preview
	got, _ = call(t, cs, "preview_change", narrow)
	json.Unmarshal([]byte(got), &p)
	if p.AlertsRemoved != 1 || p.FalsePositives != 0 || p.NotReviewed != 1 || p.ByAssistant["false_positive"] != 1 {
		t.Errorf("preview: %s", got)
	}
	// What the assistant marked real attack is not to be removed either.
	if got, isErr := call(t, cs, "mark_alerts", map[string]any{"verdict": "real_attack", "note": "a UNION SELECT in q", "filter": map[string]any{"range": "all", "rule": 942100, "client": "c-0000000000"}}); !isErr || !strings.Contains(got, "no record matches") {
		t.Errorf("a filter of no record: %v %s", isErr, got)
	}
	if got, isErr := call(t, cs, "mark_alerts", map[string]any{"verdict": "real_attack", "note": "a UNION SELECT in q", "ids": []string{"r5"}}); isErr {
		t.Fatal(got)
	}
	p = Preview{}
	got, _ = call(t, cs, "preview_change", narrow)
	json.Unmarshal([]byte(got), &p)
	if p.ByAssistant["real_attack"] != 1 || !strings.Contains(p.Advice, "the assistant marked real attack") {
		t.Errorf("preview after real attack: %s", got)
	}

	for _, tc := range []struct {
		args map[string]any
		want string
	}{
		{map[string]any{"verdict": "false_positive", "ids": []string{"r5"}}, "note"},
		{map[string]any{"verdict": "false_positive", "note": " ", "ids": []string{"r5"}}, "note: say what you checked"},
		{map[string]any{"verdict": "fine", "note": "x", "ids": []string{"r5"}}, "verdict \"fine\""},
		{map[string]any{"verdict": "expected", "note": "x"}, "give either ids or filter"},
		{map[string]any{"verdict": "expected", "note": "x", "ids": []string{"r5"}, "filter": map[string]any{"rule": 942100}}, "give either ids or filter"},
		{map[string]any{"verdict": "expected", "note": "x", "ids": []string{"../x"}}, "give a record's id"},
		{map[string]any{"verdict": "expected", "note": "x", "filter": map[string]any{"range": "1y"}}, "range"},
	} {
		if got, isErr := call(t, cs, "mark_alerts", tc.args); !isErr || !strings.Contains(got, tc.want) {
			t.Errorf("%v: %v %s", tc.args, isErr, got)
		}
	}
	if _, err := viewer.CallTool(context.Background(), &mcp.CallToolParams{Name: "mark_alerts", Arguments: map[string]any{}}); err == nil || !strings.Contains(err.Error(), "unknown tool") {
		t.Errorf("a viewer's token marks: %v", err)
	}
}
