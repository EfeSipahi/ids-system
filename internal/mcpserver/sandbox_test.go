package mcpserver

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// TestSandboxTools (MA5 of docs/mcp/development-plan-mcp-2.md): the
// assistant makes a mix of one CRS file, adds requests and a skip, runs
// and traces it, writes drafts, lists the changes it gives and proposes
// one. A person's mix is copied, never changed. Request texts stay inside
// from_request.
func TestSandboxTools(t *testing.T) {
	d := newRealDashboard(t)
	_, cs := d.client(t, d.token(t, "ana", "claude", RoleAnalyst, false))
	result := func(tool string, args map[string]any) map[string]any {
		t.Helper()
		got, isErr := call(t, cs, tool, args)
		if isErr {
			t.Fatalf("%s: %s", tool, got)
		}
		var m map[string]any
		json.Unmarshal([]byte(got), &m)
		return m
	}

	list := result("list_mixes", map[string]any{})
	if configs, _ := list["configs"].([]any); len(configs) == 0 {
		t.Fatalf("list_mixes: %v", list)
	}
	made := result("make_mix", map[string]any{"name": "search", "from": "file:942"})
	id, _ := made["id"].(string)
	if made["rules"].(float64) == 0 {
		t.Fatalf("make_mix: %v", made)
	}
	mix := map[string]any{"mix": id}
	with := func(more map[string]any) map[string]any {
		m := map[string]any{"mix": id}
		for k, v := range more {
			m[k] = v
		}
		return m
	}

	union := "GET /item?id=1'+union+select+1,2-- HTTP/1.1\nHost: localhost:8080\nUser-Agent: test\n\n"
	search := "GET /search?q=select+the+best+union+jack HTTP/1.1\nHost: localhost:8080\nUser-Agent: test\n\n"
	edited := result("edit_mix", with(map[string]any{
		"add_requests": []map[string]any{
			{"name": "union", "text": union, "expect": "alert", "expect_ids": []int{942100}},
			{"name": "search box", "text": search, "expect": "no alert", "client": "192.0.2.10"},
		},
		"skips": map[string][]string{"942100": {"ARGS:q"}}, "threshold": 5,
	}))
	if edited["requests"].(float64) != 2 {
		t.Fatalf("edit_mix: %v", edited)
	}
	got, _ := call(t, cs, "get_mix", mix)
	var m MixOut
	json.Unmarshal([]byte(got), &m)
	if !m.Mine || m.Via != "claude" || len(m.Requests) != 2 || m.Requests[1].Number != 2 || m.Requests[1].FromRequest.Text != search || m.Skips["942100"][0] != "ARGS:q" {
		t.Fatalf("get_mix: %s", got)
	}
	if strings.Contains(strings.ReplaceAll(got, m.Requests[0].FromRequest.Text, ""), "union") && !strings.Contains(got, `"name":"union"`) {
		t.Errorf("request text outside from_request: %s", got)
	}

	// The run: both give what they should.
	run := result("run_mix", mix)
	rows, _ := run["rows"].([]any)
	if len(rows) != 2 {
		t.Fatalf("run_mix: %v", run)
	}
	for _, r := range rows {
		row := r.(map[string]any)
		fr, _ := row["from_request"].(map[string]any)
		if row["met"] != true || fr == nil || row["name"] != nil {
			t.Errorf("a row: %v", row)
		}
	}
	// The mix's id and the time it took change from run to run.
	run["mix"], run["millis"] = "MIX", 0
	golden(t, "sandbox/run_mix.json", stable(mustJSON(run)))

	// The trace of the union, with 942100's values.
	trace := result("trace_mix_request", with(map[string]any{"request": 1, "rule": 942100}))
	rule, _ := trace["rule"].(map[string]any)
	if rule == nil || rule["outcome"] != "matched" {
		t.Fatalf("trace: %v", trace)
	}
	if s := mustJSON(trace); strings.Contains(strings.ReplaceAll(s, `"from_request"`, ""), `"value"`) && !strings.Contains(s, `"from_request":{"value"`) && !strings.Contains(s, `"value":`) {
		t.Errorf("trace values: %s", s)
	}
	for _, f := range trace["findings"].([]any) {
		if _, ok := f.(map[string]any)["matched"]; ok {
			t.Errorf("a finding's matched value outside from_request: %v", f)
		}
	}
	if _, isErr := call(t, cs, "trace_mix_request", with(map[string]any{"request": 3})); !isErr {
		t.Error("a request the mix doesn't have")
	}

	// Drafts: with the form, and as text.
	form := map[string]any{"msg": "the admin page", "severity": "CRITICAL", "conditions": []map[string]any{{"place": "REQUEST_FILENAME", "test": "contains", "value": "/admin"}}}
	byForm := result("draft_rule", with(map[string]any{"own": form}))
	if byForm["by_form"] != true || byForm["rule"].(float64) == 0 {
		t.Fatalf("draft by form: %v", byForm)
	}
	// Two places at once: the form can't write it, so it stays text.
	text := `SecRule REQUEST_FILENAME|ARGS "@contains /backup" "id:99990,phase:2,block,msg:'a backup',severity:'CRITICAL',setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}'"`
	if got, isErr := call(t, cs, "draft_rule", with(map[string]any{"text": text})); isErr || !strings.Contains(got, `"by_form":false`) {
		t.Errorf("draft as text: %s", got)
	}
	if got, isErr := call(t, cs, "draft_rule", with(map[string]any{"text": "SecRule nothing"})); !isErr || !strings.Contains(got, "can't be kept") {
		t.Errorf("a broken draft: %v %s", isErr, got)
	}

	cat := result("mix_catalogue", with(map[string]any{"group": "942", "kind": "mixable"}))
	if rows := cat["rules"].([]any); len(rows) != 50 || cat["rows_in_all"].(float64) < 50 || len(cat["drafts"].([]any)) != 2 {
		t.Errorf("mix_catalogue: %d rows of %v, drafts %v", len(rows), cat["rows_in_all"], cat["drafts"])
	}
	for _, r := range cat["rules"].([]any) {
		if r := r.(map[string]any); r["group"] != "942" || r["kind"] != "mixable" {
			t.Errorf("a rule of the catalogue: %v", r)
		}
	}
	if _, isErr := call(t, cs, "mix_catalogue", with(map[string]any{"kind": "detection"})); !isErr {
		t.Error("a kind that doesn't exist")
	}

	// The changes for the shop: the skip, and the drafts as own rules; the
	// text draft can't be proposed with a token.
	changes := result("mix_changes", with(map[string]any{"to": "csic-shop"}))
	if first := changes["changes"].([]any)[0].(map[string]any); first["group"] != "skip" || changes["groups"].(map[string]any)["off"].(float64) < 100 {
		t.Errorf("skips and drafts come first: %v", first)
	}
	if offs := result("mix_changes", with(map[string]any{"to": "csic-shop", "group": "off", "page": 2})); offs["page"].(float64) != 2 || len(offs["changes"].([]any)) != 50 {
		t.Errorf("a page of the rules off: %v", offs["page"])
	}
	var skipKey string
	textCannot := false
	for _, c := range changes["changes"].([]any) {
		ch := c.(map[string]any)
		if strings.HasPrefix(ch["key"].(string), "skip:942100") {
			skipKey = ch["key"].(string)
		}
		if ch["key"] == "draft:99990" && strings.Contains(ch["cannot"].(string), "as text") {
			textCannot = true
		}
	}
	if skipKey == "" || !textCannot {
		t.Fatalf("mix_changes: %v", changes)
	}
	if got, isErr := call(t, cs, "propose_mix_changes", with(map[string]any{"to": "csic-shop", "keys": []string{skipKey}})); !isErr || !strings.Contains(got, "reason") {
		t.Errorf("without a reason: %s", got)
	}
	proposed := result("propose_mix_changes", with(map[string]any{"to": "csic-shop", "keys": []string{skipKey}, "reason": "the search box takes words such as union"}))
	done := proposed["done"].([]any)[0].(map[string]any)
	if done["proposal"] != true || done["error"] != nil {
		t.Errorf("propose: %v", proposed)
	}
	var cl Changes
	got, _ = call(t, cs, "list_changes", map[string]any{"app": "csic-shop"})
	json.Unmarshal([]byte(got), &cl)
	if len(cl.Pending) != 1 || !cl.Pending[0].Mine || cl.Pending[0].Via != "claude" {
		t.Errorf("list_changes: %s", got)
	}

	// A person's mix: copied, never changed.
	var theirs struct {
		ID string `json:"id"`
	}
	if code := d.post(t, "ana", "/api/sandbox", map[string]string{"name": "ana's", "from": "empty"}, &theirs); code != http.StatusOK {
		t.Fatalf("ana's mix: %d", code)
	}
	for tool, args := range map[string]map[string]any{
		"edit_mix":   {"mix": theirs.ID, "name": "mine now"},
		"delete_mix": {"mix": theirs.ID},
	} {
		if got, isErr := call(t, cs, tool, args); !isErr || !strings.Contains(got, "copy:"+theirs.ID) || strings.Contains(got, "don't try another way") {
			t.Errorf("%s of ana's mix: %v %s", tool, isErr, got)
		}
	}
	if got, isErr := call(t, cs, "edit_mix", map[string]any{"mix": theirs.ID, "add_rules": []int{942100}}); !isErr || !strings.Contains(got, "copy:"+theirs.ID) {
		t.Errorf("ana's mix's rules: %s", got)
	}
	if copied := result("make_mix", map[string]any{"from": "copy:" + theirs.ID}); copied["name"] != "ana's (copy)" {
		t.Errorf("copy: %v", copied)
	}
	for _, args := range []map[string]any{{"mix": "../x"}, {"mix": "abc"}} {
		if got, isErr := call(t, cs, "get_mix", args); !isErr || !strings.Contains(got, "a mix's id") {
			t.Errorf("%v: %s", args, got)
		}
	}
	if got, isErr := call(t, cs, "edit_mix", mix); !isErr || !strings.Contains(got, "give something to change") {
		t.Errorf("an empty edit: %s", got)
	}
	if got := result("delete_mix", mix); got["deleted"] != id {
		t.Errorf("delete: %v", got)
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// TestMixError: a mix changed since it was read is read again; a person's
// mix is copied, without the advice to stop that other refusals carry.
func TestMixError(t *testing.T) {
	for _, tc := range []struct {
		err       *Error
		want, not string
	}{
		{&Error{Status: http.StatusConflict, Message: "the mix was changed elsewhere"}, "Read the mix again with get_mix", "configuration is in use"},
		{&Error{Status: http.StatusForbidden, Message: `mix "a" is a person's: … copy:abc`}, "copy:abc", "don't try another way"},
		{&Error{Status: http.StatusForbidden, Message: "the token's role"}, "don't try another way", ""},
	} {
		got := mixError(tc.err).Error()
		if !strings.Contains(got, tc.want) || tc.not != "" && strings.Contains(got, tc.not) {
			t.Errorf("%v: %s", tc.err, got)
		}
	}
}
