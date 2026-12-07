package profile

import (
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/EfeSipahi/ids-system/internal/engine"
	"github.com/EfeSipahi/ids-system/internal/httpmodel"
)

// matched lists the rules that matched a request with a tuning, and the
// variables each looked at.
func matched(rs *engine.RuleSet, req *httpmodel.Request, tuning *engine.Tuning) map[int][]string {
	out := map[int][]string{}
	for _, m := range rs.EvaluateWith(req, tuning).Matches {
		out[m.RuleID] = append(out[m.RuleID], m.VarName)
	}
	return out
}

// fileMatched reports whether a rule of the CRS file matched.
func fileMatched(got map[int][]string, file int) bool {
	for id := range got {
		if id/1000 == file {
			return true
		}
	}
	return false
}

func get(target string) *httpmodel.Request {
	return request("GET", target, [][2]string{{"Host", "shop.example"}}, "")
}

const php = "<?php system('id'); ?>"

// A group exception takes every rule of its CRS file, a tag exception
// every rule with the tag (Q4 of docs/engine/development-plan-config-format.md).
func TestGroupAndTagExceptions(t *testing.T) {
	rs := crsRules(t)
	phpReq := get("/?x=" + escape(php))
	sqlReq := get("/?q=" + escape("1 union select password from users") + "&r=" + escape("1 union select password from users"))
	if !fileMatched(matched(rs, phpReq, nil), 933) || !fileMatched(matched(rs, sqlReq, nil), 942) {
		t.Fatal("the requests don't match CRS's PHP and SQL rules without exceptions, so they test nothing")
	}
	s := newSet(t, `{"exceptions": [
		{"group": 933, "off": true, "reason": "no PHP here"},
		{"tag": "attack-sqli", "skip": ["ARGS:q"], "reason": "the search box"}]}`, false)
	app := s.Apps()[0]
	if fileMatched(matched(rs, phpReq, app.Tuning), 933) {
		t.Error("a rule of file 933 matched with the group off")
	}
	for id, vars := range matched(rs, sqlReq, app.Tuning) {
		for _, v := range vars {
			if v == "ARGS:q" && id/1000 == 942 {
				t.Errorf("rule %d looked at ARGS:q, which every attack-sqli rule skips", id)
			}
		}
	}
	if !fileMatched(matched(rs, sqlReq, app.Tuning), 942) {
		t.Error("the SQL rules stopped looking at ARGS:r too")
	}
	if len(app.Exceptions[0].RuleIDs) == 0 || len(app.Exceptions[1].RuleIDs) == 0 || len(app.Notes) != 0 {
		t.Errorf("exceptions %+v, notes %q", app.Exceptions, app.Notes)
	}

	// A variable no rule with the tag looks at gives one note.
	s = newSet(t, `{"exceptions": [{"tag": "attack-sqli", "skip": ["ARGS:q", "FILES:upload"], "reason": "r"}]}`, false)
	if notes := s.Apps()[0].Notes; len(notes) != 1 || notes[0] != "exceptions[0]: no rule with the tag attack-sqli looks at FILES:upload, so skipping it changes nothing" {
		t.Errorf("notes %q", notes)
	}

	for _, tc := range []struct{ exceptions, want string }{
		{`{"group": 999, "off": true, "reason": "r"}`, "no loaded CRS file has the number 999"},
		{`{"tag": "no-such-tag", "off": true, "reason": "r"}`, "no CRS rule outside files 901, 949 and 959 has the tag no-such-tag"},
		{`{"group": 901, "off": true, "reason": "r"}`, "group 901 cannot be excepted"},
		{`{"group": 933, "skip": ["ARGS"], "reason": "r"}`, "a group is off or tried out"},
		{`{"group": 33, "off": true, "reason": "r"}`, "group 33 is not the number of a CRS file"},
		{`{"tag": "a b", "off": true, "reason": "r"}`, `tag "a b" is not a tag`},
		{`{"group": 933, "rule": 933100, "off": true, "reason": "r"}`, "give only one of: setting, rule, group, tag"},
		{`{"off": true, "reason": "r"}`, "rule is missing"},
		{`{"setting": "arg_length", "value": "5", "paths": ["/a"], "reason": "r"}`, "a setting applies to every request it is for"},
		{`{"rule": 942100, "off": true, "paths": ["/item/{id}"], "reason": "r"}`, "{name} is for endpoints"},
		{`{"rule": 942100, "off": true, "paths": ["a"], "reason": "r"}`, "a path starts with /"},
		{`{"group": 933, "off": true, "reason": "r"}, {"group": 933, "off": true, "reason": "r"}`, "group 933 already has exceptions[0]; write one exception per rule"},
		{`{"rule": 942100, "off": true, "paths": ["/a"], "reason": "r"}, {"rule": 942100, "skip": ["ARGS"], "paths": ["/a"], "reason": "r"}`, "rule 942100 already has exceptions[0] for the same paths"},
	} {
		p, err := Load(writeProfile(t, `{"exceptions": [`+tc.exceptions+`]}`))
		if err == nil {
			_, err = NewSet(rs, []AppConfig{{Name: "shop", Hosts: []string{"shop.example"}, Loaded: p}}, false)
		}
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %v; want %q", tc.exceptions, err, tc.want)
		}
	}
}

func escape(s string) string {
	return strings.NewReplacer(" ", "+", "<", "%3C", ">", "%3E", "?", "%3F", "'", "%27", ";", "%3B", "(", "%28", ")", "%29").Replace(s)
}

// An exception with paths changes the rules only for requests on those
// paths; a path the application could resolve elsewhere gets none.
func TestPathExceptions(t *testing.T) {
	rs := crsRules(t)
	s := newSet(t, `{"exceptions": [
		{"tag": "attack-sqli", "off": true, "paths": ["/search", "/api/*"], "reason": "SQL in the search and the API"},
		{"group": 933, "off": true, "paths": ["/api/*"], "reason": "PHP code is posted to the API"},
		{"rule": 942100, "off": true, "reason": "the same rule may also have an exception without paths"}]}`, false)
	app := s.Apps()[0]
	both := "?q=" + escape("1 union select password from users") + "&x=" + escape(php)
	for _, tc := range []struct {
		path     string
		sql, php bool // whether the rules still match
	}{
		{"/search", false, true},
		{"/other", true, true},
		{"/api/items", false, false},
		{"/api", true, true},
		{"/searching", true, true},
		{"/api/../admin", true, true},
		{"/api/..;/admin", true, true},
		{"/api/x%5C..%5C..%5Cadmin", true, true},
		{"/api/%252e%252e/admin", true, true},
		{"/api/./items", true, true},
	} {
		req := get(tc.path + both)
		got := matched(rs, req, app.TuningFor(req.Parsed.DecodedPath))
		if sql, p := fileMatched(got, 942), fileMatched(got, 933); sql != tc.sql || p != tc.php {
			t.Errorf("%s: SQL rules matched %v, PHP rules %v; want %v and %v", tc.path, sql, p, tc.sql, tc.php)
		}
		if _, ok := got[942100]; ok {
			t.Errorf("%s: rule 942100 matched, which is off on every path", tc.path)
		}
	}
	// Each set of fitting paths has one tuning, made once.
	if app.TuningFor("/api/a") != app.TuningFor("/api/b") || app.TuningFor("/api/a") == app.TuningFor("/search") || app.TuningFor("/other") != app.Tuning {
		t.Error("tunings are not kept per set of paths")
	}
}

func TestUnsafeForPaths(t *testing.T) {
	for path, want := range map[string]bool{
		"/api/items": false, "/api/items.json": false, "/a/.well-known": false, "/a;b/c": false,
		"/api/../x": true, "/api/./x": true, "/..": true, "/api/..;/x": true, "/api/.;jsessionid=1/x": true,
		`/api/x\..\y`: true, "/api/%2e%2e/x": true, "/api/%2Fx": true, "/api/%5c": true,
	} {
		if got := unsafeForPaths(path); got != want {
			t.Errorf("%q: %v, want %v", path, got, want)
		}
	}
}

// Requests of many connections ask for path tunings at the same time.
func TestTuningForAtOnce(t *testing.T) {
	s := newSet(t, `{"exceptions": [
		{"tag": "attack-sqli", "off": true, "paths": ["/a/*"], "reason": "r"},
		{"group": 933, "off": true, "paths": ["/a/b/*", "/c"], "reason": "r"}]}`, false)
	app := s.Apps()[0]
	paths := []string{"/a/x", "/a/b/x", "/c", "/d", "/a/../c"}
	got := make([][]*engine.Tuning, 8)
	var wg sync.WaitGroup
	for g := range got {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for _, p := range paths {
				got[g] = append(got[g], app.TuningFor(p))
			}
		}()
	}
	wg.Wait()
	for g := range got {
		if !slices.Equal(got[g], got[0]) {
			t.Fatalf("goroutine %d got other tunings", g)
		}
	}
	if got[0][3] != app.Tuning || got[0][4] != app.Tuning || got[0][0] == got[0][1] {
		t.Errorf("tunings %v", got[0])
	}
}

// An application's tried-out rules still find, marked, and add nothing to
// the score; here only on /search.
func TestTryOutException(t *testing.T) {
	rs := crsRules(t)
	s := newSet(t, `{"exceptions": [{"tag": "attack-sqli", "try_out": true, "paths": ["/search"], "reason": "trying the SQL rules on the search"}]}`, false)
	app := s.Apps()[0]
	const q = "?q=1%27%20UNION%20SELECT%20password%20FROM%20users--"
	score := func(path string) (int, int, int) {
		req := get(path + q)
		res := rs.EvaluateWith(req, app.TuningFor(req.Parsed.DecodedPath))
		sql, tried := 0, 0
		for _, m := range res.Matches {
			if m.RuleID/1000 == 942 {
				sql++
				if m.TryOut {
					tried++
				}
			}
		}
		return sql, tried, res.Score("inbound_anomaly_score_pl1")
	}
	sql, tried, pointsTried := score("/search")
	if sql == 0 || tried != sql {
		t.Errorf("/search: %d SQL findings, %d of them tried out", sql, tried)
	}
	sql, tried, points := score("/other")
	if sql == 0 || tried != 0 || points <= pointsTried {
		t.Errorf("/other: %d SQL findings, %d tried out, %d points (%d on /search)", sql, tried, points, pointsTried)
	}

	for _, tc := range []struct{ exceptions, want string }{
		{`{"rule": 942100, "off": true, "try_out": true, "reason": "r"}`, "give only one of: off, skip, try_out"},
		{`{"setting": "arg_length", "value": "5", "try_out": true, "reason": "r"}`, "a setting exception takes a value, not off, skip or try_out"},
	} {
		if _, err := Load(writeProfile(t, `{"exceptions": [`+tc.exceptions+`]}`)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %v; want %q", tc.exceptions, err, tc.want)
		}
	}
	s = newSet(t, `{"exceptions": [{"group": 933, "try_out": true, "reason": "r"}]}`, false)
	if ex := s.Apps()[0].Exceptions[0]; len(ex.RuleIDs) == 0 || !ex.Covers(ex.RuleIDs[0]) || ex.Covers(942100) {
		t.Errorf("group 933 tried out: %+v", ex)
	}
}
