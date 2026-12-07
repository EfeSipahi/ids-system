package engine

import (
	"bytes"
	"compress/gzip"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/EfeSipahi/ids-system/internal/httpmodel"
	"github.com/EfeSipahi/ids-system/internal/offline"
)

// withResponse gives a request a response, as the inputs do.
func withResponse(req *httpmodel.Request, status int, headers []httpmodel.Header, body string) *httpmodel.Request {
	req.Response = httpmodel.NewResponse(httpmodel.ReceivedResponse{Status: status, Protocol: "HTTP/1.1", Headers: headers, Body: []byte(body)}, httpmodel.ResponseOptions{})
	return req
}

// The response's phases run after the request's, with the response's
// variables, filled as Coraza fills them (choices 1 and 2 of
// docs/engine/development-plan-response-rules.md).
func TestResponsePhases(t *testing.T) {
	rs := loadRules(t, `
SecRule REQUEST_URI "@rx ." "id:1,phase:1,log,pass,msg:'request'"
SecRule RESPONSE_STATUS "@rx ^500$" "id:3,phase:3,log,pass,msg:'status'"
SecRule RESPONSE_HEADERS:Server "@rx nginx" "id:4,phase:3,log,pass,msg:'header'"
SecRule RESPONSE_HEADERS_NAMES "@rx ^X-Debug$" "id:5,phase:3,log,pass,msg:'header name'"
SecRule RESPONSE_CONTENT_TYPE "@streq text/html" "id:6,phase:3,log,pass,msg:'type'"
SecRule RESPONSE_PROTOCOL "@streq HTTP/1.1" "id:7,phase:3,log,pass,msg:'protocol'"
SecRule &RESPONSE_BODY "@eq 0" "id:8,phase:3,log,pass,msg:'no body in phase 3'"
SecRule RESPONSE_BODY "@rx ORA-[0-9]{5}" "id:9,phase:4,log,pass,capture,msg:'body',logdata:'%{TX.0}'"
SecRule RESPONSE_CONTENT_LENGTH "@eq 28" "id:10,phase:4,log,pass,msg:'length'"
SecRule REQUEST_URI "@rx ." "id:2,phase:2,log,pass,msg:'request body phase'"
`)
	req := withResponse(get("/item?id=1"), 500, []httpmodel.Header{
		{Name: "Server", Value: "nginx/1.27"},
		{Name: "X-Debug", Value: "1"},
		{Name: "Content-Type", Value: "text/html; charset=utf-8"},
	}, "error ORA-00933 in the query")
	res := rs.Evaluate(req)
	if got, want := res.MatchedIDs(), []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}; !slices.Equal(got, want) {
		t.Fatalf("matched %v, want %v", got, want)
	}
	for _, m := range res.Matches {
		if m.RuleID == 9 && (m.Phase != 4 || m.VarName != "RESPONSE_BODY" || m.Data != "ORA-00933") {
			t.Errorf("match of rule 9: %+v", m)
		}
	}
	if !res.Responded() {
		t.Error("Responded")
	}

	// Without a response, the response's phases do not run.
	res = rs.Evaluate(get("/item?id=1"))
	if got := res.MatchedIDs(); !slices.Equal(got, []int{1, 2}) || res.Responded() || res.Inbound != nil {
		t.Errorf("without a response: matched %v", got)
	}
}

// A response rule adds to the outbound score, which file 959 adds up; the
// request's own scores are kept as phase 2 left them, though CRS's file
// 951 adds to the request's category score sql_injection_score too.
func TestResponseScoreApart(t *testing.T) {
	rs := loadRules(t, `
SecAction "id:100,phase:1,nolog,pass,setvar:tx.sql_injection_score=0,setvar:tx.outbound_anomaly_score_pl1=0"
SecRule ARGS "@rx select" "id:101,phase:2,log,pass,setvar:tx.sql_injection_score=+5"
SecRule RESPONSE_BODY "@rx SQL syntax" "id:102,phase:4,log,pass,setvar:tx.outbound_anomaly_score_pl1=+5,setvar:tx.sql_injection_score=+5"
`)
	res := rs.Evaluate(withResponse(get("/?q=select"), 200, nil, "You have an error in your SQL syntax"))
	if res.InboundScore("sql_injection_score") != 5 || res.Score("sql_injection_score") != 10 || res.Score("outbound_anomaly_score_pl1") != 5 {
		t.Errorf("inbound %d, at the end %d, outbound %d", res.InboundScore("sql_injection_score"), res.Score("sql_injection_score"), res.Score("outbound_anomaly_score_pl1"))
	}
}

// The rules read an unzipped body, and the headers without
// Content-Encoding; a body the IDS can't unzip is not read, and its
// Content-Encoding stays, so CRS's rule 950020 skips it.
func TestResponseUnzippedForRules(t *testing.T) {
	rs := loadRules(t, `
SecRule RESPONSE_HEADERS:Content-Encoding "@pm gzip compress deflate br zstd" "id:200,phase:4,log,pass,msg:'compressed'"
SecRule RESPONSE_BODY "@rx Index of /" "id:201,phase:4,log,pass,msg:'listing'"
`)
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write([]byte("<title>Index of /backup</title>"))
	zw.Close()
	gz := []httpmodel.Header{{Name: "Content-Encoding", Value: "gzip"}}
	res := rs.Evaluate(withResponse(get("/backup/"), 200, gz, buf.String()))
	if got := res.MatchedIDs(); !slices.Equal(got, []int{201}) {
		t.Errorf("gzip: matched %v, want [201]", got)
	}
	res = rs.Evaluate(withResponse(get("/backup/"), 200, []httpmodel.Header{{Name: "Content-Encoding", Value: "compress"}}, "\x1f\x9d..."))
	if got := res.MatchedIDs(); !slices.Equal(got, []int{200}) {
		t.Errorf("an encoding the IDS can't unzip: matched %v, want [200]", got)
	}
}

// A response rule takes the exceptions a request rule takes: switched off,
// or a variable skipped, for an application.
func TestResponseRuleTuning(t *testing.T) {
	rs := loadRules(t, `SecRule RESPONSE_BODY "@rx secret" "id:300,phase:4,log,pass,msg:'leak'"`)
	req := func() *httpmodel.Request { return withResponse(get("/"), 200, nil, "a secret") }
	for name, spec := range map[string]TuningSpec{
		"off":  {Off: []int{300}},
		"skip": {Skips: map[int][]string{300: {"RESPONSE_BODY"}}},
	} {
		tu, _, err := rs.NewTuning(spec)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := rs.EvaluateWith(req(), tu).MatchedIDs(); len(got) != 0 {
			t.Errorf("%s: matched %v", name, got)
		}
	}
	if got := rs.Evaluate(req()).MatchedIDs(); !slices.Equal(got, []int{300}) {
		t.Errorf("without exceptions: matched %v", got)
	}
}

// A tried-out response rule is recorded and adds nothing to the outbound
// score; the trace gives a response rule's points on the outbound score.
func TestResponseTryOutAndTrace(t *testing.T) {
	cfg := rulesConfig(t, `SecRule RESPONSE_BODY "@rx secret" "id:400,phase:4,log,pass,msg:'leak',setvar:tx.outbound_anomaly_score_pl1=+4"`)
	rs, err := Load(cfg)
	if err != nil {
		t.Fatal(err)
	}
	tr := &Trace{}
	res := rs.EvaluateTraced(withResponse(get("/"), 200, nil, "a secret"), nil, tr)
	if res.Score("outbound_anomaly_score_pl1") != 4 || len(tr.Rules) != 1 || tr.Rules[0].Score != 4 || tr.Rules[0].Phase != 4 {
		t.Errorf("score %d, trace %+v", res.Score("outbound_anomaly_score_pl1"), tr.Rules)
	}

	cfg.TryOut = map[int]string{400: "trying"}
	if rs, err = Load(cfg); err != nil {
		t.Fatal(err)
	}
	res = rs.Evaluate(withResponse(get("/"), 200, nil, "a secret"))
	if len(res.Matches) != 1 || !res.Matches[0].TryOut || res.Score("outbound_anomaly_score_pl1") != 0 {
		t.Errorf("tried out: matches %+v, score %d", res.Matches, res.Score("outbound_anomaly_score_pl1"))
	}
}

// The excerpt of a match in a response body is the matched text with the
// bytes around it, at most ExcerptBytes, never cutting a character in two;
// a long match is cut; a test that does not say where it matched gives
// none (B9).
func TestExcerpt(t *testing.T) {
	body := strings.Repeat("ä", 300) + "ORA-00933" + strings.Repeat("ö", 300)
	ex := excerpt(body, "ORA-00933")
	if !strings.Contains(ex, "ORA-00933") || len(ex) > ExcerptBytes || !utf8.ValidString(ex) || len(ex) < ExcerptBytes-4 {
		t.Errorf("excerpt of %d bytes: %q", len(ex), ex)
	}
	if ex := excerpt("short ORA-00933 body", "ORA-00933"); ex != "short ORA-00933 body" {
		t.Errorf("short body: %q", ex)
	}
	if ex := excerpt(body, strings.Repeat("ä", 150)); len(ex) != ExcerptBytes || !utf8.ValidString(ex) {
		t.Errorf("long match: %d bytes", len(ex))
	}
	if excerpt(body, "") != "" || excerpt(body, "missing") != "" {
		t.Error("no needle, no excerpt")
	}

	// @contains says no capture; the engine knows its text.
	rs := loadRules(t, `SecRule RESPONSE_BODY "@contains <title>punkholicshell</title>" "id:955001,phase:4,log,pass"`)
	res := rs.Evaluate(withResponse(get("/"), 200, nil, strings.Repeat("x", 500)+"<title>punkholicshell</title>"+strings.Repeat("y", 500)))
	if len(res.Matches) != 1 || !strings.Contains(res.Matches[0].Excerpt, "punkholicshell") || len(res.Matches[0].Excerpt) > ExcerptBytes || len(res.Matches[0].Excerpt) < ExcerptBytes-1 {
		t.Errorf("@contains: %+v", res.Matches)
	}
}

// J5 of docs/engine/development-plan-faster-matching.md: with and without
// the shared scan of large values, every request gives the same matches,
// captures, excerpts and TX variables, at levels 1 and 4. The requests are
// CRS's tests and the response examples, their bodies and responses made
// large with an ordinary page.
func TestSharedScanChangesNothing(t *testing.T) {
	if testing.Short() {
		t.Skip("evaluates many large requests twice")
	}
	pad := strings.Repeat("<tr><td>a row of the shop's catalogue</td><td class=\"price\">12.50</td></tr>\n", 60)
	files, err := filepath.Glob("../../testdata/requests/crs/*.json")
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, "../../testdata/requests/responses.json")
	var reqs []*httpmodel.Request
	for i, f := range files {
		for _, ex := range loadExamplesAt(t, f) {
			rec := ex.Request.Received
			resp := ex.Request.Response
			switch {
			case resp != nil:
				rr := resp.Received
				if len(rr.Body) > 0 && !slices.ContainsFunc(rr.Headers, func(h httpmodel.Header) bool { return strings.EqualFold(h.Name, "Content-Encoding") }) {
					rr.Body = append([]byte(pad), rr.Body...)
				}
				req := httpmodel.New(rec)
				req.Response = httpmodel.NewResponse(rr, httpmodel.ResponseOptions{})
				reqs = append(reqs, req)
			case len(rec.Body) > 0 && i%6 == 0:
				rec.Body = append(append([]byte{}, rec.Body...), pad...)
				reqs = append(reqs, httpmodel.New(rec))
			}
		}
	}
	for _, level := range []int{1, 4} {
		rs := loadWithResponsesAt(t, crsTestConfig, level)
		matches := 0
		for _, req := range reqs {
			rs.noShared = false
			shared := rs.Evaluate(req)
			rs.noShared = true
			alone := rs.Evaluate(req)
			if !reflect.DeepEqual(shared.Matches, alone.Matches) || !reflect.DeepEqual(shared.Variables, alone.Variables) {
				t.Fatalf("level %d, %s %s: with the shared scan %v, without %v", level, req.Received.Method, req.Received.Target, shared.MatchedIDs(), alone.MatchedIDs())
			}
			matches += len(shared.Matches)
		}
		t.Logf("level %d: %d large requests, %d matches, the same both ways", level, len(reqs), matches)
	}
}

// loadExamplesAt reads a request file.
func loadExamplesAt(t *testing.T, path string) []offline.Example {
	t.Helper()
	examples, err := offline.LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return examples
}
