package record

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/EfeSipahi/ids-system/internal/analysis"
	"github.com/EfeSipahi/ids-system/internal/engine"
	"github.com/EfeSipahi/ids-system/internal/httpmodel"
	"github.com/EfeSipahi/ids-system/internal/profile"
	"github.com/EfeSipahi/ids-system/internal/result"
)

// responseRules score a response as CRS's files 950 to 959 do: an outbound
// score with its own threshold (B6 of
// docs/engine/development-plan-response-rules.md).
const responseRules = `
SecAction "id:1,phase:1,nolog,pass,setvar:tx.inbound_anomaly_score_threshold=5,setvar:tx.blocking_inbound_anomaly_score=0,setvar:tx.outbound_anomaly_score_threshold=4,setvar:tx.blocking_outbound_anomaly_score=0"
SecRule RESPONSE_BODY "@rx ORA-[0-9]{5}" "id:951120,phase:4,log,pass,capture,severity:'CRITICAL',msg:'Oracle error',logdata:'Matched Data: %{TX.0} found within %{MATCHED_VAR_NAME}',setvar:tx.blocking_outbound_anomaly_score=+5"
SecRule RESPONSE_STATUS "@rx ^5" "id:950100,phase:3,log,pass,msg:'A 500-level status'"
`

func buildResponse(t *testing.T, resp httpmodel.ReceivedResponse, prof *profile.Result) Request {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rules.conf")
	if err := os.WriteFile(path, []byte(responseRules), 0o600); err != nil {
		t.Fatal(err)
	}
	rs, err := engine.Load(engine.Config{Files: []string{path}})
	if err != nil {
		t.Fatal(err)
	}
	req := httpmodel.New(httpmodel.Received{Method: "GET", Target: "/item?id=1", Version: "HTTP/1.1", Headers: []httpmodel.Header{{Name: "Host", Value: "shop.example.com"}}})
	req.Response = httpmodel.NewResponse(resp, httpmodel.ResponseOptions{})
	res := rs.Evaluate(req)
	if !Wanted(req, res, prof) {
		t.Fatal("the request is not wanted")
	}
	return testBuilder(true).build(res.Request, analysis.Outcome{Rules: res, Profile: prof}, nil, "id1", "run1", time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC))
}

// A response finding alone makes the request a record and an alert, by its
// outbound score; the finding says its side and keeps only the part of the
// body that matched (B6, B7, B9). The body itself is never recorded, not
// even with full_requests.
func TestResponseRecord(t *testing.T) {
	body := "FIRST-LINE\n" + strings.Repeat("<p>a row of the page</p>\n", 200) + "Warning: ORA-00933: SQL command not properly ended" + strings.Repeat("\n<p>more</p>", 200) + "\nLAST-LINE"
	rec := buildResponse(t, httpmodel.ReceivedResponse{Status: 500, Protocol: "HTTP/1.1", Headers: []httpmodel.Header{{Name: "Content-Type", Value: "text/html"}}, Body: []byte(body)}, nil)
	if !rec.Alert || rec.Score.Exceeded || rec.Outbound == nil || rec.Outbound.Total != 5 || rec.Outbound.Threshold != 4 || !rec.Outbound.Exceeded {
		t.Fatalf("alert %v, score %+v, outbound %+v", rec.Alert, rec.Score, rec.Outbound)
	}
	var leak *Finding
	for i, f := range rec.Findings {
		if f.Side != result.SideResponse {
			t.Errorf("finding %d has side %q", f.RuleID, f.Side)
		}
		if f.RuleID == 951120 {
			leak = &rec.Findings[i]
		}
	}
	if leak == nil || !strings.Contains(leak.Matched, "ORA-00933") {
		t.Fatalf("the leak's finding: %+v", leak)
	}
	r := rec.Response
	if r == nil || r.Status != 500 || r.ContentType != "text/html" || r.BodyLength != int64(len(body)) || r.BodyCopied != len(body) || r.Analysis != "inspected" {
		t.Errorf("response %+v", r)
	}
	line, err := marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(line), "FIRST-LINE") || strings.Contains(string(line), "LAST-LINE") {
		t.Errorf("the body is in the record:\n%s", line)
	}
}

// With applications, "response rules" names what made the alert.
func TestResponseAlertBy(t *testing.T) {
	prof := &profile.Result{BodyChecked: true}
	rec := buildResponse(t, httpmodel.ReceivedResponse{Status: 200, Body: []byte("ORA-01756: quoted string")}, prof)
	if !rec.Alert || !slices.Equal(rec.AlertBy, []string{result.AlertByResponse}) {
		t.Errorf("alert %v by %v", rec.Alert, rec.AlertBy)
	}
}

// A body the IDS could not read makes a record of its own, as an
// incomplete analysis (B8); the unzipped encoding is named.
func TestResponseUnreadableAndDecoded(t *testing.T) {
	rec := buildResponse(t, httpmodel.ReceivedResponse{Status: 200, Headers: []httpmodel.Header{{Name: "Content-Encoding", Value: "compress"}}, Body: []byte("\x1f\x9d\x90")}, nil)
	if rec.Alert || rec.Response == nil || !rec.Response.Unreadable || rec.Response.Analysis != "not inspected" || !strings.Contains(rec.Response.Reason, "compress") || rec.Response.Encoding != "compress" {
		t.Errorf("unreadable: alert %v, response %+v", rec.Alert, rec.Response)
	}

	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write([]byte("ORA-00001: unique constraint violated"))
	zw.Close()
	rec = buildResponse(t, httpmodel.ReceivedResponse{Status: 200, Headers: []httpmodel.Header{{Name: "Content-Encoding", Value: "gzip"}}, Body: buf.Bytes()}, nil)
	if !rec.Alert || rec.Response == nil || !slices.Equal(rec.Response.Decoded, []string{"gzip"}) || rec.Response.Encoding != "gzip" || rec.Response.BodyCopied != buf.Len() {
		t.Errorf("gzip: alert %v, response %+v", rec.Alert, rec.Response)
	}
}

// A request without a response gets no outbound score and no response.
func TestNoResponseNoOutbound(t *testing.T) {
	rec, line := build(t, secretRequest(), false)
	if rec.Outbound != nil || rec.Response != nil || strings.Contains(string(line), "outbound_score") {
		t.Errorf("outbound %+v, response %+v", rec.Outbound, rec.Response)
	}
}

// The counts of a period count the responses by how far they were read,
// by cause (choice 10), and an unreadable one as incomplete (B8).
func TestResponseCounts(t *testing.T) {
	rs := loadRules(t)
	dir := filepath.Join(t.TempDir(), "records")
	c := &clock{t: time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)}
	r, err := open(Config{Dir: dir}, testEngine, rs.Statuses(), nil, &Input{Kind: InputLive, Socket: "/run/ids-live/copies.sock"}, c.now, c.now)
	if err != nil {
		t.Fatal(err)
	}
	add := func(resp *httpmodel.ReceivedResponse) {
		req := httpmodel.New(httpmodel.Received{Method: "GET", Target: "/"})
		if resp != nil {
			req.Response = httpmodel.NewResponse(*resp, httpmodel.ResponseOptions{})
		}
		res := rs.Evaluate(req)
		if err := r.AddWith(res.Request, res, nil, &Live{}); err != nil {
			t.Fatal(err)
		}
	}
	add(nil)
	add(&httpmodel.ReceivedResponse{Status: 200, Body: []byte("a page")})
	add(&httpmodel.ReceivedResponse{Status: 200, Body: []byte("another page")})
	add(&httpmodel.ReceivedResponse{Status: 304})
	add(&httpmodel.ReceivedResponse{Status: 200, BodyLength: 9000, NotCopied: "type not copied"})
	add(&httpmodel.ReceivedResponse{Status: 200, Body: []byte("abc"), BodyLength: 9000})
	add(&httpmodel.ReceivedResponse{Status: 200, Headers: []httpmodel.Header{{Name: "Content-Encoding", Value: "compress"}}, Body: []byte("x")})
	c.add(time.Minute)
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	var counts, unreadable map[string]any
	for _, l := range readLines(t, filepath.Join(dir, CurrentFile)) {
		switch l["type"] {
		case TypeCounts:
			counts = l
		case TypeRequest:
			unreadable = l
		}
	}
	want := map[string]any{
		"inspected":        2.0,
		"empty":            1.0,
		"partly_inspected": map[string]any{httpmodel.CauseCut: 1.0},
		"not_inspected":    map[string]any{"type not copied": 1.0, httpmodel.CauseUnknownEncoding: 1.0},
	}
	if counts == nil || counts["analysed"] != 7.0 || counts["incomplete"] != 1.0 || counts["recorded"] != 1.0 || !reflect.DeepEqual(counts["responses"], want) {
		t.Errorf("counts %v", counts)
	}
	if a, _ := unreadable["analysis"].(map[string]any); a == nil || a["complete"] != false {
		t.Errorf("the unreadable response's record: %v", unreadable)
	}
}
