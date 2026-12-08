package engine

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/EfeSipahi/ids-system/internal/httpmodel"
)

// The benchmarks measure the rule layer alone, with the full rule set of
// the configuration: parsing a request and running every rule on it. Run
// them with:
//
//	go test -run xxx -bench . -benchmem ./internal/engine/

func benchRuleSet(b *testing.B) *RuleSet {
	b.Helper()
	cfg, err := readConfig(firstEngineConfig)
	if err != nil {
		b.Fatal(err)
	}
	rs, err := Load(cfg)
	if err != nil {
		b.Fatal(err)
	}
	return rs
}

var benchHeaders = []httpmodel.Header{
	{Name: "Host", Value: "shop.example.com"},
	{Name: "User-Agent", Value: "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0"},
	{Name: "Accept", Value: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
	{Name: "Accept-Language", Value: "tr-TR,tr;q=0.8,en-US;q=0.5,en;q=0.3"},
	{Name: "Accept-Encoding", Value: "gzip, deflate, br"},
	{Name: "Referer", Value: "https://shop.example.com/urunler?kategori=kitap"},
	{Name: "Cookie", Value: "session=8f2c1d9a7b3e4f60; theme=dark; _ga=GA1.2.1234567890.1700000000"},
}

func benchRequests() map[string]httpmodel.Received {
	form := append(append([]httpmodel.Header{}, benchHeaders...), httpmodel.Header{Name: "Content-Type", Value: "application/x-www-form-urlencoded"})
	jsonHeaders := append(append([]httpmodel.Header{}, benchHeaders...), httpmodel.Header{Name: "Content-Type", Value: "application/json"})
	return map[string]httpmodel.Received{
		"normal GET": {Method: "GET", Target: "/urunler/ara?q=go+programlama+kitabi&sayfa=2&sirala=fiyat", Headers: benchHeaders},
		"normal POST form": {Method: "POST", Target: "/sepet/ekle", Headers: form,
			Body: []byte("urun_id=48213&adet=2&not=L%C3%BCtfen+hediye+paketi+yap%C4%B1n&kupon=YAZ2026")},
		"normal POST json": {Method: "POST", Target: "/api/siparis", Headers: jsonHeaders,
			Body: []byte(`{"musteri": {"ad": "Efe", "eposta": "efe@example.com"}, "urunler": [{"id": 48213, "adet": 2}, {"id": 5120, "adet": 1}], "not": "Kapıya bırakın"}`)},
		"attack GET": {Method: "GET", Target: "/urunler/ara?q=1%27+UNION+SELECT+username%2Cpassword+FROM+users--&dosya=../../../etc/passwd", Headers: benchHeaders},
		"large POST form": {Method: "POST", Target: "/yorum", Headers: form,
			Body: []byte("baslik=Harika&yorum=" + strings.Repeat("Bu+kitap+gercekten+cok+faydali+oldu.+", 250))},
	}
}

func BenchmarkEvaluate(b *testing.B) {
	rs := benchRuleSet(b)
	for name, rec := range benchRequests() {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(rec.Target) + len(rec.Body)))
			for i := 0; i < b.N; i++ {
				rs.Evaluate(httpmodel.New(rec))
			}
		})
	}
}

// BenchmarkEvaluateTuned is BenchmarkEvaluate with an application's
// exceptions applied per request (decision F5, option B).
func BenchmarkEvaluateTuned(b *testing.B) {
	rs := benchRuleSet(b)
	tuning, _, err := rs.NewTuning(testSpec(1))
	if err != nil {
		b.Fatal(err)
	}
	for name, rec := range benchRequests() {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(rec.Target) + len(rec.Body)))
			for i := 0; i < b.N; i++ {
				rs.EvaluateWith(httpmodel.New(rec), tuning)
			}
		})
	}
}

// BenchmarkEvaluateParallel runs the same work on all CPUs at once, with one
// shared rule set, as M21 intends.
func BenchmarkEvaluateParallel(b *testing.B) {
	rs := benchRuleSet(b)
	rec := benchRequests()["normal GET"]
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			rs.Evaluate(httpmodel.New(rec))
		}
	})
}

// BenchmarkLoad measures what happens once at startup: reading and
// compiling every rule file.
func BenchmarkLoad(b *testing.B) {
	cfg, err := readConfig(firstEngineConfig)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := Load(cfg); err != nil {
			b.Fatal(err)
		}
	}
}

// FuzzEvaluate sends requests built from random text through the whole
// rule layer. Nothing an attacker sends may make it panic, and the same
// request must always give the same result. Without -fuzz the seeds run as
// an ordinary test.
func FuzzEvaluate(f *testing.F) {
	f.Add("/get?a=../../etc/passwd", "session=1; x=<script>", "a=1' OR '1'='1", "application/x-www-form-urlencoded")
	f.Add("/a/%2e%2e/b?%u2019=1", "", `{"a": ["<svg onload=alert(1)>", null]}`, "application/json")
	f.Add("/x", "=;;", "<a b='c'>d</a", "application/xml")
	f.Add("/", "a", "--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"../x\"\r\n\r\nz\r\n--B--", "multipart/form-data; boundary=B")

	cfg, err := readConfig(firstEngineConfig)
	if err != nil {
		f.Fatal(err)
	}
	rs, err := Load(cfg)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, target, cookie, body, contentType string) {
		rec := httpmodel.Received{
			Method: "POST",
			Target: target,
			Headers: []httpmodel.Header{
				{Name: "Cookie", Value: cookie},
				{Name: "Content-Type", Value: contentType},
				{Name: "X-Test", Value: body},
			},
			Body: []byte(body),
		}
		first := rs.Evaluate(httpmodel.New(rec))
		second := rs.Evaluate(httpmodel.New(rec))
		if len(first.Matches) != len(second.Matches) || first.Score("blocking_inbound_anomaly_score") != second.Score("blocking_inbound_anomaly_score") {
			t.Errorf("two runs on the same request differ: %d and %d matches", len(first.Matches), len(second.Matches))
		}
		if first.Score("blocking_inbound_anomaly_score") < 0 {
			t.Errorf("negative score")
		}
	})
}

// benchResponseRuleSet is the rule set of benchRuleSet with CRS's response
// files, as a rule set by version loads them.
func benchResponseRuleSet(b *testing.B, level int) *RuleSet {
	b.Helper()
	cfg, err := readConfig(firstEngineConfig)
	if err != nil {
		b.Fatal(err)
	}
	responses, err := filepath.Glob("../../coreruleset-4.30.0/rules/RESPONSE-*.conf")
	if err != nil || len(responses) == 0 {
		b.Fatalf("response files: %v", err)
	}
	cfg.Files = append(cfg.Files, responses...)
	cfg.ParanoiaLevel = level
	rs, err := Load(cfg)
	if err != nil {
		b.Fatal(err)
	}
	return rs
}

// benchPage is an HTML page of about kb kilobytes, rows of a catalogue.
func benchPage(kb int) []byte {
	row := "<tr><td>a row of the shop's catalogue</td><td class=\"price\">12.50</td></tr>\n"
	return []byte("<!doctype html><html><head><title>Catalogue</title></head><body><table>\n" +
		strings.Repeat(row, kb*1024/len(row)) + "</table></body></html>\n")
}

// BenchmarkEvaluateResponse measures what a response adds to a copy's
// analysis (docs/engine/development-plan-faster-matching.md): the response
// is read (and unzipped) and the rules run, as ids-live does for a copy.
//
//	go test -run xxx -bench EvaluateResponse -benchmem ./internal/engine/
func BenchmarkEvaluateResponse(b *testing.B) {
	rs := benchResponseRuleSet(b, 1)
	gz := func(data []byte) []byte {
		var buf bytes.Buffer
		w := gzip.NewWriter(&buf)
		w.Write(data)
		w.Close()
		return buf.Bytes()
	}
	html := []httpmodel.Header{{Name: "Content-Type", Value: "text/html; charset=utf-8"}}
	gzipped := append(append([]httpmodel.Header{}, html...), httpmodel.Header{Name: "Content-Encoding", Value: "gzip"})
	leak := append(benchPage(50), "<p>ORA-00933: SQL command not properly ended</p>"...)
	for _, c := range []struct {
		name    string
		headers []httpmodel.Header
		body    []byte
	}{
		{"request alone", nil, nil},
		{"2 KB page", html, benchPage(2)},
		{"50 KB page", html, benchPage(50)},
		{"50 KB page with an SQL error", html, leak},
		{"512 KB page", html, benchPage(512)},
		{"512 KB page gzip", gzipped, gz(benchPage(512))},
	} {
		rec := benchRequests()["normal GET"]
		b.Run(c.name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(c.body)))
			for i := 0; i < b.N; i++ {
				req := httpmodel.New(rec)
				if c.headers != nil {
					req.Response = httpmodel.NewResponse(httpmodel.ReceivedResponse{Status: 200, Protocol: "HTTP/1.1", Headers: c.headers, Body: c.body}, httpmodel.ResponseOptions{})
				}
				rs.Evaluate(req)
			}
		})
	}
}

// longRequests are requests with long values of several kinds
// (docs/engine/development-plan-re2.md, section 1.1).
func longRequests() []struct {
	name string
	rec  httpmodel.Received
} {
	form := append(append([]httpmodel.Header{}, benchHeaders...), httpmodel.Header{Name: "Content-Type", Value: "application/x-www-form-urlencoded"})
	js := append(append([]httpmodel.Header{}, benchHeaders...), httpmodel.Header{Name: "Content-Type", Value: "application/json"})
	comment := func(n int) string { return strings.Repeat("Bu+kitap+gercekten+cok+faydali+oldu.+", n/37+1)[:n] }
	prose := strings.Repeat("The book arrived on time, well packed; the second chapter (on interfaces) is the best part - 5/5, would buy again! ", 90)
	// Base64 of bytes that follow no pattern, as a file sent in a form.
	blob := make([]byte, 7500)
	x := uint32(12345)
	for i := range blob {
		x = x*1664525 + 1013904223
		blob[i] = byte(x >> 24)
	}
	b64 := base64.StdEncoding.EncodeToString(blob)
	var many strings.Builder
	for i := range 400 {
		fmt.Fprintf(&many, "item%d=%d&", i, i*7)
	}
	return []struct {
		name string
		rec  httpmodel.Received
	}{
		{"form comment 1 KB", httpmodel.Received{Method: "POST", Target: "/yorum", Headers: form, Body: []byte("baslik=Harika&yorum=" + comment(1000))}},
		{"form comment 10 KB", httpmodel.Received{Method: "POST", Target: "/yorum", Headers: form, Body: []byte("baslik=Harika&yorum=" + comment(10000))}},
		{"form comment 100 KB", httpmodel.Received{Method: "POST", Target: "/yorum", Headers: form, Body: []byte("baslik=Harika&yorum=" + comment(100000))}},
		{"form prose 10 KB", httpmodel.Received{Method: "POST", Target: "/yorum", Headers: form, Body: []byte("yorum=" + strings.ReplaceAll(prose, " ", "+")[:10000])}},
		{"form base64 10 KB", httpmodel.Received{Method: "POST", Target: "/upload", Headers: form, Body: []byte("file=" + strings.NewReplacer("+", "%2B", "/", "%2F").Replace(b64))}},
		{"form 400 fields", httpmodel.Received{Method: "POST", Target: "/cart", Headers: form, Body: []byte(many.String())}},
		{"json text 10 KB", httpmodel.Received{Method: "POST", Target: "/api", Headers: js, Body: []byte(`{"title":"Great","text":"` + prose[:10000] + `"}`)}},
		{"GET query 4 KB", httpmodel.Received{Method: "GET", Target: "/search?q=" + strings.ReplaceAll(prose, " ", "+")[:4000], Headers: benchHeaders}},
	}
}

// BenchmarkEvaluateLong measures requests with long values at levels 1
// and 4 (docs/engine/development-plan-re2.md, O7).
//
//	go test -run xxx -bench EvaluateLong ./internal/engine/
func BenchmarkEvaluateLong(b *testing.B) {
	for _, level := range []int{1, 4} {
		rs := benchResponseRuleSet(b, level)
		for _, c := range longRequests() {
			b.Run(fmt.Sprintf("level %d %s", level, c.name), func(b *testing.B) {
				b.SetBytes(int64(len(c.rec.Target) + len(c.rec.Body)))
				for i := 0; i < b.N; i++ {
					rs.Evaluate(httpmodel.New(c.rec))
				}
			})
		}
	}
}
