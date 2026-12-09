package alerts

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/EfeSipahi/ids-system/internal/record"
)

var update = flag.Bool("update", false, "write the golden files again")

var testSource = Source{Host: "ids-1", DashboardURL: "https://ids.example.org:8443/"}

// testRecord reads the alert of the lab (CSIC, through Caddy) with its
// addresses changed to documentation ones, and an é and an emoji in its
// User-Agent.
func testRecord(t *testing.T) *record.Request {
	t.Helper()
	b, err := os.ReadFile("testdata/alert-record.json")
	if err != nil {
		t.Fatal(err)
	}
	var rec record.Request
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatal(err)
	}
	return &rec
}

// golden compares got with a file of testdata, or writes it with -update.
func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run the test with -update to write it)", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s differs:\ngot  %s\nwant %s", name, got, want)
	}
}

func encodeJSON(ev Event) ([]byte, error) {
	b, err := JSON(ev)
	return append(b, '\n'), err
}

// TestForms pins the two forms of an alert (AO6) and checks what the
// summary must never hold.
func TestForms(t *testing.T) {
	rec := testRecord(t)
	summary, err := encodeJSON(testSource.FromRecord(rec, FormSummary))
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "event-summary.json", summary)
	for _, never := range []string{"B1=", "OR'a", "JSESSIONID", "1f4c7a1ae9e8", "Konqueror", "Accept-Charset", "949110"} {
		if bytes.Contains(summary, []byte(never)) {
			t.Errorf("the summary holds %q", never)
		}
	}

	full := *rec
	full.Full = &record.Full{Headers: [][2]string{{"X-Secret", "never sent"}}, Body: "never sent either"}
	whole, err := encodeJSON(testSource.FromRecord(&full, FormRecord))
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "event-record.json", whole)
	if bytes.Contains(whole, []byte("never sent")) || bytes.Contains(whole, []byte(`"full"`)) {
		t.Error("the record form holds full")
	}
	if full.Full == nil {
		t.Error("FromRecord changed the record")
	}
}

// TestJSONIsASCII: other characters become \u escapes, surrogate pairs
// above U+FFFF, and the text reads back the same.
func TestJSONIsASCII(t *testing.T) {
	in := map[string]string{"s": "é😀<&>\x01" + string([]byte{0xff})}
	b, err := JSON(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range b {
		if c >= 0x80 {
			t.Fatalf("not ASCII: %s", b)
		}
	}
	// The escapes are written with "%" for "\", to keep this file ASCII.
	if want := strings.ReplaceAll(`{"s":"%u00e9%ud83d%ude00%u003c%u0026%u003e%u0001%ufffd"}`, "%", `\`); string(b) != want {
		t.Errorf("got  %s\nwant %s", b, want)
	}
	var out map[string]string
	if err := json.Unmarshal(b, &out); err != nil || out["s"] != "é😀<&>\x01�" {
		t.Errorf("read back %q, %v", out["s"], err)
	}
}

// TestMainRule: the first finding of the highest severity comes first;
// scoring rules and rules tried out are left out; each rule once.
func TestMainRule(t *testing.T) {
	rec := &record.Request{Findings: []record.Finding{
		{RuleID: 920350, Severity: "WARNING", Message: "w"},
		{RuleID: 942100, Severity: "CRITICAL", Message: "c1"},
		{RuleID: 942101, Severity: "CRITICAL", Message: "tried", TryOut: true},
		{RuleID: 920350, Severity: "WARNING", Message: "again"},
		{RuleID: 941100, Severity: "CRITICAL", Message: "c2"},
		{RuleID: 949110, Message: "Inbound Anomaly Score Exceeded", Tags: []string{"anomaly-evaluation", "OWASP_CRS"}},
	}}
	var ids []int
	for _, r := range Rules(rec) {
		ids = append(ids, r.ID)
	}
	if want := []int{942100, 920350, 941100}; !equalInts(ids, want) {
		t.Errorf("rules %v, want %v", ids, want)
	}
}

func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestFit takes the steps of AO12 one by one, by the limit, and checks
// each result fits and reads as JSON.
func TestFit(t *testing.T) {
	rec := testRecord(t)
	// A long body_reason, as the CRS test record of section 3.4 had, and
	// long matched values.
	rec.Analysis.BodyReason = "the multipart body could not be read to its end: " + strings.Repeat("1", 5000)
	for i := range rec.Findings {
		rec.Findings[i].Matched = strings.Repeat("m", 200)
		rec.Findings[i].Data = strings.Repeat("d", 200)
	}
	whole, _ := encodeJSON(testSource.FromRecord(rec, FormRecord))
	steps := map[string]int{}
	// The smallest it can be: a summary without rules.
	least := testSource.FromRecord(rec, FormSummary)
	least.Rules, least.RulesOmitted, least.Shortened = nil, 2, ShortRules
	smallest, _ := encodeJSON(least)
	for limit := len(whole); limit >= 0; limit -= 50 {
		b, ev, err := Fit(testSource.FromRecord(rec, FormRecord), rec, limit, encodeJSON)
		if err != nil {
			if limit >= len(smallest) {
				t.Fatalf("limit %d: %v", limit, err)
			}
			break
		}
		if len(b) > limit {
			t.Fatalf("limit %d: %d bytes", limit, len(b))
		}
		var back Event
		if err := json.Unmarshal(b, &back); err != nil {
			t.Fatalf("limit %d: %v", limit, err)
		}
		if back.Shortened != ev.Shortened || back.ID != rec.ID {
			t.Fatalf("limit %d: shortened %q / %q, id %q", limit, back.Shortened, ev.Shortened, back.ID)
		}
		steps[ev.Shortened]++
	}
	for _, step := range []string{ShortTexts, ShortLists, ShortSummary, ShortRules} {
		if steps[step] == 0 {
			t.Errorf("no limit took the step %q: %v", step, steps)
		}
	}
	if rec.Findings[0].Matched != strings.Repeat("m", 200) || rec.HTTP.HeaderNames == nil {
		t.Error("Fit changed the record")
	}

	// A summary that keeps one rule says how many it left out.
	sum, _ := encodeJSON(testSource.FromRecord(rec, FormSummary))
	b, ev, err := Fit(testSource.FromRecord(rec, FormSummary), rec, len(sum)-1, encodeJSON)
	if err != nil || ev.Shortened != ShortRules || len(ev.Rules) != 1 || ev.RulesOmitted != 1 || len(b) >= len(sum) {
		t.Errorf("summary less one byte: %s, %+v, %v", b, ev, err)
	}

	// Too small for anything.
	if _, _, err := Fit(testSource.FromRecord(rec, FormRecord), rec, len(smallest)-1, encodeJSON); err == nil {
		t.Error("a limit below the smallest summary fitted")
	}
}

// TestCut cuts at a character boundary, as the records do.
func TestCut(t *testing.T) {
	for _, tt := range []struct {
		in   string
		max  int
		want string
	}{{"abc", 3, "abc"}, {"abcd", 3, "abc…"}, {"aé", 2, "a…"}, {"😀x", 3, "…"}} {
		if got := Cut(tt.in, tt.max); got != tt.want || !utf8.ValidString(got) {
			t.Errorf("Cut(%q, %d) = %q, want %q", tt.in, tt.max, got, tt.want)
		}
	}
}

// TestLimiter: 30 a minute, the rest one summary with the top clients and
// rules; the summary of a minute comes before the next minute's first
// alert, or when the minute is over.
func TestLimiter(t *testing.T) {
	l := Limiter{PerMinute: 30}
	base := time.Date(2026, 12, 8, 13, 45, 0, 0, time.UTC)
	alert := func(sec int, ip string, rule int) Event {
		return Event{Type: TypeAlert, Time: base.Add(time.Duration(sec) * time.Second), Client: &Client{IP: ip}, Rules: []Rule{{ID: rule}}}
	}
	sent := 0
	for i := range 100 {
		ip, rule := "203.0.113.9", 942100
		if i%10 == 0 {
			ip, rule = "198.51.100.7", 941100
		}
		ok, s := l.Allow(alert(i*59/100, ip, rule), testSource)
		if s != nil {
			t.Fatalf("a summary within the minute: %+v", s)
		}
		if ok {
			sent++
		}
	}
	if sent != 30 {
		t.Fatalf("sent %d, want 30", sent)
	}
	if s := l.Due(base.Add(59*time.Second), testSource); s != nil {
		t.Fatal("a summary before the minute was over")
	}
	ok, s := l.Allow(alert(61, "203.0.113.9", 942100), testSource)
	if !ok || s == nil {
		t.Fatalf("next minute: ok %v, summary %v", ok, s)
	}
	if s.Type != TypeSummary || s.Alerts != 70 || !s.From.Equal(base) || !s.To.Equal(base.Add(time.Minute)) {
		t.Errorf("summary %+v", s)
	}
	if len(s.TopClients) != 2 || s.TopClients[0].IP != "203.0.113.9" || s.TopClients[0].Alerts+s.TopClients[1].Alerts != 70 {
		t.Errorf("top clients %+v", s.TopClients)
	}
	if len(s.TopRules) != 2 || s.TopRules[0].ID != 942100 {
		t.Errorf("top rules %+v", s.TopRules)
	}
	for range 40 {
		l.Allow(alert(62, "203.0.113.9", 942100), testSource)
	}
	if s := l.Due(base.Add(2*time.Minute), testSource); s == nil || s.Alerts != 11 {
		t.Errorf("due: %+v", s)
	}
	if ok, _ := (&Limiter{}).Allow(alert(0, "x", 1), testSource); !ok {
		t.Error("no limit refused an alert")
	}
	if (&Limiter{PerMinute: 5}).Save() != nil {
		t.Error("a limit that counts nothing yet saved a minute")
	}

	// Saved, a minute keeps the 50 clients and rules with the most alerts
	// over the limit; restored, it goes on counting.
	l = Limiter{PerMinute: 1}
	for i := range 120 {
		ip := fmt.Sprintf("192.0.2.%d", i%100) // .0 to .19 twice
		l.Allow(alert(i%60, ip, 900000+i%70), testSource)
	}
	st := l.Save()
	if st.Sent != 1 || st.Over != 119 || len(st.Clients) != maxKept || len(st.Rules) != maxKept || st.Clients["192.0.2.1"] != 2 {
		t.Fatalf("saved: sent %d, over %d, %d clients, %d rules, 192.0.2.1 %d", st.Sent, st.Over, len(st.Clients), len(st.Rules), st.Clients["192.0.2.1"])
	}
	var back Limiter
	back.PerMinute = 1
	back.Restore(st)
	if ok, _ := back.Allow(alert(30, "192.0.2.1", 900001), testSource); ok {
		t.Error("a restored minute gave its limit again")
	}
	if s := back.Due(base.Add(2*time.Minute), testSource); s == nil || s.Alerts != 120 || s.TopClients[0].IP != "192.0.2.1" || s.TopClients[0].Alerts != 3 {
		t.Errorf("restored summary: %+v", s)
	}
}
