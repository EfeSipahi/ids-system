package dashboard

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/EfeSipahi/ids-system/internal/record"
	"github.com/EfeSipahi/ids-system/internal/result"
)

// TestPseudonyms (MC6): the key is made once, private, and gives each
// address one pseudonym.
func TestPseudonyms(t *testing.T) {
	dir := t.TempDir()
	p, err := openPseudonyms(dir)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, PseudonymKeyFile))
	if err != nil || info.Mode().Perm() != 0o600 || info.Size() != 32 {
		t.Fatalf("key file: %v %v", info, err)
	}
	a := p.of("203.0.113.1")
	if len(a) != 12 || !strings.HasPrefix(a, "c-") {
		t.Errorf("pseudonym %q", a)
	}
	if p.of("::ffff:203.0.113.1") != a || p.of("203.0.113.2") == a {
		t.Error("the same address in two forms gives two pseudonyms, or two addresses one")
	}
	for _, s := range []string{"", "shop.example.com", "4.30.0", "203.0.113.1:443", "c-0123456789"} {
		if p.of(s) != "" {
			t.Errorf("%q has a pseudonym", s)
		}
	}
	again, err := openPseudonyms(dir)
	if err != nil || again.of("203.0.113.1") != a {
		t.Errorf("the key read again gives another pseudonym: %v", err)
	}
	other, _ := openPseudonyms(t.TempDir())
	if other.of("203.0.113.1") == a {
		t.Error("another dashboard gives the same pseudonym")
	}
	os.WriteFile(filepath.Join(dir, PseudonymKeyFile), []byte("short"), 0o600)
	if _, err := openPseudonyms(dir); err == nil || !strings.Contains(err.Error(), "not 32") {
		t.Errorf("a short key: %v", err)
	}
}

// TestView: the view drops full, cuts body_reason and the issues, and
// hides every address, as a value or a key; numbers stay exact.
func TestView(t *testing.T) {
	p, _ := openPseudonyms(t.TempDir())
	long := strings.Repeat("é", 300) // 600 bytes
	in := `{"id":"x","full":{"headers":[["Cookie","secret"]],"body":"secret"},"big":12345678901234567890,
	"analysis":{"body_reason":"` + long + `","issues":[{"part":"body","message":"` + long + `"}]},
	"client":{"ip":"198.51.100.7"},"rows":[{"ip":"2001:db8::1"},{"ip":"not an address"}],
	"by_ip":{"203.0.113.9":3},"nested":[["192.0.2.1"]],"version":"4.30.0"}`
	out, err := view([]byte(in), p)
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, bad := range []string{`"full"`, "secret", "198.51.100.7", "2001:db8::1", "203.0.113.9", "192.0.2.1"} {
		if strings.Contains(s, bad) {
			t.Errorf("%q is in the view: %s", bad, s)
		}
	}
	for _, good := range []string{`"big":12345678901234567890`, `"not an address"`, `"version":"4.30.0"`, p.of("198.51.100.7"), `"` + p.of("203.0.113.9") + `":3`} {
		if !strings.Contains(s, good) {
			t.Errorf("%q is not in the view: %s", good, s)
		}
	}
	var v struct {
		Analysis result.Analysis `json:"analysis"`
	}
	json.Unmarshal(out, &v)
	if n := len(v.Analysis.BodyReason); n > viewCut+3 || n < viewCut-3 || !strings.HasSuffix(v.Analysis.BodyReason, "…") {
		t.Errorf("body_reason is %d bytes", n)
	}
	if n := len(v.Analysis.Issues[0].Message); n > viewCut+3 {
		t.Errorf("an issue is %d bytes", n)
	}
	// Without pseudonyms (a token that shows addresses): the addresses
	// stay, full still goes.
	out, _ = view([]byte(in), nil)
	if !strings.Contains(string(out), "198.51.100.7") || strings.Contains(string(out), `"full"`) {
		t.Errorf("view without pseudonyms: %s", out)
	}
}

// FuzzView: whatever JSON an answer is, its view has no address, no full
// and no long body_reason.
func FuzzView(f *testing.F) {
	for _, s := range []string{`{"ip":"203.0.113.1"}`, `{"full":1,"a":{"full":{"x":"192.0.2.1"}}}`, `["::1",{"2001:db8::2":["10.0.0.1"]}]`,
		`{"analysis":{"body_reason":"` + strings.Repeat("x", 400) + `"}}`, `"fe80::1%eth0"`, `{"issues":[{"message":"m"}]}`} {
		f.Add(s)
	}
	p := &pseudonyms{key: make([]byte, 32)}
	f.Fuzz(func(t *testing.T, in string) {
		if !json.Valid([]byte(in)) {
			return
		}
		out, err := view([]byte(in), p)
		if err != nil {
			return // JSON the decoder refuses, such as a number too large: the dashboard sends an error then
		}
		var v any
		if err := json.Unmarshal(out, &v); err != nil {
			t.Fatalf("the view is not JSON: %s", out)
		}
		var walk func(any)
		walk = func(v any) {
			switch x := v.(type) {
			case map[string]any:
				for k, val := range x {
					if _, err := netip.ParseAddr(k); err == nil || k == "full" {
						t.Fatalf("key %q in %s", k, out)
					}
					if s, ok := val.(string); ok && k == "body_reason" && len(s) > viewCut+3 {
						t.Fatalf("body_reason of %d bytes", len(s))
					}
					walk(val)
				}
			case []any:
				for _, it := range x {
					walk(it)
				}
			case string:
				if _, err := netip.ParseAddr(x); err == nil {
					t.Fatalf("address %q in %s", x, out)
				}
			}
		}
		walk(v)
	})
}

// TestTokenView (MC6, the plan's section 12): every route a token reads,
// with records that have a full request, a long body_reason, issues, and
// addresses of the client, the proxy and the server: a token that sees
// pseudonyms gets none of the addresses, no answer has full, and the ip
// filter takes a pseudonym.
func TestTokenView(t *testing.T) {
	dir := t.TempDir()
	sampleRecords(t, dir)
	v := requestRecord("v", "run1", t0.Add(-5*time.Minute), "198.51.100.7", 10, at{942100, "ARGS:id"})
	v.Connection = &record.Client{IP: "192.0.2.44", Port: 50000}
	v.Server.IP = "192.0.2.10"
	v.Full = &record.Full{Headers: [][2]string{{"Cookie", "session=topsecret"}}, Body: "id=topsecret"}
	v.Analysis = result.Analysis{Complete: false, Body: "partly inspected", BodyReason: strings.Repeat("multipart part ", 100),
		Issues: []result.Issue{{Part: "body", Message: strings.Repeat("bad ", 200)}}}
	appendLines(t, filepath.Join(dir, record.CurrentFile), v)
	d := newDashboard(t, dir)
	d.srv.marks.add([]markLine{{Record: "a", Verdict: verdictFalsePositive, User: "admin", Time: t0, Alert: markAlert{Time: t0.Add(-30 * time.Minute), Client: "203.0.113.1", Rules: []int{930100}}}})
	d.nowClock()
	hidden, _ := d.token(t, "admin", "hidden", RoleAnalyst)
	shown, st := d.token(t, "admin", "shown", RoleViewer)
	d.srv.tokens.update(func(list []storedToken) ([]storedToken, error) {
		for i := range list {
			if list[i].ID == st.ID {
				list[i].Addresses = true
			}
		}
		return list, nil
	})
	addresses := []string{"203.0.113.1", "203.0.113.2", "203.0.113.3", "198.51.100.7", "192.0.2.44", "192.0.2.10"}
	routes := []string{
		"/api/overview?range=all", "/api/alerts?range=all", "/api/records/v", "/api/records/a", "/api/rules?range=all",
		"/api/rules/942100?range=all", "/api/rules/930100?range=all", "/api/applications?range=all",
		"/api/engine", "/api/control", "/api/changes?object=global", "/api/versions", "/api/changes/preview?object=global",
		"/api/marks/a", "/api/token",
		// Part 2, stage 2
		"/api/clients?range=all", "/api/clients/" + d.srv.pseudo.of("198.51.100.7") + "?range=all", "/api/endpoints?range=all",
		"/api/records-page", "/api/settings", "/api/own-rules", "/api/alerts-out",
	}
	get := func(token, path string) string {
		t.Helper()
		d.clock.advance(time.Second)
		w := d.bearerDo("GET", path, token, nil, nil)
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
		return w.Body.String()
	}
	for _, path := range routes {
		body := get(hidden, path)
		for _, a := range addresses {
			if strings.Contains(body, a) {
				t.Errorf("%s shows %s to a token without addresses", path, a)
			}
		}
		if strings.Contains(body, `"full"`) || strings.Contains(body, "topsecret") {
			t.Errorf("%s shows the full request", path)
		}
		if strings.Contains(get(shown, path), "topsecret") {
			t.Errorf("%s shows the full request to a token with addresses", path)
		}
	}
	// What the routes show is still there, as pseudonyms.
	record := get(hidden, "/api/records/v")
	for _, want := range []string{d.srv.pseudo.of("198.51.100.7"), d.srv.pseudo.of("192.0.2.44"), `"rule_id":942100`, "multipart part"} {
		if !strings.Contains(record, want) {
			t.Errorf("the record lacks %q: %s", want, record)
		}
	}
	if !strings.Contains(get(hidden, "/api/marks/a"), d.srv.pseudo.of("203.0.113.1")) {
		t.Error("the mark's client is not its pseudonym")
	}
	if !strings.Contains(get(shown, "/api/records/v"), "198.51.100.7") {
		t.Error("a token made to show addresses does not see them")
	}
	// A login sees the answer as before.
	if body := d.do("GET", "/api/records/v", nil, d.login(t, "admin", d.password)).Body.String(); !strings.Contains(body, "topsecret") || !strings.Contains(body, "198.51.100.7") {
		t.Errorf("a login's record: %s", body)
	}

	// The ip filter takes a pseudonym, never an address.
	var list struct {
		Rows []row `json:"rows"`
	}
	body := get(hidden, "/api/alerts?range=all&kind=all&ip="+d.srv.pseudo.of("203.0.113.1"))
	json.Unmarshal([]byte(body), &list)
	if len(list.Rows) != 2 || list.Rows[0].IP != d.srv.pseudo.of("203.0.113.1") {
		t.Errorf("filter by pseudonym: %s", body)
	}
	json.Unmarshal([]byte(get(hidden, "/api/alerts?range=all&kind=all&ip=c-0000000000")), &list)
	if len(list.Rows) != 0 {
		t.Errorf("an unknown pseudonym gives %d rows", len(list.Rows))
	}
	if w := d.bearerDo("GET", "/api/alerts?range=all&ip=203.0.113.1", hidden, nil, nil); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "pseudonym") {
		t.Errorf("filter by address: %d %s", w.Code, w.Body)
	}
	d.clock.advance(time.Second)
	if w := d.bearerDo("GET", "/api/alerts?range=all&kind=all&ip=203.0.113.1", shown, nil, nil); w.Code != 200 || !strings.Contains(w.Body.String(), "203.0.113.1") {
		t.Errorf("filter by address with addresses: %d %s", w.Code, w.Body)
	}

	// One client by its pseudonym in the path (part 2, stage 2); an
	// address or a pseudonym of no client is refused.
	var client struct {
		IP      string `json:"ip"`
		Records int    `json:"records"`
	}
	json.Unmarshal([]byte(get(hidden, "/api/clients/"+d.srv.pseudo.of("198.51.100.7")+"?range=all")), &client)
	if client.IP != d.srv.pseudo.of("198.51.100.7") || client.Records != 1 {
		t.Errorf("one client by pseudonym: %+v", client)
	}
	d.clock.advance(time.Second)
	if w := d.bearerDo("GET", "/api/clients/198.51.100.7?range=all", hidden, nil, nil); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "pseudonym") {
		t.Errorf("one client by address: %d %s", w.Code, w.Body)
	}
	d.clock.advance(time.Second)
	if w := d.bearerDo("GET", "/api/clients/c-0000000000?range=all", hidden, nil, nil); w.Code != http.StatusNotFound {
		t.Errorf("one client by an unknown pseudonym: %d %s", w.Code, w.Body)
	}
	d.clock.advance(time.Second)
	if w := d.bearerDo("GET", "/api/clients/198.51.100.7?range=all", shown, nil, nil); w.Code != 200 || !strings.Contains(w.Body.String(), `"records":1`) {
		t.Errorf("one client by address with addresses: %d %s", w.Code, w.Body)
	}
}

// TestTokenViewApplication: the application's routes, with the shop's
// records from 203.0.113.5.
func TestTokenViewApplication(t *testing.T) {
	d, _, _ := controlDashboard(t)
	d.nowClock()
	hidden, _ := d.token(t, "admin", "hidden", RoleAnalyst)
	for _, path := range []string{"/api/applications?range=all", "/api/applications/csic-shop?range=all", "/api/applications/csic-shop/settings",
		"/api/applications/csic-shop/profile", "/api/changes/preview?object=app:csic-shop", "/api/rules/942100?range=all&app=csic-shop",
		"/api/overview?range=all&app=csic-shop", "/api/alerts?range=all&app=csic-shop", "/api/records/r1", "/api/marks/r1"} {
		d.clock.advance(time.Second)
		w := d.bearerDo("GET", path, hidden, nil, nil)
		if w.Code != 200 {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
			continue
		}
		if strings.Contains(w.Body.String(), "203.0.113.5") {
			t.Errorf("%s shows the address", path)
		}
	}
}
