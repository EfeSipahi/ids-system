package dashboard

import (
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/EfeSipahi/ids-system/internal/alerts"
	"github.com/EfeSipahi/ids-system/internal/engine"
	"github.com/EfeSipahi/ids-system/internal/jsonedit"
	"github.com/EfeSipahi/ids-system/internal/record"
	"github.com/EfeSipahi/ids-system/internal/result"
)

// alertsDashboard is a dashboard over live records, with a format-1 copy
// of the configuration whose machine file has an alerts section, its
// secrets file in a folder of the test's.
func alertsDashboard(t *testing.T) (d *testDashboard, admin *http.Cookie, machine, secrets string) {
	t.Helper()
	dir := t.TempDir()
	st := startRecord("live1", t0.Add(-2*time.Hour), "sha256:one")
	st.Input = &record.Input{Kind: record.InputLive}
	lines := []any{st}
	// Five alerts of one minute, one of another, and one older than a day.
	for i, ago := range []time.Duration{-30 * time.Minute, -30 * time.Minute, -30 * time.Minute, -30 * time.Minute, -30 * time.Minute, -10 * time.Minute, -25 * time.Hour} {
		r := requestRecord("a"+string(rune('1'+i)), "live1", t0.Add(ago).Add(time.Duration(i)*time.Second), "203.0.113.5", 5, at{942100, "ARGS:id"})
		r.Application = &result.Application{Name: "csic-shop", ParanoiaLevel: 1}
		lines = append(lines, r)
	}
	appendLines(t, filepath.Join(dir, record.CurrentFile), lines...)
	d = newDashboard(t, dir)
	machine, _ = format1Copy(t)
	secrets = filepath.Join(t.TempDir(), "alerts-secrets.json")
	v, err := jsonedit.Parse([]byte(read(t, machine)))
	if err != nil {
		t.Fatal(err)
	}
	v.Set("alerts", jsonedit.Must(map[string]any{"secrets": secrets, "destinations": []any{}}))
	if err := os.WriteFile(machine, v.Marshal(), 0o644); err != nil {
		t.Fatal(err)
	}
	d.srv.cfg.IDSConfig = machine
	d.srv.cfg.AlertsState = t.TempDir()
	d.srv.control = newControl(machine, d.cfg.StateDir, d.clock.now)
	// The alerts' changes don't change the rules: they are loaded once.
	var once sync.Once
	var rules *engine.RuleSet
	var rulesErr error
	d.srv.control.loadRules = func(c engine.Config) (*engine.RuleSet, error) {
		once.Do(func() { rules, rulesErr = engine.Load(c) })
		return rules, rulesErr
	}
	return d, d.login(t, "admin", d.password), machine, secrets
}

// hookReceiver is a webhook receiver that counts what it gets.
type hookReceiver struct {
	mu     sync.Mutex
	bodies []string
}

func (h *hookReceiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	h.mu.Lock()
	h.bodies = append(h.bodies, string(b))
	h.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (h *hookReceiver) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.bodies)
}

// Section 11 of docs/alerts/development-plan-alerts-out.md: an admin adds,
// changes, tests and removes a destination through the change path; its
// secrets reach the secrets file and nothing else.
func TestAlertsOutChanges(t *testing.T) {
	d, admin, machine, secretsPath := alertsDashboard(t)
	hook := &hookReceiver{}
	srv := httptest.NewServer(hook)
	defer srv.Close()
	hookURL := srv.URL + "/hooks/T0PSECRETPATH?token=QUERYSECRET"
	signing := alerts.NewSigningSecret()
	secretWords := []string{"T0PSECRETPATH", "QUERYSECRET", strings.TrimPrefix(signing, alerts.SecretPrefix)}
	var answers []string
	call := func(method, path string, v any, session *http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		var w *httptest.ResponseRecorder
		if v == nil {
			w = d.do(method, path, nil, session)
		} else {
			w = d.sendJSON(method, path, v, session)
		}
		answers = append(answers, path+": "+w.Body.String())
		return w
	}
	add := func(ch pendingChange) *httptest.ResponseRecorder {
		t.Helper()
		return call("POST", "/api/changes", changeRequest{Action: "add", Object: objectGlobal, Change: &ch}, admin)
	}
	apply := func(reason string) applied {
		t.Helper()
		w := call("POST", "/api/changes", changeRequest{Action: "apply", Object: objectGlobal, Reason: reason, Password: d.password}, admin)
		var a applied
		decode(t, w, &a)
		if w.Code != 200 {
			t.Fatalf("apply %s: %d %s", reason, w.Code, w.Body)
		}
		return a
	}
	readSecrets := func() *alerts.Secrets {
		t.Helper()
		s, err := alerts.ReadSecrets(secretsPath)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	// Refused before they wait.
	for _, tc := range []struct {
		ch   pendingChange
		want string
	}{
		{pendingChange{Kind: kindAlertsDestination, Destination: &alerts.Destination{Name: "chat", Kind: "webhook"}}, "secret not set: its address"},
		{pendingChange{Kind: kindAlertsDestination, Destination: &alerts.Destination{Name: "siem", Kind: "syslog", Address: "192.0.2.1:514", Transport: "tcp"}}, "insecure"},
		{pendingChange{Kind: kindAlertsDestination, Destination: &alerts.Destination{Name: "chat", Kind: "webhook"}, Secrets: &secretsChange{URL: "ftp://x/" + secretWords[0]}}, "not an http or https address"},
		{pendingChange{Kind: kindAlertsDestination, Destination: &alerts.Destination{Name: "chat", Kind: "webhook"}, Secrets: &secretsChange{URL: hookURL, SigningSecret: "whsec_short" + secretWords[1]}}, "signing secret"},
		{pendingChange{Kind: kindAlertsDestination, Name: "old", Destination: &alerts.Destination{Name: "new", Kind: "webhook"}}, "name can't change"},
		{pendingChange{Kind: kindAlertsDestination, Name: "nobody", Destination: &alerts.Destination{Name: "nobody", Kind: "syslog", Address: "localhost:514", Transport: "tcp"}}, "no destination nobody"},
		{pendingChange{Kind: kindAlertsDestination, Destination: &alerts.Destination{Name: "siem", Kind: "syslog", Address: "localhost:6514", CAFile: "ca.pem"}}, "full path"},
		{pendingChange{Kind: kindAlertsRemove, Name: "nobody"}, "no destination nobody"},
	} {
		w := add(tc.ch)
		if w.Code == 200 || !strings.Contains(w.Body.String(), tc.want) {
			t.Errorf("%+v: %d %s", tc.ch.Destination, w.Code, w.Body)
		}
	}
	// An analyst may not propose one.
	password, err := AddUser(d.cfg.StateDir, "ana", RoleAnalyst)
	if err != nil {
		t.Fatal(err)
	}
	analyst := d.login(t, "ana", password)
	if w := call("POST", "/api/changes", changeRequest{Action: "add", Object: objectGlobal, Change: &pendingChange{Kind: kindAlertsRemove, Name: "x"}}, analyst); w.Code != http.StatusForbidden {
		t.Errorf("analyst: %d %s", w.Code, w.Body)
	}

	// Added, with its address and a signing secret.
	w := add(pendingChange{Kind: kindAlertsDestination, Destination: &alerts.Destination{Name: "chat", Kind: "webhook", Body: "chat", ShownAs: "made up"}, Secrets: &secretsChange{URL: hookURL, SigningSecret: signing}})
	var ch pendingChange
	decode(t, w, &ch)
	if w.Code != 200 || ch.Secrets != nil || ch.Destination.ShownAs != srv.URL+"/…" || !strings.Contains(ch.What, "its address set, its signing secret set") {
		t.Fatalf("add: %d %s", w.Code, w.Body)
	}
	if info, err := os.Stat(filepath.Join(d.cfg.StateDir, PendingSecretsFile)); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("pending secrets: %v %v", info, err)
	}
	var pv preview
	decode(t, call("GET", "/api/changes/preview?object=global", nil, admin), &pv)
	if pv.Error != "" || !pv.OnlyAlerts || pv.AlertsOut == nil || len(pv.AlertsOut.Destinations) != 1 {
		t.Fatalf("preview: %+v", pv)
	}
	if lines := strings.Join(pv.AlertsOut.Lines, "\n"); !strings.Contains(lines, "Added: chat: webhook to "+srv.URL+"/…, chat body, summary form, at most 30 alerts a minute") || !strings.Contains(lines, "Secrets of chat: its address set, its signing secret set") {
		t.Errorf("preview lines:\n%s", lines)
	}
	dp := pv.AlertsOut.Destinations[0]
	// Six alerts of the live run in the last day, under the limit of 30;
	// the sample is the newest, a6.
	if dp.Alerts != 6 || dp.OverLimit != 0 || dp.Summaries != 0 || dp.Checked != 6 || dp.Smaller != 0 || !strings.Contains(dp.SampleFrom, "of a live run, a6") || !strings.Contains(dp.Sample, `"text"`) {
		t.Errorf("preview of chat: %+v", dp)
	}
	if len(dp.Warnings) != 0 {
		t.Errorf("warnings: %v", dp.Warnings)
	}

	a := apply("the team's chat")
	if a.Unchanged || len(a.Notes) == 0 || !strings.Contains(a.Notes[len(a.Notes)-1], "reach ids-alerts") {
		t.Errorf("applied: %+v", a)
	}
	sec := readSecrets()
	if got := sec.Destinations["chat"]; got.URL != hookURL || len(got.SigningSecrets) != 1 || got.SigningSecrets[0] != signing {
		t.Errorf("secrets file: %+v", sec)
	}
	if info, _ := os.Stat(secretsPath); info.Mode().Perm()&0o027 != 0 {
		t.Errorf("secrets file mode %v", info.Mode())
	}
	if _, err := os.Stat(filepath.Join(d.cfg.StateDir, PendingSecretsFile)); !os.IsNotExist(err) {
		t.Errorf("the pending secrets stay: %v", err)
	}
	if text := read(t, machine); !strings.Contains(text, `"shown_as": "`+srv.URL+`/…"`) || !strings.Contains(text, `"body": "chat"`) {
		t.Errorf("machine file:\n%s", text)
	}

	// The test button: an admin's, once in 10 seconds a destination.
	w = call("POST", "/api/alerts-out/test", map[string]string{"name": "chat"}, admin)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"sent":true`) || hook.count() != 1 {
		t.Errorf("test: %d %s, %d received", w.Code, w.Body, hook.count())
	}
	if w := call("POST", "/api/alerts-out/test", map[string]string{"name": "chat"}, admin); w.Code != http.StatusTooManyRequests {
		t.Errorf("a second test at once: %d", w.Code)
	}
	d.clock.advance(11 * time.Second)
	if w := call("POST", "/api/alerts-out/test", map[string]string{"name": "chat"}, admin); w.Code != 200 || hook.count() != 2 {
		t.Errorf("a test 11 seconds later: %d %s", w.Code, w.Body)
	}
	if w := call("POST", "/api/alerts-out/test", map[string]string{"name": "chat"}, analyst); w.Code != http.StatusForbidden {
		t.Errorf("analyst's test: %d", w.Code)
	}
	if w := call("POST", "/api/alerts-out/test", map[string]string{"name": "nobody"}, admin); w.Code != http.StatusNotFound {
		t.Errorf("test of nobody: %d", w.Code)
	}

	// The card: not running, then the state ids-alerts writes, with an
	// error that names the address.
	var card alertsOutPage
	decode(t, call("GET", "/api/alerts-out", nil, analyst), &card)
	if !card.Configured || card.Admin || card.Running || len(card.Destinations) != 1 || card.OK || !strings.Contains(card.Line, "ids-alerts is not running") {
		t.Errorf("card: %+v", card)
	}
	if rows := card.Destinations[0].Secrets; len(rows) != 2 || !rows[0].Set || rows[1].Count != 1 || card.Destinations[0].Waits != "" {
		t.Errorf("secrets shown: %+v", card.Destinations[0])
	}
	state := &alerts.State{Schema: 1, Written: d.clock.now().Add(-2 * time.Second), Version: "test", Destinations: map[string]*alerts.DestinationState{
		"chat": {Sent: 3, LastSent: t0.Add(-time.Minute), LastError: "Post " + hookURL + ": refused", ErrorSince: t0.Add(-30 * time.Second), Waiting: 2},
	}, Open: []alerts.Problem{{Check: alerts.CheckSilent, Since: t0, Message: "ids-live writes nothing; " + hookURL}}}
	if err := alerts.WriteState(d.srv.cfg.AlertsState, state); err != nil {
		t.Fatal(err)
	}
	decode(t, call("GET", "/api/alerts-out", nil, admin), &card)
	if !card.Running || !card.Admin || card.OK || !strings.Contains(card.Line, "chat fails since") || !strings.Contains(card.Line, "1 health problem open") {
		t.Errorf("card with a state: %+v", card)
	}
	if st := card.Destinations[0].State; st == nil || st.Sent != 3 || st.Waiting != 2 || !strings.Contains(st.LastError, "[secret]") {
		t.Errorf("state shown: %+v", st)
	}
	var eng struct {
		AlertsOut alertsLine `json:"alerts_out"`
	}
	decode(t, call("GET", "/api/engine", nil, analyst), &eng)
	if eng.AlertsOut.Line != card.Line {
		t.Errorf("engine line %q, card %q", eng.AlertsOut.Line, card.Line)
	}

	// A new signing secret, the old one kept: only the secrets change, and
	// it is still a version.
	w = call("POST", "/api/alerts-out/signing-secret", nil, admin)
	var made map[string]string
	decode(t, w, &made)
	if !strings.HasPrefix(made["secret"], alerts.SecretPrefix) {
		t.Fatalf("signing secret: %s", w.Body)
	}
	secretWords = append(secretWords, strings.TrimPrefix(made["secret"], alerts.SecretPrefix))
	before := read(t, machine)
	w = add(pendingChange{Kind: kindAlertsDestination, Name: "chat", Destination: &alerts.Destination{Name: "chat", Kind: "webhook", Body: "chat"}, Secrets: &secretsChange{SigningSecret: made["secret"], KeepOld: true}})
	if w.Code != 200 || !strings.Contains(w.Body.String(), "a new signing secret set, the old one kept") {
		t.Fatalf("new signing secret: %d %s", w.Code, w.Body)
	}
	if a := apply("a new signing secret"); a.Unchanged || a.Version.ID == "" {
		t.Errorf("secrets alone: %+v", a)
	}
	if read(t, machine) != before {
		t.Errorf("the machine file changed:\n%s", read(t, machine))
	}
	if got := readSecrets().Destinations["chat"]; got.URL != hookURL || len(got.SigningSecrets) != 2 || got.SigningSecrets[0] != made["secret"] || got.SigningSecrets[1] != signing {
		t.Errorf("rotated: %+v", got)
	}

	// The section's own settings.
	if w := add(pendingChange{Kind: kindAlertsSection, AlertsSection: &alertsSection{DashboardURL: "https://ids.example.org:8443", Hostname: "ids-1"}}); w.Code != 200 {
		t.Fatalf("section: %d %s", w.Code, w.Body)
	}
	apply("links")
	if text := read(t, machine); !strings.Contains(text, `"dashboard_url": "https://ids.example.org:8443"`) || !strings.Contains(text, `"hostname": "ids-1"`) {
		t.Errorf("section:\n%s", text)
	}

	// Removed, with its secrets; the undo brings it back without them.
	// ids-alerts forgets the state of a destination removed.
	state.Destinations, state.Open = map[string]*alerts.DestinationState{}, nil
	if err := alerts.WriteState(d.srv.cfg.AlertsState, state); err != nil {
		t.Fatal(err)
	}
	if w := add(pendingChange{Kind: kindAlertsRemove, Name: "chat"}); w.Code != 200 {
		t.Fatalf("remove: %d %s", w.Code, w.Body)
	}
	removed := apply("no more chat")
	if strings.Contains(read(t, machine), `"chat"`) || len(readSecrets().Destinations) != 0 {
		t.Errorf("after the removal:\nmachine %s\nsecrets %+v", read(t, machine), readSecrets())
	}
	// An admin's access token never proposes this undo: it would change
	// where alerts are sent (MA3).
	// The token is made at the real time, after its owner's; the test's
	// clock then goes back to the records' time.
	was := d.clock.now()
	d.nowClock()
	tok, _ := d.token(t, "admin", "claude-admin", RoleAdmin)
	d.clock.set(was)
	if w := d.bearerDo("POST", "/api/changes", tok, changeRequest{Action: "undo", Version: removed.Version.ID, Reason: "bring chat back"}, nil); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "where alerts are sent") {
		t.Errorf("a token's undo of an alerts change: %d %s", w.Code, w.Body)
	}
	if w := call("POST", "/api/changes", changeRequest{Action: "undo", Version: removed.Version.ID}, admin); w.Code != 200 {
		t.Fatalf("undo: %d %s", w.Code, w.Body)
	}
	decode(t, call("GET", "/api/changes/preview?object=global", nil, admin), &pv)
	if pv.AlertsOut == nil || len(pv.AlertsOut.Destinations) != 1 || !strings.Contains(strings.Join(pv.AlertsOut.Destinations[0].Warnings, " "), "secret not set") {
		t.Errorf("undo preview: %+v", pv.AlertsOut)
	}
	back := apply("chat back")
	// Nor the undo of that undo, which would remove chat again.
	if w := d.bearerDo("POST", "/api/changes", tok, changeRequest{Action: "undo", Version: back.Version.ID, Reason: "remove chat again"}, nil); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "where alerts are sent") {
		t.Errorf("a token's undo of an undo of an alerts change: %d %s", w.Code, w.Body)
	}
	decode(t, call("GET", "/api/alerts-out", nil, admin), &card)
	if len(card.Destinations) != 1 || !strings.Contains(card.Destinations[0].Waits, "secret not set") {
		t.Errorf("after the undo: %+v", card.Destinations)
	}

	// No secret is in a pending change, a version, the change log, the
	// machine file or an answer.
	look := func(where, text string) {
		for _, s := range secretWords {
			if strings.Contains(text, s) {
				t.Errorf("%s holds a secret:\n%s", where, text)
			}
		}
	}
	filepath.WalkDir(d.cfg.StateDir, func(path string, e fs.DirEntry, err error) error {
		if err == nil && !e.IsDir() {
			look(path, read(t, path))
		}
		return nil
	})
	look("machine file", read(t, machine))
	for _, a := range answers {
		// A new signing secret is shown once, by design.
		if !strings.HasPrefix(a, "/api/alerts-out/signing-secret:") {
			look("answer", a)
		}
	}
}

// The preview counts what a destination would have got with its limit,
// and says what is wrong with its address.
func TestAlertsOutPreviewCounts(t *testing.T) {
	d, admin, _, _ := alertsDashboard(t)
	limit := 2
	ch := pendingChange{Kind: kindAlertsDestination, Destination: &alerts.Destination{Name: "siem", Kind: "syslog", Address: "localhost:5514", Transport: "udp", Format: "cef", PerMinute: &limit, MaxBytes: 1024}}
	if w := d.sendJSON("POST", "/api/changes", changeRequest{Action: "add", Object: objectGlobal, Change: &ch}, admin); w.Code != 200 {
		t.Fatalf("add: %d %s", w.Code, w.Body)
	}
	var pv preview
	decode(t, d.do("GET", "/api/changes/preview?object=global", nil, admin), &pv)
	if pv.AlertsOut == nil || len(pv.AlertsOut.Destinations) != 1 {
		t.Fatalf("preview: %+v", pv)
	}
	dp := pv.AlertsOut.Destinations[0]
	// Five alerts in one minute: two sent, three in one summary; one more
	// in another minute.
	if dp.Alerts != 3 || dp.OverLimit != 3 || dp.Summaries != 1 || dp.Checked != 3 || !strings.HasPrefix(dp.Sample, "<132>1 ") || !strings.Contains(dp.Sample, "CEF:0|") {
		t.Errorf("counts: %+v", dp)
	}
	if w := strings.Join(dp.Warnings, " "); !strings.Contains(w, "UDP is best effort") || strings.Contains(w, "fragments") {
		t.Errorf("warnings: %v", dp.Warnings)
	}
	// Only the alerts of one application from a score on; a limit over one
	// Ethernet datagram is warned of.
	ch.Destination.MaxBytes = 2048
	ch2 := ch
	ch2.Name = "siem"
	only := *ch.Destination
	only.Only = &alerts.Filter{Applications: []string{"blog"}}
	ch2.Destination = &only
	if w := d.sendJSON("POST", "/api/changes", changeRequest{Action: "add", Object: objectGlobal, Change: &ch2}, admin); w.Code != 200 {
		t.Fatalf("change: %d %s", w.Code, w.Body)
	}
	decode(t, d.do("GET", "/api/changes/preview?object=global", nil, admin), &pv)
	if dp := pv.AlertsOut.Destinations[0]; dp.Alerts != 0 || dp.Summaries != 0 || !strings.Contains(strings.Join(dp.Warnings, " "), "over 1452 bytes is split into fragments") {
		t.Errorf("filtered: %+v", dp)
	}

	// Without a machine file, the card says so.
	d.srv.control = newControl(idsCopy(t), d.cfg.StateDir, d.clock.now)
	var card alertsOutPage
	decode(t, d.do("GET", "/api/alerts-out", nil, admin), &card)
	if card.Configured || !card.OK || !strings.Contains(card.Line, "no machine file") {
		t.Errorf("format 0: %+v", card)
	}
}

// writeSecrets keeps the file's group and never opens it wider than 0640.
func TestWriteSecrets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.json")
	if err := os.WriteFile(path, nil, 0o664); err != nil {
		t.Fatal(err)
	}
	s := &alerts.Secrets{Schema: 1, Destinations: map[string]alerts.DestinationSecrets{"x": {URL: "https://h/p"}}}
	if err := writeSecrets(path, s); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0o640 {
		t.Errorf("mode %v", info.Mode())
	}
	var back alerts.Secrets
	if err := json.Unmarshal([]byte(read(t, path)), &back); err != nil || back.Destinations["x"].URL != "https://h/p" {
		t.Errorf("%s %v", read(t, path), err)
	}
	if got := redactSecrets("Post https://h/p/x?q=1: refused", alerts.DestinationSecrets{URL: "https://h/p/x?q=1"}); got != "Post [secret]: refused" {
		t.Errorf("redacted: %q", got)
	}
}
