package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/EfeSipahi/ids-system/internal/alerts"
)

// files writes a machine file with one webhook destination, hook, and its
// secrets file; secret false leaves the secret out.
func files(t *testing.T, url string, secret bool) (machine, secrets, state string) {
	t.Helper()
	dir := t.TempDir()
	machine = filepath.Join(dir, "ids.machine.json")
	secrets = filepath.Join(dir, "alerts-secrets.json")
	state = filepath.Join(dir, "state")
	os.Mkdir(state, 0o750)
	os.Mkdir(filepath.Join(dir, "records"), 0o700)
	os.WriteFile(machine, []byte(`{"format": 1, "policy": "ids.json", "records": {"dir": "records"},
  "alerts": {"hostname": "ids-test", "secrets": "alerts-secrets.json",
    "destinations": [{"name": "hook", "kind": "webhook", "shown_as": "http://127.0.0.1/…"}]}}`), 0o600)
	body := `{"schema": 1, "destinations": {}}`
	if secret {
		body = `{"schema": 1, "destinations": {"hook": {"url": "` + url + `/SECRET-PATH", "signing_secrets": ["` + alerts.NewSigningSecret() + `"]}}}`
	}
	os.WriteFile(secrets, []byte(body), 0o600)
	return machine, secrets, state
}

func server(t *testing.T, status int) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("webhook-signature") == "" {
			status = 400
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func runIt(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

// TestCheck: -check says where events go, without secrets, and fails on a
// destination that isn't ready.
func TestCheck(t *testing.T) {
	srv := server(t, 200)
	machine, _, _ := files(t, srv.URL, true)
	code, out, errOut := runIt("-check", "-config", machine)
	if code != 0 || !strings.Contains(out, "Destination:     hook: webhook to http://127.0.0.1/…, json body, summary form, at most 30 alerts a minute") || !strings.Contains(out, "Sent as host:    ids-test") {
		t.Errorf("check: %d\n%s%s", code, out, errOut)
	}
	if strings.Contains(out+errOut, "SECRET-PATH") || strings.Contains(out+errOut, "whsec_") {
		t.Error("a secret was printed")
	}
	machine, _, _ = files(t, srv.URL, false)
	code, out, _ = runIt("-check", "-config", machine)
	if code != 1 || !strings.Contains(out, "not ready: destination hook: secret not set: its address") {
		t.Errorf("check without the secret: %d\n%s", code, out)
	}
}

// TestSendTest: -test sends one signed test event and says what came back.
func TestSendTest(t *testing.T) {
	machine, _, _ := files(t, server(t, 200).URL, true)
	if code, out, errOut := runIt("-test", "hook", "-config", machine); code != 0 || out != "hook: sent: the answer was 200\n" {
		t.Errorf("test: %d %q %q", code, out, errOut)
	}
	machine, _, _ = files(t, server(t, 503).URL, true)
	if code, out, _ := runIt("-test", "hook", "-config", machine); code != 1 || !strings.HasPrefix(out, "hook: retry: the answer was 503: 503 Service Unavailable") || strings.Contains(out, "SECRET-PATH") {
		t.Errorf("test, 503: %d %q", code, out)
	}
	if code, _, errOut := runIt("-test", "nobody", "-config", machine); code != 1 || !strings.Contains(errOut, `there is no destination named "nobody"`) {
		t.Errorf("test, no such: %d %q", code, errOut)
	}
}

// TestRun: it runs until stopped, writes its state file, and stops with 0;
// it can't start without a records folder.
func TestRun(t *testing.T) {
	machine, _, state := files(t, server(t, 200).URL, true)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int)
	var stderr bytes.Buffer
	go func() { done <- run(ctx, []string{"-config", machine, "-state", state}, &bytes.Buffer{}, &stderr) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(state, alerts.StateFile)); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no state file")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if code := <-done; code != 0 || !strings.Contains(stderr.String(), "sending to hook") {
		t.Errorf("run: %d\n%s", code, stderr.String())
	}

	os.WriteFile(machine, []byte(`{"format": 1, "policy": "ids.json"}`), 0o600)
	if code, _, errOut := runIt("-config", machine, "-state", state); code != 2 || !strings.Contains(errOut, "has no records folder") {
		t.Errorf("no records: %d %q", code, errOut)
	}
	if code, out, _ := runIt("-version"); code != 0 || !strings.HasPrefix(out, "ids-alerts ") {
		t.Errorf("version: %d %q", code, out)
	}
}
