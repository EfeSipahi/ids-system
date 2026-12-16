package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/EfeSipahi/ids-system/internal/mcpserver"
)

const testToken = mcpserver.TokenPrefix + "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

// dashboard is a dashboard that knows testToken; its fingerprint is the
// second value.
func dashboard(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"error":"this token is not known"}`))
			return
		}
		json.NewEncoder(w).Encode(mcpserver.TokenInfo{Name: "claude-here", Owner: "ayse", Role: mcpserver.RoleAnalyst,
			Expires: time.Now().Add(30*24*time.Hour + time.Hour), Version: "0.4.0"})
	}))
	t.Cleanup(srv.Close)
	return srv, mcpserver.Fingerprint(srv.Certificate().Raw)
}

func tokenFile(t *testing.T, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "token")
	os.WriteFile(p, []byte(testToken+"\n"), mode)
	os.Chmod(p, mode)
	return p
}

func noEnv(string) string { return "" }

func runIt(env func(string) string, args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), args, env, strings.NewReader(""), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestVersion(t *testing.T) {
	code, out, _ := runIt(noEnv, "-version")
	if code != 0 || !strings.HasPrefix(out, "ids-mcp ") {
		t.Errorf("%d %q", code, out)
	}
}

func TestFlags(t *testing.T) {
	srv, fp := dashboard(t)
	tok := tokenFile(t, 0o600)
	cases := []struct {
		args []string
		code int
		want string
	}{
		{[]string{"-dashboard", srv.URL, "-fingerprint", fp}, 2, "give the access token"},
		{[]string{"-token-file", tok, "extra"}, 2, `unexpected argument "extra"`},
		{[]string{"-nosuch"}, 2, "flag provided but not defined"},
		{[]string{"-dashboard", srv.URL, "-token-file", tok}, 2, "never connects without checking"},
		{[]string{"-dashboard", "http://127.0.0.1:8443", "-fingerprint", fp, "-token-file", tok}, 2, "https://"},
		{[]string{"-dashboard", srv.URL, "-fingerprint", "AB", "-token-file", tok}, 2, "not a SHA-256 fingerprint"},
		{[]string{"-dashboard", srv.URL, "-fingerprint", fp, "-token-file", tokenFile(t, 0o644)}, 1, "chmod 600"},
		{[]string{"-dashboard", srv.URL, "-fingerprint", fp, "-token-file", filepath.Join(t.TempDir(), "none")}, 1, "the token file"},
		{[]string{"-check", "-dashboard", srv.URL, "-fingerprint", strings.Repeat("00:", 31) + "00", "-token-file", tok}, 1, "not the one given"},
		// -tools: names checked first, the role's groups once the token
		// is known (an analyst's here).
		{[]string{"-tools", "read,nosuch", "-dashboard", srv.URL, "-fingerprint", fp, "-token-file", tok}, 2, `"nosuch" is not a group`},
		{[]string{"-check", "-tools", "read,admin", "-dashboard", srv.URL, "-fingerprint", fp, "-token-file", tok}, 2, "doesn't allow the group admin"},
	}
	for _, c := range cases {
		code, out, errOut := runIt(noEnv, c.args...)
		if code != c.code || !strings.Contains(errOut, c.want) || out != "" {
			t.Errorf("%v: %d %q %q, want %d and %q", c.args, code, out, errOut, c.code, c.want)
		}
	}
}

func TestCheck(t *testing.T) {
	srv, fp := dashboard(t)
	code, out, errOut := runIt(noEnv, "-check", "-dashboard", srv.URL, "-fingerprint", fp, "-token-file", tokenFile(t, 0o600))
	if code != 0 || errOut != "" {
		t.Fatalf("%d %q", code, errOut)
	}
	for _, want := range []string{
		"Dashboard:    " + srv.URL + ", version 0.4.0\n",
		"Certificate:  pinned, SHA-256 " + fp + "\n",
		`Token:        "claude-here" of ayse, analyst` + "\n",
		"(in 30 days)\n",
		"Addresses:    pseudonyms in place of clients' addresses\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("-check lacks %q:\n%s", want, out)
		}
	}
	// The tools: their count, then their names (mcpserver's tests check
	// which tools each role gets).
	m := regexp.MustCompile(`\nTools: +(\d+): (.+)\n`).FindStringSubmatch(out)
	if m == nil || m[1] != strconv.Itoa(len(strings.Split(m[2], ", "))) || !strings.HasPrefix(m[2], "overview, list_alerts, ") || !strings.Contains(m[2], ", propose_change, ") {
		t.Errorf("-check's tools: %q", m)
	}
	if strings.Contains(out, testToken) {
		t.Error("-check prints the token")
	}
	if !strings.Contains(out, "Groups:       read, change, sandbox, analyse (all the role allows)\n") {
		t.Errorf("-check's groups:\n%s", out)
	}
	// -tools keeps some groups.
	code, out, errOut = runIt(noEnv, "-check", "-tools", "read, sandbox", "-dashboard", srv.URL, "-fingerprint", fp, "-token-file", tokenFile(t, 0o600))
	m = regexp.MustCompile(`\nTools: +(\d+): (.+)\n`).FindStringSubmatch(out)
	if code != 0 || !strings.Contains(out, "Groups:       read, sandbox (-tools)\n") || m == nil || m[1] != "28" || strings.Contains(m[2], "propose_change") || !strings.Contains(m[2], "run_mix") {
		t.Errorf("-tools read,sandbox: %d %q %q", code, errOut, m)
	}
	// The token from the environment.
	env := func(k string) string {
		if k == tokenEnv {
			return " " + testToken + "\n"
		}
		return ""
	}
	if code, _, errOut := runIt(env, "-check", "-dashboard", srv.URL, "-fingerprint", fp); code != 0 {
		t.Errorf("the token from %s: %d %q", tokenEnv, code, errOut)
	}
	bad := func(k string) string {
		if k == tokenEnv {
			return "not-a-token"
		}
		return ""
	}
	if code, _, errOut := runIt(bad, "-check", "-dashboard", srv.URL, "-fingerprint", fp); code != 1 || !strings.Contains(errOut, tokenEnv) || strings.Contains(errOut, "not-a-token") {
		t.Errorf("a bad %s: %d %q", tokenEnv, code, errOut)
	}
}

// TestServe: over standard input and output, ids-mcp speaks MCP and
// nothing else, and stops when its input closes.
func TestServe(t *testing.T) {
	srv, fp := dashboard(t)
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	var stderr bytes.Buffer
	done := make(chan int)
	go func() {
		done <- run(context.Background(), []string{"-dashboard", srv.URL, "-fingerprint", fp, "-token-file", tokenFile(t, 0o600)},
			noEnv, inR, outW, &stderr)
		outW.Close()
	}()
	lines := bufio.NewScanner(outR)
	send := func(s string) {
		if _, err := io.WriteString(inW, s+"\n"); err != nil {
			t.Fatal(err)
		}
	}
	answer := func() map[string]any {
		if !lines.Scan() {
			t.Fatalf("no answer: %v", lines.Err())
		}
		var m map[string]any
		if err := json.Unmarshal(lines.Bytes(), &m); err != nil || m["jsonrpc"] != "2.0" {
			t.Fatalf("not JSON-RPC on standard output: %q", lines.Text())
		}
		return m
	}
	send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`)
	init := answer()
	result, _ := init["result"].(map[string]any)
	info, _ := result["serverInfo"].(map[string]any)
	if info["name"] != "ids-mcp" || result["protocolVersion"] != "2025-11-25" {
		t.Errorf("initialize: %v", init)
	}
	send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	send(`{"jsonrpc":"2.0","id":2,"method":"ping"}`)
	if a := answer(); a["id"] != float64(2) || a["error"] != nil {
		t.Errorf("ping: %v", a)
	}
	inW.Close()
	select {
	case code := <-done:
		if code != 0 {
			t.Errorf("exit %d: %s", code, stderr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("ids-mcp did not stop when its input closed")
	}
	for lines.Scan() {
		t.Errorf("more on standard output: %q", lines.Text())
	}
	if !strings.Contains(stderr.String(), `the token "claude-here" (analyst) of ayse`) || strings.Contains(stderr.String(), testToken) {
		t.Errorf("standard error: %q", stderr.String())
	}
}
