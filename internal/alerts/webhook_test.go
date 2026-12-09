package alerts

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestSignVector checks the signature against the example of the Standard
// Webhooks libraries' tests.
func TestSignVector(t *testing.T) {
	key, err := SigningKey("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw")
	if err != nil {
		t.Fatal(err)
	}
	got := Sign([][]byte{key}, "msg_p5jXN8AQM9LWM0D4loKWxJek", 1614265330, []byte(`{"test": 2432232314}`))
	if want := "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
	for _, bad := range []string{"MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw", "whsec_%%%", "whsec_" + base64.StdEncoding.EncodeToString(make([]byte, 16))} {
		if _, err := SigningKey(bad); err == nil {
			t.Errorf("%q taken as a secret", bad)
		}
	}
	if _, err := SigningKey(NewSigningSecret()); err != nil {
		t.Errorf("a new secret: %v", err)
	}
}

// verify is a receiver's check, written from the specification: the
// timestamp within five minutes, then any v1 signature of the header.
func verify(secret string, h http.Header, body []byte, now time.Time) error {
	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, "whsec_"))
	if err != nil {
		return err
	}
	ts, err := strconv.ParseInt(h.Get("webhook-timestamp"), 10, 64)
	if err != nil {
		return err
	}
	if d := now.Sub(time.Unix(ts, 0)); d > 5*time.Minute || d < -5*time.Minute {
		return errors.New("timestamp too far")
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(h.Get("webhook-id") + "." + h.Get("webhook-timestamp") + "." + string(body)))
	want := mac.Sum(nil)
	for _, sig := range strings.Fields(h.Get("webhook-signature")) {
		v, b64, ok := strings.Cut(sig, ",")
		got, err := base64.StdEncoding.DecodeString(b64)
		if ok && v == "v1" && err == nil && hmac.Equal(got, want) {
			return nil
		}
	}
	return errors.New("no signature matches")
}

// TestChatText pins the chat text of the plan's example, and checks that
// text from the request can't notify anyone or become a link.
func TestChatText(t *testing.T) {
	rec := testRecord(t)
	golden(t, "chat.txt", []byte(ChatText(testSource.FromRecord(rec, FormSummary))+"\n"))

	rec.HTTP.Path = "/<!channel> @everyone `x` <http://evil.example|click> &amp;\nsecond line"
	rec.Findings[0].Message = "<@123456> @here"
	text := ChatText(testSource.FromRecord(rec, FormRecord))
	for _, never := range []string{"<!channel>", "<http://evil", "@everyone", "@here", "<@123456>", "\nsecond"} {
		if strings.Contains(text, never) {
			t.Errorf("the chat text holds %q:\n%s", never, text)
		}
	}
	// Every code span is closed on its line, and the only '<' is the link's.
	for _, line := range strings.Split(text, "\n") {
		if strings.Count(line, "`")%2 != 0 {
			t.Errorf("an open code span: %q", line)
		}
		if strings.Contains(line, "<") && !strings.HasPrefix(line, "<https://ids.example.org:8443/") {
			t.Errorf("a '<' in %q", line)
		}
	}
	body, _ := WebhookBody(testSource.FromRecord(rec, FormSummary), BodyChat)
	var b struct{ Text string }
	if err := json.Unmarshal(body, &b); err != nil || !strings.HasPrefix(b.Text, "IDS alert on ids-1: csic-shop") {
		t.Errorf("chat body %s: %v", body, err)
	}
}

// hook is a webhook receiver for the tests.
type hook struct {
	srv    *httptest.Server
	tries  atomic.Int32
	status atomic.Int32
	header http.Header
	body   []byte
}

func newHook(t *testing.T, path string) *hook {
	h := &hook{}
	h.status.Store(200)
	mux := http.NewServeMux()
	mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
		h.tries.Add(1)
		h.header = r.Header.Clone()
		h.body, _ = io.ReadAll(r.Body)
		switch s := int(h.status.Load()); s {
		case 302:
			http.Redirect(w, r, "https://elsewhere.example.org/x", http.StatusFound)
		case 503:
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(s)
			fmt.Fprint(w, "busy "+strings.Repeat("x", 10000))
		default:
			w.WriteHeader(s)
			fmt.Fprintf(w, "status %d for %s", s, r.URL.Path)
		}
	})
	h.srv = httptest.NewServer(mux)
	t.Cleanup(h.srv.Close)
	return h
}

// TestWebhookSend: signed, every outcome of choice 5, the address's path
// never in an error, no redirect followed, no proxy from the environment.
func TestWebhookSend(t *testing.T) {
	const path = "/hooks/T000SECRETPATH"
	h := newHook(t, path)
	secret, old := NewSigningSecret(), NewSigningSecret()
	k1, _ := SigningKey(secret)
	k2, _ := SigningKey(old)
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	w := &WebhookSender{URL: h.srv.URL + path + "?token=SECRETQUERY", Keys: [][]byte{k1, k2}}
	body := []byte(`{"schema":1}`)
	now := time.Now()

	r := w.Send(context.Background(), "65eq3fm2b5c7jhhkttmwuuztgr", body, now)
	if r.Outcome != Sent || r.Err != nil {
		t.Fatalf("200: %+v", r)
	}
	if err := verify(secret, h.header, h.body, now); err != nil {
		t.Errorf("the new secret: %v", err)
	}
	if err := verify(old, h.header, h.body, now); err != nil {
		t.Errorf("the old secret: %v", err)
	}
	if err := verify(secret, h.header, h.body, now.Add(6*time.Minute)); err == nil {
		t.Error("an old timestamp passed")
	}
	if h.header.Get("webhook-id") != "65eq3fm2b5c7jhhkttmwuuztgr" || h.header.Get("Content-Type") != "application/json" {
		t.Errorf("headers %v", h.header)
	}

	for _, tt := range []struct {
		status  int
		outcome Outcome
	}{{503, Retry}, {429, Retry}, {408, Retry}, {302, SettingsError}, {401, SettingsError}, {404, SettingsError}, {410, SettingsError}, {400, Refused}, {413, Refused}, {422, Refused}} {
		h.status.Store(int32(tt.status))
		before := h.tries.Load()
		r := w.Send(context.Background(), "id", body, now)
		if r.Outcome != tt.outcome || r.Status != tt.status {
			t.Errorf("%d: %+v", tt.status, r)
		}
		if h.tries.Load() != before+1 {
			t.Errorf("%d: %d tries", tt.status, h.tries.Load()-before)
		}
		if r.Err == nil || strings.Contains(r.Err.Error(), "SECRET") {
			t.Errorf("%d: error %v", tt.status, r.Err)
		}
		if tt.status == 503 && (r.RetryAfter != 7*time.Second || len(r.Err.Error()) > 300) {
			t.Errorf("503: retry after %v, error %d bytes", r.RetryAfter, len(r.Err.Error()))
		}
		if tt.status == 302 && !strings.Contains(r.Err.Error(), "elsewhere.example.org") {
			t.Errorf("302: %v", r.Err)
		}
	}

	// A network error names the host, never the path or the query.
	h.srv.Close()
	r = w.Send(context.Background(), "id", body, now)
	if r.Outcome != Retry || r.Err == nil || strings.Contains(r.Err.Error(), "SECRET") || strings.Contains(r.Err.Error(), "/hooks") {
		t.Errorf("closed: %+v", r)
	}

	// Plain HTTP to another machine is refused before connecting (AO11),
	// and so is the metadata address (AO15).
	for _, u := range []string{"http://10.255.255.1:9/hooks/SECRET", "https://169.254.169.254/hooks/SECRET"} {
		w := &WebhookSender{URL: u, Timeout: time.Second}
		r := w.Send(context.Background(), "id", body, now)
		if r.Outcome != SettingsError || !strings.Contains(r.Err.Error(), "address refused") || strings.Contains(r.Err.Error(), "SECRET") {
			t.Errorf("%s: %+v", u, r)
		}
	}
	if got := Shown(h.srv.URL + path); !strings.HasSuffix(got, "/…") || strings.Contains(got, "SECRET") {
		t.Errorf("shown as %q", got)
	}
}

// FuzzChatText: whatever the request holds, the chat text has no '<' but
// the link's, no '>' outside it, every '&' starts an entity, every code
// span closes on its line, and every '@' is followed by a zero-width
// space.
func FuzzChatText(f *testing.F) {
	f.Add("/<!channel>", "@everyone `x` &", "203.0.113.9")
	f.Fuzz(func(t *testing.T, path, message, ip string) {
		ev := Event{Schema: 1, Type: TypeAlert, ID: "x", Host: "ids-1", Link: "https://ids.example.org/alerts/x",
			Client: &Client{IP: ip}, Request: &Request{Method: "GET", Path: path}, Score: &Score{}, Rules: []Rule{{ID: 1, Message: message}}}
		text := ChatText(ev)
		lines := strings.Split(text, "\n")
		for i, line := range lines {
			if i == len(lines)-1 {
				line = strings.TrimPrefix(strings.TrimSuffix(line, "|Open in the dashboard>"), "<https://ids.example.org/alerts/x")
			}
			if strings.ContainsAny(line, "<>") {
				t.Fatalf("a '<' or '>' in %q", line)
			}
			if strings.Count(line, "`")%2 != 0 {
				t.Fatalf("an open code span: %q", line)
			}
			rest := line
			for {
				i := strings.Index(rest, "&")
				if i < 0 {
					break
				}
				if !strings.HasPrefix(rest[i:], "&amp;") && !strings.HasPrefix(rest[i:], "&lt;") && !strings.HasPrefix(rest[i:], "&gt;") {
					t.Fatalf("a bare '&' in %q", line)
				}
				rest = rest[i+1:]
			}
			if strings.Count(line, "@") != strings.Count(line, "@"+zwsp) {
				t.Fatalf("a mention may remain in %q", line)
			}
		}
	})
}
