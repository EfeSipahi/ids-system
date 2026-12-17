package alerts

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// The bodies of a webhook (AO5): the event as JSON, or a chat text.
const (
	BodyJSON = "json"
	BodyChat = "chat"
)

// SecretPrefix starts a Standard Webhooks signing secret: the rest is the
// base64 of 24 to 64 random bytes.
const SecretPrefix = "whsec_"

// SigningKey returns the key of a signing secret.
func SigningKey(secret string) ([]byte, error) {
	rest, ok := strings.CutPrefix(secret, SecretPrefix)
	if !ok {
		return nil, fmt.Errorf("a signing secret starts with %s", SecretPrefix)
	}
	key, err := base64.StdEncoding.DecodeString(rest)
	if err != nil {
		return nil, errors.New("a signing secret is whsec_ and base64")
	}
	if len(key) < 24 || len(key) > 64 {
		return nil, fmt.Errorf("a signing secret holds 24 to 64 bytes, not %d", len(key))
	}
	return key, nil
}

// NewSigningSecret makes a secret of 32 random bytes.
func NewSigningSecret() string {
	key := make([]byte, 32)
	rand.Read(key)
	return SecretPrefix + base64.StdEncoding.EncodeToString(key)
}

// Sign returns the value of the webhook-signature header (Standard
// Webhooks, version 1): for each key, "v1," and the base64 of HMAC-SHA256
// over "id.timestamp.body", separated by spaces, so two secrets can sign
// while a receiver changes over.
func Sign(keys [][]byte, id string, timestamp int64, body []byte) string {
	var sigs []string
	for _, key := range keys {
		mac := hmac.New(sha256.New, key)
		fmt.Fprintf(mac, "%s.%d.", id, timestamp)
		mac.Write(body)
		sigs = append(sigs, "v1,"+base64.StdEncoding.EncodeToString(mac.Sum(nil)))
	}
	return strings.Join(sigs, " ")
}

// WebhookBody returns the body of an event: its JSON, or {"text": ...}
// for a chat tool.
func WebhookBody(ev Event, body string) ([]byte, error) {
	if body == BodyChat {
		return JSON(struct {
			Text string `json:"text"`
		}{ChatText(ev)})
	}
	return JSON(ev)
}

// ChatText returns the short text of an event for a chat tool: Slack,
// Mattermost, or Discord's Slack-compatible address (section 6.6 of the
// plan). Text from the request, or from a message that can carry request
// content, is put in a code span by chatCode, so that it can't notify
// anyone or become a link.
func ChatText(ev Event) string {
	sum := ev
	if ev.Record != nil {
		summarise(&sum, ev.Record)
	}
	var b strings.Builder
	switch ev.Type {
	case TypeAlert:
		fmt.Fprintf(&b, "IDS alert on %s", chatPlain(ev.Host))
		if sum.Application != "" {
			fmt.Fprintf(&b, ": %s", chatPlain(sum.Application))
		}
		fmt.Fprintf(&b, ", score %d (threshold %d)", sum.Score.Total, sum.Score.Threshold)
		if o := sum.Outbound; o != nil {
			fmt.Fprintf(&b, ", response score %d (threshold %d)", o.Total, o.Threshold)
		}
		b.WriteString("\n")
		ip := ""
		if sum.Client != nil {
			ip = sum.Client.IP
		}
		fmt.Fprintf(&b, "%s from %s", chatCode(sum.Request.Method+" "+sum.Request.Path), chatCode(ip))
		for _, r := range sum.Rules {
			fmt.Fprintf(&b, "\n%d %s", r.ID, chatCode(r.Message))
		}
		if sum.RulesOmitted > 0 {
			fmt.Fprintf(&b, "\nand %d more rules", sum.RulesOmitted)
		}
		for _, p := range sum.Profile {
			fmt.Fprintf(&b, "\nprofile: %s %s", chatPlain(p.Kind), chatCode(p.Location))
		}
		if sum.ML.Found() {
			fmt.Fprintf(&b, "\nML %s", chatPlain(sum.ML.Text(2)))
		}
	case TypeSummary:
		fmt.Fprintf(&b, "IDS on %s: %s", chatPlain(ev.Host), chatPlain(ev.Message))
		for _, c := range ev.TopClients {
			fmt.Fprintf(&b, "\n%s: %d", chatCode(c.IP), c.Alerts)
		}
		for _, r := range ev.TopRules {
			fmt.Fprintf(&b, "\nrule %d: %d", r.ID, r.Alerts)
		}
	case TypeHealth:
		what := map[string]string{StateBegan: "problem", StateContinues: "still a problem", StateEnded: "resolved"}[ev.State]
		if what == "" {
			what = "notice"
		}
		fmt.Fprintf(&b, "IDS health on %s, %s: %s", chatPlain(ev.Host), what, chatPlain(ev.Message))
	default:
		fmt.Fprintf(&b, "IDS %s from %s: %s", ev.Type, chatPlain(ev.Host), chatPlain(ev.Message))
	}
	if ev.Link != "" {
		fmt.Fprintf(&b, "\n<%s|Open in the dashboard>", chatEscape(ev.Link))
	}
	return b.String()
}

// zwsp is a zero-width space. Put after an '@' it stops Mattermost and
// Discord from reading a mention (@channel, @everyone, <@id>).
const zwsp = "​"

// chatEscape escapes what Slack asks every sender to escape: '&', '<' and
// '>'. With '<' escaped, Slack's <!channel> and links can't be formed.
func chatEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// chatPlain is text of our own or of the settings, outside a code span:
// escaped, one line, and without mentions.
func chatPlain(s string) string {
	s = strings.NewReplacer("\r", " ", "\n", " ", "@", "@"+zwsp).Replace(s)
	return chatEscape(s)
}

// chatCode puts text from the request in a code span: its backticks
// removed, one line, '&', '<' and '>' escaped, and a zero-width space
// after each '@'. An empty text is shown as "-".
func chatCode(s string) string {
	// Cut first, so the cut can't part an '@' from its zero-width space.
	s = strings.NewReplacer("`", "'", "@", "@"+zwsp).Replace(Cut(noControls(s, false), 300))
	if strings.TrimSpace(s) == "" {
		s = "-"
	}
	return "`" + chatEscape(s) + "`"
}

// The outcomes of a try to send (choice 5 of the plan).
type Outcome int

const (
	// Sent: any 2xx answer.
	Sent Outcome = iota
	// Retry: a network error, a timeout, 408, 429 or 5xx; tried again,
	// waiting longer each time.
	Retry
	// SettingsError: 3xx, 401, 403, 404, 410: the destination keeps its
	// place and is tried again every five minutes until an admin changes
	// it.
	SettingsError
	// Refused: 400, 413, 422 and any other 4xx: this event is counted as
	// not sent, and the next one is tried.
	Refused
)

func (o Outcome) String() string {
	return [...]string{"sent", "retry", "settings error", "refused"}[o]
}

// Classify returns the outcome of an HTTP status.
func Classify(status int) Outcome {
	switch {
	case status >= 200 && status < 300:
		return Sent
	case status == 408, status == 429, status >= 500:
		return Retry
	case status >= 300 && status < 400, status == 401, status == 403, status == 404, status == 410:
		return SettingsError
	}
	return Refused
}

// WebhookSender sends events to one webhook address. The address is a
// secret (AO9): it never appears in an error.
type WebhookSender struct {
	URL      string
	Keys     [][]byte // signing keys; none sends unsigned
	TLS      *tls.Config
	Insecure bool
	// Timeout limits one try; 15 seconds when 0, the least Standard
	// Webhooks advises.
	Timeout time.Duration

	client *http.Client
}

// Result is what one try came to.
type Result struct {
	Outcome Outcome
	Status  int
	// RetryAfter is what a Retry-After header asked, 0 without one.
	RetryAfter time.Duration
	// Err says what went wrong, without the address's path or query.
	Err error
}

// Send posts one body. id is the event's id, the webhook-id header, the
// same for every try of an event.
func (w *WebhookSender) Send(ctx context.Context, id string, body []byte, now time.Time) Result {
	if w.client == nil {
		w.client = w.newClient()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.URL, bytes.NewReader(body))
	if err != nil {
		return Result{Outcome: SettingsError, Err: w.redact(err)}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "ids-alerts")
	if len(w.Keys) > 0 {
		ts := now.Unix()
		req.Header.Set("webhook-id", id)
		req.Header.Set("webhook-timestamp", strconv.FormatInt(ts, 10))
		req.Header.Set("webhook-signature", Sign(w.Keys, id, ts, body))
	}
	resp, err := w.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		if errors.Is(err, ErrAddressRefused) {
			return Result{Outcome: SettingsError, Err: w.redact(err)}
		}
		return Result{Outcome: Retry, Err: w.redact(err)}
	}
	defer resp.Body.Close()
	// At most 4 KB of the answer, for the error; the rest is dropped.
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	r := Result{Outcome: Classify(resp.StatusCode), Status: resp.StatusCode}
	if s := resp.Header.Get("Retry-After"); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			r.RetryAfter = time.Duration(n) * time.Second
		} else if t, err := http.ParseTime(s); err == nil && t.After(now) {
			r.RetryAfter = t.Sub(now)
		}
	}
	if r.Outcome != Sent {
		text := strings.TrimSpace(noControls(string(answer), false))
		if r.Outcome == SettingsError && resp.StatusCode >= 300 && resp.StatusCode < 400 {
			if loc, err := url.Parse(resp.Header.Get("Location")); err == nil && loc.Host != "" {
				text = "it points to " + loc.Host
			}
		}
		msg := resp.Status
		if text != "" {
			msg += ": " + Cut(text, 200)
		}
		r.Err = w.redact(errors.New(msg))
	}
	return r
}

// newClient makes the HTTP client of AO11, AO13, AO14 and AO15: no proxy,
// not even from the environment; no redirect followed; every address
// checked after its name is resolved; no cookies kept.
func (w *WebhookSender) newClient() *http.Client {
	u, _ := url.Parse(w.URL)
	plain := u == nil || u.Scheme != "https"
	timeout := w.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	tlsConfig := w.TLS
	if tlsConfig == nil {
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:               nil,
			DialContext:         dialer(timeout, plain, w.Insecure).DialContext,
			TLSClientConfig:     tlsConfig,
			TLSHandshakeTimeout: timeout,
			MaxIdleConns:        2,
			IdleConnTimeout:     90 * time.Second,
			ForceAttemptHTTP2:   true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// redact writes an error again without the address's path, query or
// user: a webhook's address is often its secret. Go's own errors quote the
// whole address.
func (w *WebhookSender) redact(err error) error {
	if err == nil {
		return nil
	}
	text := err.Error()
	u, perr := url.Parse(w.URL)
	if perr != nil {
		return errors.New(strings.ReplaceAll(text, w.URL, "…"))
	}
	for _, secret := range []string{w.URL, u.String(), u.RawQuery, u.EscapedPath(), u.Path, u.User.String()} {
		if len(secret) > 1 {
			text = strings.ReplaceAll(text, secret, "…")
		}
	}
	return errors.New(text)
}

// Shown returns how a webhook's address may be shown: its scheme and host
// (AO9).
func Shown(address string) string {
	u, err := url.Parse(address)
	if err != nil || u.Host == "" {
		return "…"
	}
	return u.Scheme + "://" + u.Host + "/…"
}
