package mcpserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/EfeSipahi/ids-system/internal/version"
)

// DefaultURL is the dashboard's address when none is given: its own
// default listening address (Z11).
const DefaultURL = "https://127.0.0.1:8443"

// defaultTimeout bounds one call to the dashboard. The dashboard ends an
// answer after 60 seconds (its WriteTimeout); a little more lets its own
// error arrive.
const defaultTimeout = 70 * time.Second

// maxAnswer is the most of one answer of the dashboard that is read. The
// largest, the list of every rule, is under 1 MB.
const maxAnswer = 8 << 20

// Options says how to reach the dashboard.
type Options struct {
	// URL is the dashboard's address, such as https://127.0.0.1:8443.
	URL string
	// Fingerprint is the SHA-256 fingerprint of the dashboard's
	// certificate, as ids-dashboard prints it at start: pairs of hex digits,
	// with or without colons. Either it or CAFile is given.
	Fingerprint string
	// CAFile names PEM certificates of the authorities that may sign the
	// dashboard's certificate, for a dashboard with a certificate of its
	// own (tls_cert, tls_key).
	CAFile string
	// Token is the access token, made on the dashboard's Account page.
	Token string
	// Timeout bounds one call; zero means 70 seconds.
	Timeout time.Duration
}

// Dashboard calls the dashboard's API with an access token.
type Dashboard struct {
	base   url.URL
	token  string
	client *http.Client
	// Checked says how the certificate is checked, for -check.
	Checked string
}

// NewDashboard checks the options and makes the client. It never
// connects without checking the dashboard's certificate: against the
// fingerprint, or against the authorities of the CA file.
func NewDashboard(o Options) (*Dashboard, error) {
	base, err := parseURL(o.URL)
	if err != nil {
		return nil, err
	}
	if err := CheckToken(o.Token); err != nil {
		return nil, err
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	var checked string
	switch {
	case o.Fingerprint != "" && o.CAFile != "":
		return nil, errors.New("give the certificate's fingerprint or a CA file, not both")
	case o.Fingerprint != "":
		pin, err := ParseFingerprint(o.Fingerprint)
		if err != nil {
			return nil, err
		}
		// The dashboard's own certificate is signed by no authority: the
		// pin below checks it in place of one.
		tc.InsecureSkipVerify = true
		tc.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("the dashboard sent no certificate")
			}
			raw := cs.PeerCertificates[0].Raw
			if sha256.Sum256(raw) != pin {
				return fmt.Errorf("the dashboard's certificate has the fingerprint %s, not the one given: if the dashboard made a new certificate, give its new fingerprint", Fingerprint(raw))
			}
			return nil
		}
		checked = "pinned, SHA-256 " + formatHex(pin[:])
	case o.CAFile != "":
		pem, err := os.ReadFile(o.CAFile)
		if err != nil {
			return nil, fmt.Errorf("the CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("the CA file %s holds no PEM certificate", o.CAFile)
		}
		tc.RootCAs = pool
		checked = "signed by an authority of " + o.CAFile
	default:
		return nil, errors.New("give the dashboard certificate's fingerprint, which ids-dashboard prints at start, or a CA file: ids-mcp never connects without checking the certificate")
	}
	timeout := o.Timeout
	if timeout == 0 {
		timeout = defaultTimeout
	}
	transport := &http.Transport{
		// The token goes only to the dashboard: the environment's proxy
		// settings are not used.
		Proxy:               nil,
		DialContext:         (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
		TLSClientConfig:     tc,
		TLSHandshakeTimeout: 10 * time.Second,
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        4,
		IdleConnTimeout:     time.Minute,
	}
	return &Dashboard{
		base:  *base,
		token: o.Token,
		client: &http.Client{
			Transport: transport,
			Timeout:   timeout,
			// A redirect is never followed: the token would go with it.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		Checked: checked,
	}, nil
}

// URL is the dashboard's address.
func (d *Dashboard) URL() string { return d.base.String() }

func parseURL(s string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("the dashboard's address %q: %v", s, err)
	}
	switch {
	case u.Scheme != "https":
		return nil, fmt.Errorf("the dashboard's address %q must start with https://", s)
	case u.Host == "" || u.Hostname() == "":
		return nil, fmt.Errorf("the dashboard's address %q has no host", s)
	case u.User != nil:
		return nil, fmt.Errorf("the dashboard's address %q must not hold a user name", s)
	case u.Path != "" && u.Path != "/", u.RawQuery != "", u.Fragment != "":
		return nil, fmt.Errorf("the dashboard's address %q must be only https://host:port", s)
	}
	return &url.URL{Scheme: "https", Host: u.Host}, nil
}

// ParseFingerprint reads a SHA-256 fingerprint: 32 pairs of hex digits,
// with or without colons, in either case.
func ParseFingerprint(s string) ([32]byte, error) {
	var pin [32]byte
	h := strings.NewReplacer(":", "", " ", "").Replace(strings.TrimSpace(s))
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != len(pin) {
		return pin, fmt.Errorf("the fingerprint %q is not a SHA-256 fingerprint: 32 pairs of hex digits, such as the line ids-dashboard prints at start", s)
	}
	copy(pin[:], b)
	return pin, nil
}

// Fingerprint returns the SHA-256 fingerprint of a certificate's DER bytes
// as the dashboard prints it (dashboard.Fingerprint): pairs of capital hex
// digits joined by colons.
func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return formatHex(sum[:])
}

func formatHex(b []byte) string {
	parts := make([]string, len(b))
	for i, c := range b {
		parts[i] = fmt.Sprintf("%02X", c)
	}
	return strings.Join(parts, ":")
}

// Error is an answer of the dashboard other than 200 OK, with the
// message the dashboard gave.
type Error struct {
	Status  int
	Message string
}

func (e *Error) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("the dashboard answered %d %s", e.Status, http.StatusText(e.Status))
	}
	return fmt.Sprintf("the dashboard answered %d: %s", e.Status, e.Message)
}

// maxRetryWait is the longest wait of a 429 answer that call waits out
// itself, at most retries times: the token's request rate (20 at once, 2 a
// second) slows a burst of tool calls rather than failing them. A longer
// wait, such as that of the proposals an hour, is the tool's error. The
// dashboard refuses a request over a limit before it handles it, so
// sending it again is safe.
const (
	maxRetryWait = 2 * time.Second
	retries      = 3
)

// rawBody is a body sent as it is, as text, rather than as JSON.
type rawBody string

// formBody is a body sent as it is, with its own content type: a
// multipart form, as Analyse files takes its files.
type formBody struct {
	contentType string
	data        []byte
}

// call sends one request to the dashboard and reads its JSON answer into
// out. body, when not nil, is sent as JSON, or as it is when a rawBody.
func (d *Dashboard) call(ctx context.Context, method, path string, query url.Values, body, out any) error {
	for try := 1; ; try++ {
		wait, err := d.callOnce(ctx, method, path, query, body, out)
		if wait <= 0 || wait > maxRetryWait || try > retries {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(wait):
		}
	}
}

// callOnce sends the request once. On a 429 answer it also returns the
// wait the dashboard asked for.
func (d *Dashboard) callOnce(ctx context.Context, method, path string, query url.Values, body, out any) (time.Duration, error) {
	u := d.base
	u.Path = path
	u.RawQuery = query.Encode()
	var rd io.Reader
	contentType := "application/json"
	if raw, ok := body.(rawBody); ok {
		rd, contentType = strings.NewReader(string(raw)), "text/plain; charset=utf-8"
	} else if form, ok := body.(formBody); ok {
		rd, contentType = bytes.NewReader(form.data), form.contentType
	} else if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), rd)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+d.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "ids-mcp/"+version.Version)
	if body != nil {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("the dashboard is not reachable at %s: %w", d.URL(), unwrapURL(err))
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil {
		return 0, fmt.Errorf("reading the dashboard's answer: %w", err)
	}
	if len(data) > maxAnswer {
		return 0, fmt.Errorf("the dashboard's answer is larger than %d MB", maxAnswer>>20)
	}
	// 202 is an analysis started.
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		e := &Error{Status: resp.StatusCode}
		var msg struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(data, &msg) == nil {
			e.Message = msg.Error
		}
		var wait time.Duration
		if resp.StatusCode == http.StatusTooManyRequests {
			if n, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && n > 0 {
				wait = time.Duration(n) * time.Second
			}
		}
		return wait, e
	}
	if err := json.Unmarshal(data, out); err != nil {
		return 0, fmt.Errorf("the dashboard's answer is not what ids-mcp expects: %v", err)
	}
	return 0, nil
}

// unwrapURL drops the *url.Error around a transport's error, which would
// repeat the method and the address.
func unwrapURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// The roles a token can have (MC3, MA1 of docs/mcp/development-plan-mcp-2.md):
// an admin's token proposes what an admin may change, and applies nothing.
const (
	RoleViewer  = "viewer"
	RoleAnalyst = "analyst"
	RoleAdmin   = "admin"
)

// TokenInfo is the dashboard's answer about the token (GET /api/token).
type TokenInfo struct {
	// ID is the token's id, which its proposals carry as token_id: the
	// token may take back only those.
	ID string `json:"id"`
	// Name is the token's name, which the change log shows as "via".
	Name string `json:"name"`
	// Owner is the user who made the token.
	Owner string `json:"owner"`
	// Role is the token's role now: the lower of its own and its owner's.
	Role    string    `json:"role"`
	Expires time.Time `json:"expires"`
	// Addresses is whether the token sees clients' addresses, rather than
	// pseudonyms (MC6).
	Addresses bool `json:"addresses"`
	// Version is the dashboard's version.
	Version string `json:"version"`
}

// ErrNoTokens is the answer of a dashboard older than access tokens.
var ErrNoTokens = errors.New("this dashboard has no access tokens: update it to the same version as ids-mcp (" + version.Version + ")")

// Who asks the dashboard who the token is.
func (d *Dashboard) Who(ctx context.Context) (TokenInfo, error) {
	var info TokenInfo
	err := d.call(ctx, http.MethodGet, "/api/token", nil, nil, &info)
	var e *Error
	if errors.As(err, &e) {
		switch {
		case e.Status == http.StatusNotFound,
			// An older dashboard sends a request without a login to its
			// login page.
			e.Status >= 300 && e.Status < 400:
			return info, ErrNoTokens
		case e.Status == http.StatusUnauthorized && e.Message != "":
			return info, fmt.Errorf("the dashboard refused the token: %s", e.Message)
		}
	}
	if err != nil {
		return info, err
	}
	if info.Role != RoleViewer && info.Role != RoleAnalyst && info.Role != RoleAdmin {
		return info, fmt.Errorf("the dashboard gives the token the role %q; ids-mcp works with a viewer's, an analyst's or an admin's token", info.Role)
	}
	return info, nil
}
