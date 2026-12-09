package alerts

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// DefaultSecrets is the secrets file of an installed IDS (AO9).
const DefaultSecrets = "/etc/ids/alerts-secrets.json"

// The kinds of destination.
const (
	KindSyslog  = "syslog"
	KindWebhook = "webhook"
)

// Config is the "alerts" section of the machine file (choice 8). It holds
// no secret: those are in the secrets file it names.
type Config struct {
	// DashboardURL is the dashboard's address as people reach it, for the
	// links in events; left out, events have no link.
	DashboardURL string `json:"dashboard_url,omitempty"`
	// Hostname names this IDS machine in events; left out, the machine's
	// own name.
	Hostname string `json:"hostname,omitempty"`
	// Secrets is the secrets file; left out, DefaultSecrets. A relative
	// path starts at the machine file's folder.
	Secrets      string        `json:"secrets,omitempty"`
	Destinations []Destination `json:"destinations"`
}

// Destination is one syslog server or webhook address.
type Destination struct {
	Name string `json:"name"`
	Kind string `json:"kind"`

	// A syslog server: its host:port, the transport (tls by default),
	// the format (json by default), the facility (local0 by default), the
	// CA of its certificate, and a client certificate whose key is in the
	// secrets file.
	Address   string `json:"address,omitempty"`
	Transport string `json:"transport,omitempty"`
	Format    string `json:"format,omitempty"`
	Facility  string `json:"facility,omitempty"`
	CAFile    string `json:"ca_file,omitempty"`
	CertFile  string `json:"cert_file,omitempty"`

	// A webhook: its address is in the secrets file; ShownAs is how it is
	// shown, its scheme and host (Shown). Body is json by default.
	ShownAs string `json:"shown_as,omitempty"`
	Body    string `json:"body,omitempty"`

	// Form is "record" or "summary": by default the record for syslog,
	// the summary for a webhook (AO6).
	Form string `json:"form,omitempty"`
	// MaxBytes is the size limit of AO12; 0 is the default of the
	// transport.
	MaxBytes int `json:"max_bytes,omitempty"`
	// PerMinute is the limit of AO8: alerts a minute; left out, none for
	// syslog and 30 for a webhook; 0 is none.
	PerMinute *int `json:"per_minute,omitempty"`
	// MaxAgeMinutes is the age limit of AO7; 0 is 60.
	MaxAgeMinutes int `json:"max_age_minutes,omitempty"`
	// HeartbeatMinutes sends a heartbeat that often (AO17); 0 is none.
	HeartbeatMinutes int `json:"heartbeat_minutes,omitempty"`
	// Insecure allows a connection without TLS to another machine (AO11).
	Insecure bool `json:"insecure,omitempty"`
	// Only narrows what the destination gets (choice 7).
	Only *Filter `json:"only,omitempty"`
}

// Filter narrows the events of a destination. A test event always passes;
// a heartbeat passes when the destination asks for one.
type Filter struct {
	// Types are the event types: alert, summary, health.
	Types []string `json:"types,omitempty"`
	// Applications are the applications whose alerts pass; "none" for
	// requests of no application.
	Applications []string `json:"applications,omitempty"`
	// ScoreFrom passes alerts whose score, or response score, is at least
	// this.
	ScoreFrom int `json:"score_from,omitempty"`
}

// The defaults.
const (
	DefaultWebhookPerMinute = 30
	DefaultMaxAgeMinutes    = 60
	DefaultSyslogPort       = "6514"
)

// The size limits of AO12, by transport. Over UDP, one Ethernet datagram
// over IPv4 or IPv6 (1,500 bytes less 40 of IPv6 and 8 of UDP), as RFC
// 5426 recommends: a larger one is split into fragments, and lost when one
// is lost or a firewall drops them. The user set it on 9 December 2026, in
// place of 2,048 (stage 9, note 6 of the plan).
var defaultMaxBytes = map[string]int{TransportUDP: MaxUnfragmented, TransportTCP: 8192, TransportTLS: 8192, KindWebhook: 20480}

// MaxUnfragmented is the largest syslog message one Ethernet datagram
// carries over IPv4 and IPv6.
const MaxUnfragmented = 1452

// WithDefaults returns d with what was left out filled in.
func (d Destination) WithDefaults() Destination {
	switch d.Kind {
	case KindSyslog:
		if d.Transport == "" {
			d.Transport = TransportTLS
		}
		if d.Format == "" {
			d.Format = FormatJSON
		}
		if d.Facility == "" {
			d.Facility = "local0"
		}
		if d.Form == "" {
			d.Form = FormRecord
		}
		if d.MaxBytes == 0 {
			d.MaxBytes = defaultMaxBytes[d.Transport]
		}
		if d.PerMinute == nil {
			zero := 0
			d.PerMinute = &zero
		}
	case KindWebhook:
		if d.Body == "" {
			d.Body = BodyJSON
		}
		if d.Form == "" {
			d.Form = FormSummary
		}
		if d.MaxBytes == 0 {
			d.MaxBytes = defaultMaxBytes[KindWebhook]
		}
		if d.PerMinute == nil {
			n := DefaultWebhookPerMinute
			d.PerMinute = &n
		}
	}
	if d.MaxAgeMinutes == 0 {
		d.MaxAgeMinutes = DefaultMaxAgeMinutes
	}
	return d
}

// ValidName reports whether s may name a destination.
func ValidName(s string) bool { return validName(s) }

// validName: a destination's name is the key of its secrets and its
// place, and is shown in events.
func validName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

// Validate checks the section without its secrets: what can be known from
// the machine file alone.
func (c *Config) Validate() error {
	if c.DashboardURL != "" {
		u, err := url.Parse(c.DashboardURL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return fmt.Errorf("alerts: dashboard_url %q is not an http or https address", c.DashboardURL)
		}
	}
	if c.Hostname != "" && headerField(c.Hostname, 255) != c.Hostname {
		return fmt.Errorf("alerts: hostname %q has a character syslog can't carry; use letters, digits, '-' and '.'", c.Hostname)
	}
	seen := map[string]bool{}
	for i, d := range c.Destinations {
		if !validName(d.Name) {
			return fmt.Errorf("alerts: destination %d: name %q is 1 to 64 letters, digits, '-', '_' or '.'", i+1, d.Name)
		}
		if seen[d.Name] {
			return fmt.Errorf("alerts: two destinations are named %q", d.Name)
		}
		seen[d.Name] = true
		if err := d.validate(); err != nil {
			return fmt.Errorf("alerts: destination %s: %w", d.Name, err)
		}
	}
	return nil
}

func (d Destination) validate() error {
	d = d.WithDefaults()
	switch d.Kind {
	case KindSyslog:
		if d.ShownAs != "" || d.Body != "" {
			return errors.New("shown_as and body are for a webhook")
		}
		host, port, err := net.SplitHostPort(d.Address)
		if err != nil || host == "" {
			return fmt.Errorf("address %q is not host:port, such as siem.example.org:%s", d.Address, DefaultSyslogPort)
		}
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("address %q has no port 1 to 65535", d.Address)
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			if err := checkAddress(ip, d.Transport != TransportTLS, d.Insecure); err != nil {
				return err
			}
		} else if d.Transport != TransportTLS && !d.Insecure && host != "localhost" {
			return fmt.Errorf("transport %s has no TLS, and %s is not this machine; use tls, or set \"insecure\": true (AO11)", d.Transport, host)
		}
		switch d.Transport {
		case TransportTLS, TransportTCP, TransportUDP:
		default:
			return fmt.Errorf("transport %q is tls, tcp or udp", d.Transport)
		}
		if d.Transport != TransportTLS && (d.CAFile != "" || d.CertFile != "") {
			return errors.New("ca_file and cert_file are for the transport tls")
		}
		if d.Format != FormatJSON && d.Format != FormatCEF {
			return fmt.Errorf("format %q is json or cef", d.Format)
		}
		if _, ok := Facilities[d.Facility]; !ok {
			names := make([]string, 0, len(Facilities))
			for n := range Facilities {
				names = append(names, n)
			}
			slices.Sort(names)
			return fmt.Errorf("facility %q is one of %s", d.Facility, strings.Join(names, ", "))
		}
	case KindWebhook:
		if d.Address != "" || d.Transport != "" || d.Format != "" || d.Facility != "" || d.CertFile != "" {
			return errors.New("a webhook's address is in the secrets file; address, transport, format, facility and cert_file are for syslog")
		}
		if d.Body != BodyJSON && d.Body != BodyChat {
			return fmt.Errorf("body %q is json or chat", d.Body)
		}
	default:
		return fmt.Errorf("kind %q is syslog or webhook", d.Kind)
	}
	if d.Form != FormRecord && d.Form != FormSummary {
		return fmt.Errorf("form %q is record or summary", d.Form)
	}
	switch {
	case d.MaxBytes < 1024 || d.MaxBytes > 1<<20:
		return fmt.Errorf("max_bytes %d is 1024 to 1048576", d.MaxBytes)
	case d.Transport == TransportUDP && d.MaxBytes > 65000:
		return fmt.Errorf("max_bytes %d is more than a UDP datagram carries", d.MaxBytes)
	case *d.PerMinute < 0 || *d.PerMinute > 100000:
		return fmt.Errorf("per_minute %d is 0 (no limit) to 100000", *d.PerMinute)
	case d.MaxAgeMinutes < 1 || d.MaxAgeMinutes > 7*24*60:
		return fmt.Errorf("max_age_minutes %d is 1 to 10080 (a week)", d.MaxAgeMinutes)
	case d.HeartbeatMinutes < 0 || d.HeartbeatMinutes > 24*60:
		return fmt.Errorf("heartbeat_minutes %d is 0 (none) to 1440", d.HeartbeatMinutes)
	}
	if f := d.Only; f != nil {
		for _, t := range f.Types {
			if t != TypeAlert && t != TypeSummary && t != TypeHealth {
				return fmt.Errorf("only.types: %q is alert, summary or health", t)
			}
		}
		if f.ScoreFrom < 0 {
			return errors.New("only.score_from is 0 or more")
		}
	}
	return nil
}

// JoinPaths makes the section's files start at dir, the machine file's
// folder.
func (c *Config) JoinPaths(dir string) {
	join := func(p *string) {
		if *p != "" && !filepath.IsAbs(*p) {
			*p = filepath.Join(dir, *p)
		}
	}
	join(&c.Secrets)
	for i := range c.Destinations {
		join(&c.Destinations[i].CAFile)
		join(&c.Destinations[i].CertFile)
	}
}

// SecretsPath returns the secrets file.
func (c *Config) SecretsPath() string {
	if c.Secrets == "" {
		return DefaultSecrets
	}
	return c.Secrets
}

// Secrets is the secrets file (AO9): per destination, what must not be in
// the machine file.
type Secrets struct {
	Schema       int                           `json:"schema"`
	Destinations map[string]DestinationSecrets `json:"destinations"`
}

// DestinationSecrets are one destination's secrets.
type DestinationSecrets struct {
	// URL is a webhook's whole address.
	URL string `json:"url,omitempty"`
	// SigningSecrets sign a webhook's requests; two while a receiver
	// changes over.
	SigningSecrets []string `json:"signing_secrets,omitempty"`
	// ClientKeyPEM is the key of a syslog destination's client
	// certificate.
	ClientKeyPEM string `json:"client_key_pem,omitempty"`
}

// ReadSecrets reads a secrets file. A missing file has no secrets.
func ReadSecrets(path string) (*Secrets, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &Secrets{Schema: 1, Destinations: map[string]DestinationSecrets{}}, nil
	}
	if err != nil {
		return nil, err
	}
	return ParseSecrets(path, raw)
}

// ParseSecrets reads the content of a secrets file. An error never quotes
// a secret.
func ParseSecrets(path string, raw []byte) (*Secrets, error) {
	var s Secrets
	if len(bytes.TrimSpace(raw)) == 0 {
		return &Secrets{Schema: 1, Destinations: map[string]DestinationSecrets{}}, nil
	}
	if err := decodeStrict(raw, &s); err != nil {
		// A JSON error can quote a piece of a value: say only where, or
		// which field.
		var se *json.SyntaxError
		var te *json.UnmarshalTypeError
		switch {
		case errors.As(err, &se):
			return nil, fmt.Errorf("%s: not valid JSON at byte %d", path, se.Offset)
		case errors.As(err, &te):
			return nil, fmt.Errorf("%s: %s is not a %s", path, te.Field, te.Type)
		case strings.HasPrefix(err.Error(), "json: unknown field "):
			return nil, fmt.Errorf("%s: %s", path, strings.TrimPrefix(err.Error(), "json: "))
		}
		return nil, fmt.Errorf("%s: not a whole secrets file", path)
	}
	if s.Schema != 1 {
		return nil, fmt.Errorf("%s: schema %d; this program reads schema 1", path, s.Schema)
	}
	if s.Destinations == nil {
		s.Destinations = map[string]DestinationSecrets{}
	}
	return &s, nil
}

// CheckSecrets checks the secrets each destination needs.
func (c *Config) CheckSecrets(s *Secrets) error {
	for _, d := range c.Destinations {
		d = d.WithDefaults()
		sec := s.Destinations[d.Name]
		switch d.Kind {
		case KindWebhook:
			if sec.URL == "" {
				return fmt.Errorf("destination %s: secret not set: its address", d.Name)
			}
			u, err := url.Parse(sec.URL)
			if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
				return fmt.Errorf("destination %s: its address is not an http or https address", d.Name)
			}
			if ip, err := netip.ParseAddr(u.Hostname()); err == nil {
				if err := checkAddress(ip, u.Scheme != "https", d.Insecure); err != nil {
					return fmt.Errorf("destination %s: %w", d.Name, err)
				}
			} else if u.Scheme != "https" && !d.Insecure && u.Hostname() != "localhost" {
				return fmt.Errorf("destination %s: its address is http, without TLS, to another machine; use https, or set \"insecure\": true (AO11)", d.Name)
			}
			for _, secret := range sec.SigningSecrets {
				if _, err := SigningKey(secret); err != nil {
					return fmt.Errorf("destination %s: %w", d.Name, err)
				}
			}
			if len(sec.SigningSecrets) > 2 {
				return fmt.Errorf("destination %s: at most two signing secrets, the new one and the old", d.Name)
			}
		case KindSyslog:
			if d.CertFile != "" && sec.ClientKeyPEM == "" {
				return fmt.Errorf("destination %s: secret not set: the key of its client certificate", d.Name)
			}
		}
	}
	return nil
}

// decodeStrict reads one JSON object into dst, refusing unknown fields and
// anything after it.
func decodeStrict(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("unexpected content after the object")
	}
	return nil
}

// Machine is what ids-alerts reads of a machine file: its records folder
// and its alerts section. It reads no policy and no rule: the rest of the
// file is left to the programs it is for.
type Machine struct {
	RecordsDir string
	Alerts     *Config
}

// ReadMachine reads a machine file for ids-alerts. Relative paths start at
// its folder.
func ReadMachine(path string, raw []byte) (*Machine, error) {
	var m struct {
		Records *struct {
			Dir string `json:"dir"`
		} `json:"records"`
		Alerts *Config `json:"alerts"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	dir := filepath.Dir(path)
	out := &Machine{Alerts: m.Alerts}
	if m.Records != nil && m.Records.Dir != "" {
		out.RecordsDir = m.Records.Dir
		if !filepath.IsAbs(out.RecordsDir) {
			out.RecordsDir = filepath.Join(dir, out.RecordsDir)
		}
	}
	if out.Alerts != nil {
		if err := strictAlerts(raw); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		out.Alerts.JoinPaths(dir)
		if err := out.Alerts.Validate(); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	return out, nil
}

// strictAlerts refuses a field of the alerts section that this program
// doesn't know, as the other programs refuse one of theirs.
func strictAlerts(raw []byte) error {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return err
	}
	var c Config
	if err := decodeStrict(top["alerts"], &c); err != nil {
		return fmt.Errorf("alerts: %w", err)
	}
	return nil
}

// Describe says in one line what a destination is, without its secrets:
// for ids-config check, the journal and the dashboard.
func Describe(d Destination) string {
	d = d.WithDefaults()
	var b strings.Builder
	switch d.Kind {
	case KindSyslog:
		fmt.Fprintf(&b, "%s: syslog over %s to %s, %s, %s form", d.Name, d.Transport, d.Address, d.Format, d.Form)
	case KindWebhook:
		shown := d.ShownAs
		if shown == "" {
			shown = "its address in the secrets file"
		}
		fmt.Fprintf(&b, "%s: webhook to %s, %s body, %s form", d.Name, shown, d.Body, d.Form)
	default:
		fmt.Fprintf(&b, "%s: %s", d.Name, d.Kind)
	}
	switch n := *d.PerMinute; {
	case n == 1:
		b.WriteString(", at most 1 alert a minute")
	case n > 1:
		fmt.Fprintf(&b, ", at most %d alerts a minute", n)
	}
	if d.Insecure {
		b.WriteString("; warning: without TLS to another machine (insecure)")
	}
	if d.Kind == KindSyslog && d.Transport == TransportUDP {
		b.WriteString("; UDP is best effort: a lost message is not seen")
	}
	return b.String()
}
