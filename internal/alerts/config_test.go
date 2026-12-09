package alerts

import (
	"strings"
	"testing"
)

// TestConfigValidate: what the machine file alone can tell, with the
// reason; the defaults of each kind.
func TestConfigValidate(t *testing.T) {
	syslog := func(extra string) string {
		return `{"name": "siem", "kind": "syslog", "address": "siem.example.org:6514"` + extra + `}`
	}
	for dests, want := range map[string]string{
		`{"name": "bad name", "kind": "syslog"}`:                                                                  `name "bad name" is 1 to 64 letters`,
		syslog(``) + `, ` + syslog(``):                                                                            `two destinations are named "siem"`,
		`{"name": "x", "kind": "email"}`:                                                                          `kind "email" is syslog or webhook`,
		`{"name": "x", "kind": "syslog", "address": "siem"}`:                                                      `address "siem" is not host:port`,
		`{"name": "x", "kind": "syslog", "address": "siem:99999"}`:                                                `has no port 1 to 65535`,
		syslog(`, "transport": "tcp"`):                                                                            `transport tcp has no TLS, and siem.example.org is not this machine; use tls, or set "insecure": true (AO11)`,
		`{"name": "x", "kind": "syslog", "address": "192.0.2.1:514", "transport": "udp"}`:                         `192.0.2.1 is not this machine, and the connection has no TLS`,
		`{"name": "x", "kind": "syslog", "address": "169.254.169.254:514", "transport": "udp", "insecure": true}`: `169.254.169.254 is link-local`,
		`{"name": "x", "kind": "syslog", "address": "[ff02::1]:514"}`:                                             `ff02::1 is link-local`,
		syslog(`, "transport": "udp", "insecure": true, "ca_file": "/x"`):                                         `ca_file and cert_file are for the transport tls`,
		syslog(`, "format": "xml"`):                                                                               `format "xml" is json or cef`,
		syslog(`, "facility": "local9"`):                                                                          `facility "local9" is one of`,
		syslog(`, "form": "full"`):                                                                                `form "full" is record or summary`,
		syslog(`, "max_bytes": 100`):                                                                              `max_bytes 100 is 1024 to 1048576`,
		syslog(`, "transport": "udp", "insecure": true, "max_bytes": 70000`):                                      `more than a UDP datagram carries`,
		syslog(`, "per_minute": -1`):                                                                              `per_minute -1 is 0 (no limit) to 100000`,
		syslog(`, "heartbeat_minutes": 2000`):                                                                     `heartbeat_minutes 2000 is 0 (none) to 1440`,
		syslog(`, "max_age_minutes": -5`):                                                                         `max_age_minutes -5 is 1 to 10080`,
		syslog(`, "only": {"types": ["test"]}`):                                                                   `only.types: "test" is alert, summary or health`,
		syslog(`, "body": "chat"`):                                                                                `shown_as and body are for a webhook`,
		`{"name": "x", "kind": "webhook", "address": "h:1"}`:                                                      `a webhook's address is in the secrets file`,
		`{"name": "x", "kind": "webhook", "body": "html"}`:                                                        `body "html" is json or chat`,
	} {
		raw := `{"records": {"dir": "r"}, "alerts": {"destinations": [` + dests + `]}}`
		if _, err := ReadMachine("/etc/ids/m.json", []byte(raw)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s:\n got %v\nwant %q", dests, err, want)
		}
	}
	for top, want := range map[string]string{
		`"dashboard_url": "ftp://x"`: `dashboard_url "ftp://x" is not an http or https address`,
		`"hostname": "a b"`:          `hostname "a b" has a character syslog can't carry`,
	} {
		raw := `{"records": {"dir": "r"}, "alerts": {` + top + `, "destinations": []}}`
		if _, err := ReadMachine("m.json", []byte(raw)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", top, err, want)
		}
	}

	m, err := ReadMachine("/etc/ids/configs/m.json", []byte(`{"records": {"dir": "../records"}, "alerts": {"secrets": "s.json", "destinations": [`+
		syslog(`, "ca_file": "ca.pem"`)+`, {"name": "chat", "kind": "webhook"}, {"name": "local", "kind": "syslog", "address": "localhost:514", "transport": "udp"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if m.RecordsDir != "/etc/ids/records" || m.Alerts.SecretsPath() != "/etc/ids/configs/s.json" || m.Alerts.Destinations[0].CAFile != "/etc/ids/configs/ca.pem" {
		t.Errorf("paths: %q %q %q", m.RecordsDir, m.Alerts.SecretsPath(), m.Alerts.Destinations[0].CAFile)
	}
	for i, want := range []string{
		"siem: syslog over tls to siem.example.org:6514, json, record form",
		"chat: webhook to its address in the secrets file, json body, summary form, at most 30 alerts a minute",
		"local: syslog over udp to localhost:514, json, record form; UDP is best effort: a lost message is not seen",
	} {
		if got := Describe(m.Alerts.Destinations[i]); got != want {
			t.Errorf("Describe:\n got %q\nwant %q", got, want)
		}
	}
	if d := m.Alerts.Destinations[0].WithDefaults(); d.MaxBytes != 8192 || d.Facility != "local0" || *d.PerMinute != 0 || d.MaxAgeMinutes != 60 {
		t.Errorf("syslog defaults: %+v", d)
	}
	if d := m.Alerts.Destinations[2].WithDefaults(); d.MaxBytes != 1452 {
		t.Errorf("UDP max_bytes %d", d.MaxBytes)
	}
	if d := m.Alerts.Destinations[1].WithDefaults(); d.MaxBytes != 20480 || *d.PerMinute != 30 {
		t.Errorf("webhook defaults: %+v", d)
	}
	if _, err := ReadMachine("m.json", []byte(`{"alerts": {"destinations": [], "extra": 1}}`)); err == nil || !strings.Contains(err.Error(), `unknown field "extra"`) {
		t.Errorf("an unknown field: %v", err)
	}
}

// TestSecrets: what each destination needs; no error quotes a secret.
func TestSecrets(t *testing.T) {
	const secret = "SECRET-VALUE"
	for raw, want := range map[string]string{
		`{"schema": 1, "destinations": {"h": {"url": "https://x/` + secret + `"}}`:    "not a whole secrets file",
		`{"schema": 1, "destinations": {"h": {"url": "https://x/` + secret + `" x}}}`: "not valid JSON at byte",
		`{"schema": 1, "destinations": {"h": {"uri": "https://x/` + secret + `"}}}`:   `unknown field "uri"`,
		`{"schema": 1, "destinations": {"h": {"url": 4` + "2" + `}}}`:                 `destinations.url is not a string`,
		`{"schema": 2, "destinations": {}}`:                                           "schema 2; this program reads schema 1",
	} {
		_, err := ParseSecrets("s.json", []byte(raw))
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "42") {
			t.Errorf("%s:\n got %v\nwant %q", raw, err, want)
		}
	}
	if s, err := ParseSecrets("s.json", nil); err != nil || len(s.Destinations) != 0 {
		t.Errorf("an empty file: %v", err)
	}

	cfg := &Config{Destinations: []Destination{
		{Name: "hook", Kind: KindWebhook},
		{Name: "siem", Kind: KindSyslog, Address: "siem.example.org:6514", CertFile: "/c.pem"},
	}}
	for name, c := range map[string]struct {
		sec  DestinationSecrets
		want string
	}{
		"hook":  {DestinationSecrets{}, "destination hook: secret not set: its address"},
		"hook2": {DestinationSecrets{URL: "ftp://x/" + secret}, "destination hook: its address is not an http or https address"},
		"hook3": {DestinationSecrets{URL: "http://chat.example.org/" + secret}, `destination hook: its address is http, without TLS, to another machine`},
		"hook4": {DestinationSecrets{URL: "https://169.254.169.254/" + secret}, `169.254.169.254 is link-local`},
		"hook5": {DestinationSecrets{URL: "https://x/", SigningSecrets: []string{secret}}, "a signing secret starts with whsec_"},
		"hook6": {DestinationSecrets{URL: "https://x/", SigningSecrets: []string{"whsec_" + secret}}, "a signing secret is whsec_ and base64"},
		"hook7": {DestinationSecrets{URL: "https://x/", SigningSecrets: []string{NewSigningSecret(), NewSigningSecret(), NewSigningSecret()}}, "at most two signing secrets"},
		"siem":  {DestinationSecrets{}, "destination siem: secret not set: the key of its client certificate"},
	} {
		key := strings.TrimRight(name, "0123456789")
		sec := &Secrets{Destinations: map[string]DestinationSecrets{key: c.sec}}
		if key == "hook" {
			sec.Destinations["siem"] = DestinationSecrets{ClientKeyPEM: "x"}
		} else {
			sec.Destinations["hook"] = DestinationSecrets{URL: "https://x/"}
		}
		err := cfg.CheckSecrets(sec)
		if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), secret) {
			t.Errorf("%s: got %v, want %q", name, err, c.want)
		}
	}
	ok := &Secrets{Destinations: map[string]DestinationSecrets{"hook": {URL: "https://x/", SigningSecrets: []string{NewSigningSecret()}}, "siem": {ClientKeyPEM: "x"}}}
	if err := cfg.CheckSecrets(ok); err != nil {
		t.Errorf("good secrets: %v", err)
	}
}
