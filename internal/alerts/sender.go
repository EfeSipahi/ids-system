package alerts

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/EfeSipahi/ids-system/internal/record"
)

// sender sends events to one destination. The service, ids-alerts -test
// and the dashboard's test button use it alike (choice 10).
type sender struct {
	conf    Destination // with the defaults
	src     Source
	syslog  *SyslogSender
	webhook *WebhookSender
}

// newSender prepares a destination: its secrets checked, its TLS settings
// read.
func newSender(conf Destination, sec DestinationSecrets, src Source) (*sender, error) {
	conf = conf.WithDefaults()
	one := &Config{Destinations: []Destination{conf}}
	if err := one.CheckSecrets(&Secrets{Destinations: map[string]DestinationSecrets{conf.Name: sec}}); err != nil {
		return nil, err
	}
	s := &sender{conf: conf, src: src}
	switch conf.Kind {
	case KindSyslog:
		var cfg *tls.Config
		if conf.Transport == TransportTLS {
			host, _, _ := net.SplitHostPort(conf.Address)
			var err error
			if cfg, err = TLSConfig(host, conf.CAFile, conf.CertFile, []byte(sec.ClientKeyPEM)); err != nil {
				return nil, err
			}
		}
		s.syslog = &SyslogSender{Transport: conf.Transport, Address: conf.Address, TLS: cfg, Insecure: conf.Insecure}
	case KindWebhook:
		var keys [][]byte
		for _, secret := range sec.SigningSecrets {
			key, err := SigningKey(secret)
			if err != nil {
				return nil, err
			}
			keys = append(keys, key)
		}
		var cfg *tls.Config
		if conf.CAFile != "" {
			var err error
			if cfg, err = TLSConfig("", conf.CAFile, "", nil); err != nil {
				return nil, err
			}
		}
		s.webhook = &WebhookSender{URL: sec.URL, Keys: keys, TLS: cfg, Insecure: conf.Insecure}
	default:
		return nil, fmt.Errorf("kind %q is syslog or webhook", conf.Kind)
	}
	return s, nil
}

// Encode returns ev as the destination d would send it, made smaller to
// fit (AO12), and the event as it went: its Shortened says whether it was
// made smaller. seq is the syslog sequenceId. The dashboard's preview uses
// it; the sender does the same.
func Encode(d Destination, src Source, ev Event, rec *record.Request, seq int) ([]byte, Event, error) {
	d = d.WithDefaults()
	if d.Kind == KindSyslog {
		format := Syslog{Facility: Facilities[d.Facility], Host: src.Host, Format: d.Format}
		return Fit(ev, rec, d.MaxBytes, func(e Event) ([]byte, error) { return format.Message(e, seq) })
	}
	return Fit(ev, rec, d.MaxBytes, func(e Event) ([]byte, error) { return WebhookBody(e, d.Body) })
}

// send makes an event fit the destination and sends it once. seq is the
// syslog sequenceId; stop ends a webhook's try early.
func (s *sender) send(ev Event, rec *record.Request, seq int, stop <-chan struct{}, now time.Time) Result {
	if s.syslog != nil {
		b, _, err := Encode(s.conf, s.src, ev, rec, seq)
		if err != nil {
			return Result{Outcome: Refused, Err: err}
		}
		if err := s.syslog.Send(b); err != nil {
			if errors.Is(err, ErrAddressRefused) {
				return Result{Outcome: SettingsError, Err: err}
			}
			return Result{Outcome: Retry, Err: err}
		}
		return Result{Outcome: Sent}
	}
	b, _, err := Encode(s.conf, s.src, ev, rec, seq)
	if err != nil {
		return Result{Outcome: Refused, Err: err}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if stop != nil {
		go func() {
			select {
			case <-stop:
				cancel()
			case <-ctx.Done():
			}
		}()
	}
	return s.webhook.Send(ctx, ev.ID, b, now)
}

func (s *sender) close() {
	if s.syslog != nil {
		s.syslog.Close()
	}
}

// Source returns what names this IDS in events: the hostname set, or the
// machine's own.
func (c *Config) Source() Source {
	host := c.Hostname
	if host == "" {
		host, _ = os.Hostname()
		host = headerField(host, 255)
	}
	return Source{Host: host, DashboardURL: c.DashboardURL}
}

// TestEvent returns a test event (alerts-format.md, section 6).
func TestEvent(src Source, name string, now time.Time) Event {
	return Event{
		Schema:  Schema,
		Type:    TypeTest,
		ID:      NewID(),
		Time:    now.UTC().Round(time.Microsecond),
		Host:    src.Host,
		Message: fmt.Sprintf("A test from ids-alerts on %s to the destination %s. Nothing else in it is real.", src.Host, name),
		Link:    src.link("/settings"),
	}
}

// SendTest sends one test event to the destination name and returns what
// came back: ids-alerts -test and the dashboard's button.
func SendTest(cfg *Config, sec *Secrets, name string, now time.Time) (Result, error) {
	for _, d := range cfg.Destinations {
		if d.Name != name {
			continue
		}
		s, err := newSender(d, sec.Destinations[name], cfg.Source())
		if err != nil {
			return Result{}, err
		}
		defer s.close()
		return s.send(TestEvent(s.src, name, now), nil, 1, nil, now), nil
	}
	return Result{}, fmt.Errorf("there is no destination named %q", name)
}

// Describe says what a result was, for a person.
func (r Result) Describe() string {
	switch {
	case r.Outcome == Sent && r.Status != 0:
		return fmt.Sprintf("sent: the answer was %d", r.Status)
	case r.Outcome == Sent:
		return "sent"
	case r.Status != 0:
		return fmt.Sprintf("%s: the answer was %d: %s", r.Outcome, r.Status, errText(r.Err))
	}
	return fmt.Sprintf("%s: %s", r.Outcome, errText(r.Err))
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// CheckDestination checks what the destination name needs before it can
// send: its settings, its secrets and its TLS files. It sends nothing.
func CheckDestination(cfg *Config, sec *Secrets, name string) error {
	for _, d := range cfg.Destinations {
		if d.Name == name {
			s, err := newSender(d, sec.Destinations[name], cfg.Source())
			if err != nil {
				return err
			}
			s.close()
			return nil
		}
	}
	return fmt.Errorf("there is no destination named %q", name)
}
