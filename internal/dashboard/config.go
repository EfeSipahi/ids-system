// Package dashboard is the web dashboard of the IDS (V1–V7, main plan
// section 11.22). It reads the record files that the IDS writes and shows
// them to logged-in users over HTTPS. Nothing in it changes a record or a
// setting of the IDS (V2). Its test tab analyses a request a user writes,
// with the IDS's own engine, and keeps nothing of it: no record, no
// setting, no log line with its content (S1–S4, C1 of
// docs/dashboard/development-plan-test-tab.md).
package dashboard

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Config is the dashboard's configuration file.
type Config struct {
	// Listen is the address to listen on, such as "127.0.0.1:8443". The
	// dashboard always uses HTTPS.
	Listen string `json:"listen"`
	// RecordsDir is the directory the IDS writes its records to.
	RecordsDir string `json:"records_dir"`
	// StateDir holds what the dashboard keeps itself: the users, the
	// certificate it made, and the log of logins.
	StateDir string `json:"state_dir"`
	// TLSCert and TLSKey are PEM files of a certificate to use. When both
	// are empty the dashboard makes its own.
	TLSCert string `json:"tls_cert"`
	TLSKey  string `json:"tls_key"`
	// SessionIdleMinutes is how long a login lasts without use.
	SessionIdleMinutes int `json:"session_idle_minutes"`
	// TestConfigs are the product configurations the test tab can
	// analyse a request with (S2); the first is the default. Left out,
	// the tab says how to turn it on.
	TestConfigs []string `json:"test_configs"`
	// TestRequestsDir is a folder of example request files, such as the
	// converted CRS tests, that the tab's picker offers (S4). Optional.
	TestRequestsDir string `json:"test_requests_dir"`
	// IDSConfig is the product configuration that ids-live runs (W12 of
	// docs/dashboard/development-plan-dashboard-control.md). The rule pages read
	// the rules' text through it. Optional.
	IDSConfig string `json:"ids_config"`
	// MarksMaxAgeDays drops, once a day, the marks of alerts older than
	// this many days; 0 keeps them (W19).
	MarksMaxAgeDays int `json:"marks_max_age_days"`
	// AlertsState is the folder where ids-alerts writes its state, which
	// the Settings page shows (docs/alerts/development-plan-alerts-out.md,
	// section 11). Left out, the folder alerts beside state_dir, as
	// /var/lib/ids/alerts is beside /var/lib/ids/dashboard.
	AlertsState string `json:"alerts_state"`
	// CertNames are more names and addresses the dashboard's own
	// certificate carries, such as one it is reached at through a VPN
	// (W20).
	CertNames []string `json:"cert_names"`

	// path is the file the configuration was read from, which the
	// dashboard's settings page writes (W20).
	path string
}

// The defaults for settings that are left out.
const (
	DefaultListen      = "127.0.0.1:8443"
	DefaultIdleMinutes = 60
	// maxTestConfigs is the most configurations the test tab lists.
	maxTestConfigs = 16
)

// LoadConfig reads a configuration file. Relative paths in it start at the
// directory of the file.
func LoadConfig(path string) (Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return Config{}, err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("%s: invalid JSON: %w", path, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return Config{}, fmt.Errorf("%s: invalid JSON: unexpected content after the configuration", path)
	}
	dir := filepath.Dir(path)
	paths := []*string{&cfg.RecordsDir, &cfg.StateDir, &cfg.TLSCert, &cfg.TLSKey, &cfg.TestRequestsDir, &cfg.IDSConfig, &cfg.AlertsState}
	for i := range cfg.TestConfigs {
		paths = append(paths, &cfg.TestConfigs[i])
	}
	for _, p := range paths {
		if *p != "" && !filepath.IsAbs(*p) {
			*p = filepath.Join(dir, *p)
		}
	}
	cfg = cfg.withDefaults()
	if err := cfg.validate(); err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	cfg.path = path
	return cfg, nil
}

func (c Config) withDefaults() Config {
	if c.Listen == "" {
		c.Listen = DefaultListen
	}
	if c.SessionIdleMinutes == 0 {
		c.SessionIdleMinutes = DefaultIdleMinutes
	}
	if c.AlertsState == "" && c.StateDir != "" {
		c.AlertsState = filepath.Join(filepath.Dir(c.StateDir), "alerts")
	}
	return c
}

func (c Config) validate() error {
	host, port, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return fmt.Errorf("listen %q: %w", c.Listen, err)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("listen %q: the port must be 1 to 65535", c.Listen)
	}
	if host != "" && host != "localhost" && net.ParseIP(host) == nil {
		return fmt.Errorf("listen %q: the host must be an IP address or localhost", c.Listen)
	}
	switch {
	case c.RecordsDir == "":
		return errors.New("records_dir is missing")
	case c.StateDir == "":
		return errors.New("state_dir is missing")
	case (c.TLSCert == "") != (c.TLSKey == ""):
		return errors.New("tls_cert and tls_key must be given together, or both left empty")
	case c.SessionIdleMinutes < 1 || c.SessionIdleMinutes > 24*60:
		return fmt.Errorf("session_idle_minutes %d must be 1 to 1440", c.SessionIdleMinutes)
	case c.MarksMaxAgeDays < 0 || c.MarksMaxAgeDays > 3650:
		return fmt.Errorf("marks_max_age_days %d must be 0 to 3650", c.MarksMaxAgeDays)
	case len(c.TestConfigs) > maxTestConfigs:
		return fmt.Errorf("test_configs names %d configurations; at most %d", len(c.TestConfigs), maxTestConfigs)
	}
	for i, p := range c.TestConfigs {
		if p == "" {
			return fmt.Errorf("test_configs[%d] is empty", i)
		}
	}
	if len(c.CertNames) > 20 {
		return fmt.Errorf("cert_names names %d; at most 20", len(c.CertNames))
	}
	for _, n := range c.CertNames {
		if net.ParseIP(n) == nil && !validHostName(n) {
			return fmt.Errorf("cert_names: %q is not a host name or an IP address", n)
		}
	}
	return nil
}

// validHostName reports whether s is a DNS name: labels of letters,
// digits and hyphens.
func validHostName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}
