package dashboard

// The alerts sent out (stage 8 of docs/alerts/development-plan-alerts-out.md,
// section 11): the destinations of ids-alerts on the Settings page,
// changed through the change path by an admin with their password (AO10).
// Their secrets are kept apart from the pending changes and the versions:
// while a change waits they are in PendingSecretsFile, then in the secrets
// file, and never in an answer, the change log or a version.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/EfeSipahi/ids-system/internal/alerts"
	"github.com/EfeSipahi/ids-system/internal/config"
	"github.com/EfeSipahi/ids-system/internal/jsonedit"
)

// The kinds of change of the alerts section. They belong to the settings
// for every application, and go into the machine file.
const (
	kindAlertsDestination = "alerts_destination" // Destination, Secrets; Name when it changes one
	kindAlertsRemove      = "alerts_remove"      // Name
	kindAlertsSection     = "alerts_section"     // AlertsSection
)

var alertsKinds = []string{kindAlertsDestination, kindAlertsRemove, kindAlertsSection}

// PendingSecretsFile holds the secrets of the pending changes, by change,
// in the state folder, readable by the dashboard only.
const PendingSecretsFile = "alerts-secrets-pending.json"

// The secrets a change may take away.
const (
	secretSigning    = "signing_secrets"
	secretOldSigning = "old_signing_secret"
	secretClientKey  = "client_key_pem"
)

// alertsSection is the section's own settings: where the links in events
// lead, and the name events give this machine.
type alertsSection struct {
	DashboardURL string `json:"dashboard_url"`
	Hostname     string `json:"hostname"`
}

// secretsChange is what a change does to a destination's secrets.
type secretsChange struct {
	// URL is a webhook's whole address.
	URL string `json:"url,omitempty"`
	// SigningSecret is a new signing secret. KeepOld keeps the one that
	// signs now as the second, while the receiver changes over.
	SigningSecret string `json:"signing_secret,omitempty"`
	KeepOld       bool   `json:"keep_old,omitempty"`
	// ClientKeyPEM is the key of a syslog destination's client
	// certificate.
	ClientKeyPEM string `json:"client_key_pem,omitempty"`
	// Remove names secrets taken away: signing_secrets (all of them),
	// old_signing_secret, client_key_pem.
	Remove []string `json:"remove,omitempty"`
}

func (sc *secretsChange) empty() bool {
	return sc == nil || sc.URL == "" && sc.SigningSecret == "" && sc.ClientKeyPEM == "" && len(sc.Remove) == 0
}

// check checks the form of the secrets. An error never quotes one.
func (sc *secretsChange) check(kind string) error {
	if sc.URL != "" {
		if kind != alerts.KindWebhook {
			return errors.New("only a webhook has its address among the secrets")
		}
		u, err := url.Parse(sc.URL)
		if err != nil || len(sc.URL) > 2048 || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return errors.New("the webhook's address is not an http or https address of at most 2048 characters")
		}
	}
	if sc.SigningSecret != "" {
		if kind != alerts.KindWebhook {
			return errors.New("only a webhook has a signing secret")
		}
		if _, err := alerts.SigningKey(sc.SigningSecret); err != nil {
			return err
		}
	}
	if sc.ClientKeyPEM != "" {
		if kind != alerts.KindSyslog {
			return errors.New("only a syslog destination has a client certificate")
		}
		if len(sc.ClientKeyPEM) > 64<<10 || !strings.Contains(sc.ClientKeyPEM, "-----BEGIN") || !strings.Contains(sc.ClientKeyPEM, "PRIVATE KEY-----") {
			return errors.New("the client certificate's key is not a PEM private key (-----BEGIN ... PRIVATE KEY-----) of at most 64 KB")
		}
	}
	for _, r := range sc.Remove {
		if r != secretSigning && r != secretOldSigning && r != secretClientKey {
			return fmt.Errorf("%q is not a secret to remove: signing_secrets, old_signing_secret or client_key_pem", r)
		}
	}
	return nil
}

// applyTo returns a destination's secrets after the change.
func (sc *secretsChange) applyTo(d alerts.DestinationSecrets) alerts.DestinationSecrets {
	out := alerts.DestinationSecrets{URL: d.URL, SigningSecrets: slices.Clone(d.SigningSecrets), ClientKeyPEM: d.ClientKeyPEM}
	for _, r := range sc.Remove {
		switch r {
		case secretSigning:
			out.SigningSecrets = nil
		case secretOldSigning:
			if len(out.SigningSecrets) > 1 {
				out.SigningSecrets = out.SigningSecrets[:1]
			}
		case secretClientKey:
			out.ClientKeyPEM = ""
		}
	}
	if sc.URL != "" {
		out.URL = sc.URL
	}
	if sc.SigningSecret != "" {
		list := []string{sc.SigningSecret}
		if sc.KeepOld && len(out.SigningSecrets) > 0 {
			list = append(list, out.SigningSecrets[0])
		}
		out.SigningSecrets = list
	}
	if sc.ClientKeyPEM != "" {
		out.ClientKeyPEM = sc.ClientKeyPEM
	}
	return out
}

// notes say what the change does to the secrets, without them: "set",
// "changed" or "removed" (section 11, item 4).
func (sc *secretsChange) notes(before alerts.DestinationSecrets) []string {
	var n []string
	setOr := func(had bool, what string) {
		if had {
			n = append(n, what+" changed")
		} else {
			n = append(n, what+" set")
		}
	}
	for _, r := range sc.Remove {
		switch {
		case r == secretSigning && len(before.SigningSecrets) > 0 && sc.SigningSecret == "":
			n = append(n, "its signing secrets removed")
		case r == secretOldSigning && len(before.SigningSecrets) > 1:
			n = append(n, "its old signing secret removed")
		case r == secretClientKey && before.ClientKeyPEM != "" && sc.ClientKeyPEM == "":
			n = append(n, "the key of its client certificate removed")
		}
	}
	if sc.URL != "" && sc.URL != before.URL {
		setOr(before.URL != "", "its address")
	}
	if sc.SigningSecret != "" {
		if sc.KeepOld && len(before.SigningSecrets) > 0 {
			n = append(n, "a new signing secret set, the old one kept while the receiver changes over")
		} else {
			setOr(len(before.SigningSecrets) > 0, "its signing secret")
		}
	}
	if sc.ClientKeyPEM != "" && sc.ClientKeyPEM != before.ClientKeyPEM {
		setOr(before.ClientKeyPEM != "", "the key of its client certificate")
	}
	return n
}

// checkAlertsChange checks the form of a change of the alerts section and
// writes its What; prepareAlerts and the build do the rest.
func checkAlertsChange(ch *pendingChange) error {
	switch ch.Kind {
	case kindAlertsDestination:
		if ch.Destination == nil {
			return errors.New("give the destination")
		}
		d := *ch.Destination
		d.Name = strings.TrimSpace(d.Name)
		d.Address = strings.TrimSpace(d.Address)
		d.CAFile, d.CertFile = strings.TrimSpace(d.CAFile), strings.TrimSpace(d.CertFile)
		if ch.Name != "" && ch.Name != d.Name {
			return errors.New("a destination's name can't change: its place in the records and its state go by the name; remove it and add one with the new name")
		}
		// A webhook is shown by its address's scheme and host, which
		// prepareAlerts takes from the address.
		d.ShownAs = ""
		for _, p := range []string{d.CAFile, d.CertFile} {
			if p != "" && !filepath.IsAbs(p) {
				return fmt.Errorf("%s: give the file's full path, such as /etc/ids/siem-ca.pem", p)
			}
		}
		if err := (&alerts.Config{Destinations: []alerts.Destination{d}}).Validate(); err != nil {
			return errors.New(strings.TrimPrefix(err.Error(), "alerts: "))
		}
		if ch.Secrets != nil {
			if err := ch.Secrets.check(d.Kind); err != nil {
				return fmt.Errorf("destination %s: %w", d.Name, err)
			}
		}
		ch.Destination = &d
		ch.What = alertsWhat(ch, d)
	case kindAlertsRemove:
		if !alerts.ValidName(ch.Name) {
			return fmt.Errorf("name %q: a destination's name is 1 to 64 letters, digits, '-', '_' or '.'", ch.Name)
		}
		ch.What = fmt.Sprintf("Alerts: remove the destination %s, and its secrets", ch.Name)
	case kindAlertsSection:
		if ch.AlertsSection == nil {
			return errors.New("give the alerts' settings")
		}
		a := ch.AlertsSection
		a.DashboardURL, a.Hostname = strings.TrimSpace(a.DashboardURL), strings.TrimSpace(a.Hostname)
		if err := (&alerts.Config{DashboardURL: a.DashboardURL, Hostname: a.Hostname}).Validate(); err != nil {
			return errors.New(strings.TrimPrefix(err.Error(), "alerts: "))
		}
		ch.What = fmt.Sprintf("Alerts: links in events lead to %s; events name this machine %s", orText(a.DashboardURL, "nowhere (no link)"), orText(a.Hostname, "by its own name"))
	}
	return nil
}

// alertsWhat says what a change of a destination does.
func alertsWhat(ch *pendingChange, d alerts.Destination) string {
	verb := "add"
	if ch.Name != "" {
		verb = "change"
	}
	what := fmt.Sprintf("Alerts: %s the destination %s", verb, alerts.Describe(d))
	if len(ch.SecretNotes) > 0 {
		what += "; " + strings.Join(ch.SecretNotes, ", ")
	}
	return what
}

// errNoAlerts answers a change of the alerts section when the dashboard's
// ids_config is not a machine file, which alone has the section.
var errNoAlerts = errors.New("the alerts section is in the machine file (format 1); the dashboard's ids_config names another file, so the alerts can't be changed here (docs/engine/policy-format.md, section 5.1)")

// machineAlerts reads the alerts section of the machine file on disk: nil
// when there is none, and errNoAlerts when the file is not a machine file.
func (c *control) machineAlerts() (*alerts.Config, error) {
	if c.path == "" {
		return nil, errNoConfig
	}
	raw, err := os.ReadFile(c.path)
	if err != nil {
		return nil, err
	}
	if !config.IsMachine(raw) {
		return nil, errNoAlerts
	}
	m, err := alerts.ReadMachine(c.path, raw)
	if err != nil {
		return nil, err
	}
	return m.Alerts, nil
}

// secretsPathOf returns the secrets file a section names.
func secretsPathOf(cfgs ...*alerts.Config) string {
	for _, c := range cfgs {
		if c != nil {
			return c.SecretsPath()
		}
	}
	return alerts.DefaultSecrets
}

// readPendingSecrets reads the secrets of the pending changes.
func (c *control) readPendingSecrets() (map[string]secretsChange, error) {
	data, err := os.ReadFile(filepath.Join(c.stateDir, PendingSecretsFile))
	if errors.Is(err, os.ErrNotExist) {
		return map[string]secretsChange{}, nil
	}
	if err != nil {
		return nil, err
	}
	var m map[string]secretsChange
	if json.Unmarshal(data, &m) != nil {
		return nil, fmt.Errorf("%s is not valid JSON", PendingSecretsFile)
	}
	if m == nil {
		m = map[string]secretsChange{}
	}
	return m, nil
}

// writePendingSecrets writes the secrets of the pending changes, keeping
// only those of the changes in p.
func (c *control) writePendingSecrets(m map[string]secretsChange, p pendingFile) error {
	ids := map[string]bool{}
	for _, list := range p.Objects {
		for _, ch := range list {
			ids[ch.ID] = true
		}
	}
	maps.DeleteFunc(m, func(id string, _ secretsChange) bool { return !ids[id] })
	path := filepath.Join(c.stateDir, PendingSecretsFile)
	if len(m) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, data, 0o600)
}

// secretsAfter returns the secrets as the changes of list leave them.
func secretsAfter(base *alerts.Secrets, list []pendingChange, values map[string]secretsChange) *alerts.Secrets {
	out := &alerts.Secrets{Schema: 1, Destinations: maps.Clone(base.Destinations)}
	if out.Destinations == nil {
		out.Destinations = map[string]alerts.DestinationSecrets{}
	}
	for _, ch := range list {
		switch ch.Kind {
		case kindAlertsDestination:
			if v, ok := values[ch.ID]; ok && ch.Destination != nil {
				out.Destinations[ch.Destination.Name] = v.applyTo(out.Destinations[ch.Destination.Name])
			}
		case kindAlertsRemove:
			delete(out.Destinations, ch.Name)
		}
	}
	return out
}

// prepareAlerts finishes a change of a destination before it is built:
// the webhook's shown address from its new address, and what the change
// does to the secrets. It returns the secrets after the pending changes
// and this one.
func (c *control) prepareAlerts(list []pendingChange, ch *pendingChange) (*alerts.Secrets, error) {
	section, err := c.machineAlerts()
	if err != nil {
		return nil, err
	}
	path := secretsPathOf(section)
	base, err := alerts.ReadSecrets(path)
	if err != nil {
		return nil, fmt.Errorf("the alerts' secrets file %s can't be read: %w", path, err)
	}
	values, err := c.readPendingSecrets()
	if err != nil {
		return nil, err
	}
	after := secretsAfter(base, list, values)
	if ch.Kind != kindAlertsDestination {
		return after, nil
	}
	// A new destination keeps secrets set in the file by hand before it
	// was added; one removed by a pending change has lost its own.
	name := ch.Destination.Name
	before := after.Destinations[name]
	ch.SecretNotes = nil
	if !ch.Secrets.empty() {
		if ch.Secrets.URL != "" {
			ch.Destination.ShownAs = alerts.Shown(ch.Secrets.URL)
		}
		ch.SecretNotes = ch.Secrets.notes(before)
		after.Destinations[name] = ch.Secrets.applyTo(before)
	} else {
		ch.Secrets = nil
		after.Destinations[name] = before
	}
	if after.Destinations[name].URL == "" && after.Destinations[name].SigningSecrets == nil && after.Destinations[name].ClientKeyPEM == "" {
		delete(after.Destinations, name)
	}
	return after, nil
}

// applyAlerts makes a change of the alerts section in the machine file.
func (w *work) applyAlerts(ch pendingChange) error {
	if w.machine == nil || !config.IsMachine(w.machine.before) {
		return errNoAlerts
	}
	m, err := w.machine.current()
	if err != nil {
		return err
	}
	sec := m.Get("alerts")
	if sec == nil {
		if ch.Kind == kindAlertsRemove {
			return fmt.Errorf("there is no destination %s", ch.Name)
		}
		sec = &jsonedit.Value{Kind: jsonedit.Object}
		sec.Set("destinations", jsonedit.Must([]alerts.Destination{}))
		m.Set("alerts", sec)
	}
	if sec.Kind != jsonedit.Object {
		return errors.New("the machine file's alerts is not an object")
	}
	if ch.Kind == kindAlertsSection {
		for key, value := range map[string]string{"dashboard_url": ch.AlertsSection.DashboardURL, "hostname": ch.AlertsSection.Hostname} {
			if value == "" {
				sec.Delete(key)
			} else {
				sec.SetAfter(key, jsonedit.Must(value), "dashboard_url")
			}
		}
		// The section's own settings first, its destinations last.
		if d := sec.Get("destinations"); d != nil {
			sec.Delete("destinations")
			sec.Set("destinations", d)
		}
		return nil
	}
	list := sec.Get("destinations")
	if list == nil {
		list = &jsonedit.Value{Kind: jsonedit.Array, Items: []*jsonedit.Value{}}
		sec.Set("destinations", list)
	}
	if list.Kind != jsonedit.Array {
		return errors.New("the machine file's alerts.destinations is not a list")
	}
	name := ch.Name
	if ch.Kind == kindAlertsDestination {
		name = ch.Destination.Name
	}
	i := slices.IndexFunc(list.Items, func(v *jsonedit.Value) bool {
		var n string
		return v.Get("name") != nil && v.Get("name").Decode(&n) == nil && n == name
	})
	switch ch.Kind {
	case kindAlertsRemove:
		if i < 0 {
			return fmt.Errorf("there is no destination %s", name)
		}
		list.Items = slices.Delete(list.Items, i, i+1)
	case kindAlertsDestination:
		d := *ch.Destination
		if ch.Name == "" {
			if i >= 0 {
				return fmt.Errorf("there is a destination %s already; change it, or give another name", name)
			}
			list.Items = append(list.Items, jsonedit.Must(d))
			return nil
		}
		if i < 0 {
			return fmt.Errorf("there is no destination %s", name)
		}
		var old alerts.Destination
		if err := list.Items[i].Decode(&old); err != nil {
			return fmt.Errorf("destination %s: %w", name, err)
		}
		if old.Kind != d.Kind {
			return fmt.Errorf("destination %s is a %s; a destination's kind can't change: remove it and add a new one", name, old.Kind)
		}
		if d.ShownAs == "" {
			d.ShownAs = old.ShownAs
		}
		list.Items[i] = jsonedit.Must(d)
	}
	return nil
}

// secretsPlan is what applying changes does to the secrets file. union is
// written before the machine file, with the secrets of the destinations
// the change removes still in it; final after it, without them.
type secretsPlan struct {
	path               string
	base, union, final *alerts.Secrets
}

// planSecrets works out the secrets file after the changes of list, built
// as after. It returns nil when the file stays as it is, and notes to say
// what could not be done.
func (c *control) planSecrets(list []pendingChange, after *config.Product) (*secretsPlan, []string, error) {
	before, err := c.machineAlerts()
	if errors.Is(err, errNoAlerts) {
		return nil, nil, nil
	}
	if err != nil {
		// The section on disk does not load; the changes write a new one.
		before = nil
	}
	if before == nil && after.Alerts == nil {
		return nil, nil, nil
	}
	values, err := c.readPendingSecrets()
	if err != nil {
		return nil, nil, err
	}
	given := slices.ContainsFunc(list, func(ch pendingChange) bool {
		_, ok := values[ch.ID]
		return ch.Kind == kindAlertsDestination && ok
	})
	path := secretsPathOf(after.Alerts, before)
	base, err := alerts.ReadSecrets(path)
	if err != nil {
		if given {
			return nil, nil, fmt.Errorf("the alerts' secrets file %s can't be read: %w", path, err)
		}
		return nil, []string{fmt.Sprintf("The alerts' secrets file %s can't be read, so the secrets of destinations removed are still in it: %v", path, err)}, nil
	}
	final := secretsAfter(base, list, values)
	// The secrets of destinations the changes take out of the section, by
	// an undo too, go with them.
	have := map[string]bool{}
	if after.Alerts != nil {
		for _, d := range after.Alerts.Destinations {
			have[d.Name] = true
		}
	}
	if before != nil {
		for _, d := range before.Destinations {
			if !have[d.Name] {
				delete(final.Destinations, d.Name)
			}
		}
	}
	// A destination added or changed must be able to send with what the
	// secrets file will hold: a secret lost while the change waited is
	// found here, not by ids-alerts.
	if after.Alerts != nil {
		for _, ch := range list {
			if ch.Kind == kindAlertsDestination && have[ch.Destination.Name] {
				if err := after.Alerts.CheckSecrets(&alerts.Secrets{Destinations: map[string]alerts.DestinationSecrets{ch.Destination.Name: final.Destinations[ch.Destination.Name]}}); err != nil && strings.Contains(err.Error(), "destination "+ch.Destination.Name+":") {
					return nil, nil, fmt.Errorf("%w; drop the change and add it again with its secrets", err)
				}
			}
		}
	}
	if sameSecrets(final, base) {
		return nil, nil, nil
	}
	union := &alerts.Secrets{Schema: 1, Destinations: maps.Clone(final.Destinations)}
	for name, s := range base.Destinations {
		if _, ok := union.Destinations[name]; !ok {
			union.Destinations[name] = s
		}
	}
	return &secretsPlan{path: path, base: base, union: union, final: final}, nil, nil
}

func sameSecrets(a, b *alerts.Secrets) bool {
	x, _ := json.Marshal(a.Destinations)
	y, _ := json.Marshal(b.Destinations)
	return bytes.Equal(x, y)
}

// alertsGroup is the group ids-alerts reads the secrets file by. Tests
// set a group that does not exist, so that they don't depend on what is
// installed on the machine.
var alertsGroup = "ids-alerts"

// writeSecrets writes the secrets file: a new file renamed over the old
// one. It keeps the file's group, which ids-alerts reads it by, and its
// mode, at most 0640; a new file gets the group ids-alerts when there is
// one, or else is 0600.
func writeSecrets(path string, s *alerts.Secrets) error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	mode, gid := os.FileMode(0o600), -1
	if info, err := os.Stat(path); err == nil {
		mode, gid = info.Mode().Perm()&0o640, fileGID(info)
	} else if g, err := user.LookupGroup(alertsGroup); err == nil {
		if n, err := strconv.Atoi(g.Gid); err == nil {
			mode, gid = 0o640, n
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".new-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	// The new file is the dashboard's alone until it is whole.
	err = tmp.Chmod(0o600)
	if err == nil {
		_, err = tmp.Write(data)
	}
	if err == nil && gid >= 0 {
		if err = tmp.Chown(-1, gid); err != nil {
			err = fmt.Errorf("the new file can't be given the group %d that ids-alerts reads it by: %w", gid, err)
		}
	}
	if err == nil {
		err = tmp.Chmod(mode)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(name, path)
	}
	if err != nil {
		os.Remove(name)
	}
	return err
}

// redactSecrets takes the secrets of a destination out of a text that
// ids-alerts wrote, as it should have already done (section 10, item 3).
func redactSecrets(text string, secs ...alerts.DestinationSecrets) string {
	var hide []string
	for _, sec := range secs {
		hide = append(hide, sec.SigningSecrets...)
		if sec.URL != "" {
			hide = append(hide, sec.URL)
			if u, err := url.Parse(sec.URL); err == nil {
				if u.RawQuery != "" {
					hide = append(hide, u.RawQuery)
				}
				if len(u.EscapedPath()) > 1 {
					hide = append(hide, u.EscapedPath(), u.Path)
				}
			}
		}
		if sec.ClientKeyPEM != "" {
			hide = append(hide, sec.ClientKeyPEM)
		}
	}
	// The longest first, so that a part never leaves the rest showing.
	slices.SortFunc(hide, func(a, b string) int { return len(b) - len(a) })
	for _, h := range hide {
		if len(h) >= 4 {
			text = strings.ReplaceAll(text, h, "[secret]")
		}
	}
	if !utf8.ValidString(text) {
		text = strings.ToValidUTF8(text, "?")
	}
	return text
}

// finishAlerts checks a change of a destination as built: the destination
// as the machine file will have it, and whether it can send with its
// secrets and TLS files. It sends nothing.
func finishAlerts(ch *pendingChange, b *built, secrets *alerts.Secrets) error {
	if b.product.Alerts == nil {
		return errNoAlerts
	}
	for _, d := range b.product.Alerts.Destinations {
		if d.Name != ch.Destination.Name {
			continue
		}
		ch.Destination.ShownAs = d.ShownAs
		ch.What = alertsWhat(ch, d)
		return alerts.CheckDestination(&alerts.Config{Destinations: []alerts.Destination{d}}, secrets, d.Name)
	}
	return fmt.Errorf("destination %s is not in the alerts section after the change", ch.Destination.Name)
}
