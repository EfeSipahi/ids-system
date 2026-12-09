package dashboard

// The dashboard's side of the alerts sent out: the card of the Settings
// page with the state ids-alerts writes, the test button, a new signing
// secret, the preview of a change and the Engine page's line (section 11
// of docs/alerts/development-plan-alerts-out.md).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/EfeSipahi/ids-system/internal/alerts"
	"github.com/EfeSipahi/ids-system/internal/record"
)

// stateFresh is how old the state file may be while ids-alerts runs: it
// writes it every second.
const stateFresh = 10 * time.Second

// testEvery is how often one destination may get a test (section 10, item
// 10).
const testEvery = 10 * time.Second

// alertsOutPage is the "Alerts sent out" card of the Settings page.
type alertsOutPage struct {
	// Configured is false when the dashboard has no machine file to show
	// the section of; Why says why.
	Configured   bool   `json:"configured"`
	Why          string `json:"why,omitempty"`
	MachineFile  string `json:"machine_file,omitempty"`
	SecretsFile  string `json:"secrets_file,omitempty"`
	SecretsError string `json:"secrets_error,omitempty"`
	DashboardURL string `json:"dashboard_url"`
	Hostname     string `json:"hostname"`
	// Host is the name events give this machine.
	Host         string          `json:"host"`
	Destinations []alertsDestRow `json:"destinations"`

	// The state ids-alerts writes: Running when it is fresh.
	StateDir   string          `json:"state_dir"`
	Running    bool            `json:"running"`
	Written    time.Time       `json:"written,omitzero"`
	Version    string          `json:"version,omitempty"`
	StateError string          `json:"state_error,omitempty"`
	Problem    string          `json:"problem,omitempty"`
	Open       []alertsProblem `json:"open"`

	// Line is the Engine page's line, and OK whether it is good news.
	Line string `json:"line"`
	OK   bool   `json:"ok"`
	// Admin is true when the user may change the destinations and test
	// them.
	Admin bool `json:"admin"`
}

// alertsDestRow is one destination of the card.
type alertsDestRow struct {
	Destination alerts.Destination `json:"destination"`
	// Shown says what it is in one line; Where is its host and port, or a
	// webhook's scheme and host.
	Shown   string      `json:"shown"`
	Where   string      `json:"where"`
	Secrets []secretRow `json:"secrets"`
	// Waits says why it can't send, such as a secret not set.
	Waits string           `json:"waits,omitempty"`
	State *alertsDestState `json:"state,omitempty"`
}

// secretRow says whether a secret is set, never what it is.
type secretRow struct {
	Name  string `json:"name"`
	Label string `json:"label"`
	Set   bool   `json:"set"`
	Count int    `json:"count,omitempty"`
}

// alertsDestState is what ids-alerts says of a destination.
type alertsDestState struct {
	LastSent   time.Time `json:"last_sent,omitzero"`
	LastError  string    `json:"last_error,omitempty"`
	ErrorSince time.Time `json:"error_since,omitzero"`
	Sent       int       `json:"sent"`
	NotSent    int       `json:"not_sent"`
	Waiting    int       `json:"waiting"`
}

// alertsProblem is a health problem ids-alerts has told and that lasts.
type alertsProblem struct {
	Check       string    `json:"check"`
	Destination string    `json:"destination,omitempty"`
	Since       time.Time `json:"since"`
	Message     string    `json:"message"`
}

// secretRows lists the secrets a destination needs, and whether they are
// set.
func secretRows(d alerts.Destination, sec alerts.DestinationSecrets) []secretRow {
	switch d.Kind {
	case alerts.KindWebhook:
		return []secretRow{
			{Name: "url", Label: "Address", Set: sec.URL != ""},
			{Name: "signing_secrets", Label: "Signing secrets", Set: len(sec.SigningSecrets) > 0, Count: len(sec.SigningSecrets)},
		}
	case alerts.KindSyslog:
		if d.CertFile != "" || sec.ClientKeyPEM != "" {
			return []secretRow{{Name: "client_key_pem", Label: "Key of the client certificate", Set: sec.ClientKeyPEM != ""}}
		}
	}
	return []secretRow{}
}

// alertsOut reads the section, the secrets and the state for the card.
func (s *Server) alertsOut(admin bool) alertsOutPage {
	p := alertsOutPage{Destinations: []alertsDestRow{}, Open: []alertsProblem{}, StateDir: s.cfg.AlertsState, Admin: admin, OK: true}
	cfg, err := s.control.machineAlerts()
	if err != nil {
		p.Why = err.Error()
		p.Line = "Alerts sent out: can't be shown: " + err.Error()
		p.OK = false
		if errors.Is(err, errNoConfig) || errors.Is(err, errNoAlerts) {
			p.Line, p.OK = "Alerts sent out: none; the dashboard has no machine file to set them in", true
		}
		return p
	}
	p.Configured, p.MachineFile = true, s.control.path
	if cfg == nil {
		cfg = &alerts.Config{}
	}
	p.DashboardURL, p.Hostname, p.Host = cfg.DashboardURL, cfg.Hostname, cfg.Source().Host
	p.SecretsFile = cfg.SecretsPath()
	sec, err := alerts.ReadSecrets(p.SecretsFile)
	if err != nil {
		p.SecretsError = err.Error()
		sec = &alerts.Secrets{Destinations: map[string]alerts.DestinationSecrets{}}
	}
	state, err := alerts.ReadState(s.cfg.AlertsState)
	switch {
	case err != nil:
		p.StateError = "its state can't be read: " + err.Error()
	case state.Written.IsZero():
		p.StateError = "it has not written its state in " + s.cfg.AlertsState
	default:
		p.Written, p.Version = state.Written, state.Version
		p.Running = s.now().Sub(state.Written) < stateFresh
		if !p.Running {
			p.StateError = "its state was last written " + state.Written.Local().Format("2 Jan 15:04:05")
		}
		p.Problem = state.Error
	}
	all := slices.Collect(maps.Values(sec.Destinations))
	var waits, fails []string
	for _, d := range cfg.Destinations {
		ds := sec.Destinations[d.Name]
		row := alertsDestRow{Destination: d, Shown: alerts.Describe(d), Where: d.Address, Secrets: secretRows(d, ds)}
		if d.Kind == alerts.KindWebhook {
			row.Where = orText(d.ShownAs, "its address is in the secrets file")
		}
		if err := alerts.CheckDestination(cfg, sec, d.Name); err != nil {
			row.Waits = redactSecrets(err.Error(), ds)
			waits = append(waits, d.Name+" waits: "+row.Waits)
		}
		if state != nil {
			if st := state.Destinations[d.Name]; st != nil {
				row.State = &alertsDestState{LastSent: st.LastSent, LastError: redactSecrets(st.LastError, ds), ErrorSince: st.ErrorSince, Sent: st.Sent, NotSent: st.NotSent, Waiting: st.Waiting}
				if st.LastError != "" && !st.ErrorSince.IsZero() {
					fails = append(fails, fmt.Sprintf("%s fails since %s", d.Name, st.ErrorSince.Local().Format("2 Jan 15:04")))
				}
			}
		}
		p.Destinations = append(p.Destinations, row)
	}
	if state != nil {
		for _, pr := range state.Open {
			p.Open = append(p.Open, alertsProblem{Check: pr.Check, Destination: pr.Destination, Since: pr.Since, Message: redactSecrets(pr.Message, all...)})
		}
		p.Problem = redactSecrets(p.Problem, all...)
	}
	n := len(cfg.Destinations)
	what := fmt.Sprintf("%d %s", n, plural(n, "destination", "destinations"))
	switch {
	case n == 0:
		p.Line = "Alerts sent out: none set"
	case p.SecretsError != "":
		p.Line, p.OK = fmt.Sprintf("Alerts sent out: %s, but the secrets file can't be read", what), false
	case !p.Running:
		p.Line, p.OK = fmt.Sprintf("Alerts sent out: %s, but ids-alerts is not running: %s", what, p.StateError), false
	case p.Problem != "":
		p.Line, p.OK = fmt.Sprintf("Alerts sent out: %s; ids-alerts says: %s", what, p.Problem), false
	case len(waits) > 0 || len(fails) > 0:
		p.Line, p.OK = fmt.Sprintf("Alerts sent out: %s; %s", what, strings.Join(append(waits, fails...), "; ")), false
	default:
		p.Line = fmt.Sprintf("Alerts sent out: %s, sending", what)
	}
	if k := len(p.Open); k > 0 && n > 0 {
		p.Line += fmt.Sprintf("; %d health %s open", k, plural(k, "problem", "problems"))
	}
	return p
}

func (s *Server) apiAlertsOut(w http.ResponseWriter, r *http.Request) {
	role := s.auth.users.role(s.auth.user(sessionToken(r)))
	writeJSON(w, http.StatusOK, s.alertsOut(allows(role, RoleAdmin)))
}

// alertsTests remembers when each destination last got a test.
type alertsTests struct {
	mu   sync.Mutex
	last map[string]time.Time
}

// apiAlertsTest sends a test event to a destination, as it is on disk, and
// says what came back: an admin's, at most one a destination every 10
// seconds (section 10, item 10). It is the code of ids-alerts -test.
func (s *Server) apiAlertsTest(w http.ResponseWriter, r *http.Request) {
	user := s.auth.user(sessionToken(r))
	var req struct {
		Name string `json:"name"`
	}
	if err := readJSON(w, r, 4096, &req); err != nil {
		badRequest(w, err)
		return
	}
	cfg, err := s.control.machineAlerts()
	if err == nil && cfg == nil {
		err = errors.New("there is no destination yet")
	}
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	if !slices.ContainsFunc(cfg.Destinations, func(d alerts.Destination) bool { return d.Name == req.Name }) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": fmt.Sprintf("there is no destination %q on disk; a pending one is tested once it is applied", req.Name)})
		return
	}
	now := s.now()
	s.tests.mu.Lock()
	if s.tests.last == nil {
		s.tests.last = map[string]time.Time{}
	}
	if last, ok := s.tests.last[req.Name]; ok && now.Sub(last) < testEvery {
		s.tests.mu.Unlock()
		wait := testEvery - now.Sub(last)
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": fmt.Sprintf("%s had a test a moment ago; try again in %d seconds", req.Name, int(wait.Seconds())+1)})
		return
	}
	s.tests.last[req.Name] = now
	s.tests.mu.Unlock()

	sec, err := alerts.ReadSecrets(cfg.SecretsPath())
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "the secrets file can't be read: " + err.Error()})
		return
	}
	res, err := alerts.SendTest(cfg, sec, req.Name, now)
	text := ""
	if err != nil {
		text = "not sent: " + err.Error()
	} else {
		text = res.Describe()
	}
	text = redactSecrets(text, sec.Destinations[req.Name])
	s.log.Printf("alerts: %s sent a test to %s: %s", user, req.Name, text)
	writeJSON(w, http.StatusOK, map[string]any{"name": req.Name, "sent": err == nil && res.Outcome == alerts.Sent, "result": text})
}

// apiAlertsSigningSecret makes a new signing secret of 32 random bytes,
// for the form to show once (section 10, item 6). It is kept nowhere: the
// form gives it with the change.
func (s *Server) apiAlertsSigningSecret(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"secret": alerts.NewSigningSecret()})
}

// ---- The preview of a change (section 11, item 4) ----

// alertsPreview is what pending changes do to the alerts sent out.
type alertsPreview struct {
	// Lines say what changes in the section; secrets only as set,
	// changed or removed.
	Lines        []string      `json:"lines"`
	Destinations []destPreview `json:"destinations"`
}

// destPreview is a destination added or changed.
type destPreview struct {
	Name  string `json:"name"`
	Shown string `json:"shown"`
	// Sample is an event as the destination would get it, made from
	// SampleFrom; SampleShortened names the step of AO12 that made it
	// fit, if one did.
	Sample          string `json:"sample,omitempty"`
	SampleFrom      string `json:"sample_from"`
	SampleShortened string `json:"sample_shortened,omitempty"`
	SampleError     string `json:"sample_error,omitempty"`
	// What it would have got from the live runs' alerts of the last 24
	// hours, with its filter and limit: Alerts sent, OverLimit alerts
	// past the limit in Summaries, and Smaller of the Checked alerts sent
	// made smaller to fit, Refused too large even then.
	Alerts    int       `json:"alerts"`
	OverLimit int       `json:"over_limit"`
	Summaries int       `json:"summaries"`
	Smaller   int       `json:"smaller"`
	Refused   int       `json:"refused"`
	Checked   int       `json:"checked"`
	Since     time.Time `json:"since"`
	Warnings  []string  `json:"warnings"`
}

// maxSizeChecks is how many of the alerts a destination would have got
// are made into events, to count those made smaller.
const maxSizeChecks = 200

// previewCache keeps the destinations' previews: the changes panel asks
// for a preview every few seconds, and a preview reads records and
// resolves a name.
type previewCache struct {
	mu   sync.Mutex
	byID map[string]destPreview
}

// alertsPreview works out what the pending changes of list do to the
// alerts sent out, from the section before and after them; nil when they
// don't touch it.
func (s *Server) alertsPreview(before, after *alerts.Config, list []pendingChange) *alertsPreview {
	touches := slices.ContainsFunc(list, func(ch pendingChange) bool {
		return slices.Contains(alertsKinds, ch.Kind) || ch.Kind == kindRestore
	})
	if !touches {
		return nil
	}
	if before == nil {
		before = &alerts.Config{}
	}
	if after == nil {
		after = &alerts.Config{}
	}
	p := &alertsPreview{Lines: []string{}, Destinations: []destPreview{}}
	if before.DashboardURL != after.DashboardURL {
		p.Lines = append(p.Lines, fmt.Sprintf("Links in events: %s → %s", orText(before.DashboardURL, "none"), orText(after.DashboardURL, "none")))
	}
	if before.Hostname != after.Hostname {
		p.Lines = append(p.Lines, fmt.Sprintf("The name events give this machine: %s → %s", orText(before.Hostname, "its own"), orText(after.Hostname, "its own")))
	}
	old := map[string]alerts.Destination{}
	for _, d := range before.Destinations {
		old[d.Name] = d
	}
	now := map[string]bool{}
	var shown []alerts.Destination
	for _, d := range after.Destinations {
		now[d.Name] = true
		o, had := old[d.Name]
		switch {
		case !had:
			p.Lines = append(p.Lines, "Added: "+alerts.Describe(d))
		case !sameDestination(o, d):
			p.Lines = append(p.Lines, fmt.Sprintf("Changed: %s: %s", d.Name, strings.Join(destinationDiff(o, d), "; ")))
		default:
			continue
		}
		shown = append(shown, d)
	}
	for _, d := range before.Destinations {
		if !now[d.Name] {
			p.Lines = append(p.Lines, fmt.Sprintf("Removed: %s; its secrets are deleted, and its place in the records is forgotten", d.Name))
		}
	}
	for _, ch := range list {
		if ch.Kind == kindAlertsDestination && len(ch.SecretNotes) > 0 {
			p.Lines = append(p.Lines, fmt.Sprintf("Secrets of %s: %s", ch.Destination.Name, strings.Join(ch.SecretNotes, ", ")))
		}
	}
	if len(shown) == 0 {
		return p
	}
	sec := s.secretsForPreview(before, after, list)
	src := after.Source()
	refs, newest := s.store.alertsOf(s.now().Add(-24 * time.Hour))
	for _, d := range shown {
		p.Destinations = append(p.Destinations, s.destinationPreview(d, after, sec, src, refs, newest))
	}
	return p
}

// sameDestination compares two destinations as written.
func sameDestination(a, b alerts.Destination) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// destinationDiff says which settings differ, with their defaults.
func destinationDiff(a, b alerts.Destination) []string {
	fields := func(d alerts.Destination) map[string]string {
		raw, _ := json.Marshal(d.WithDefaults())
		var m map[string]json.RawMessage
		json.Unmarshal(raw, &m)
		out := map[string]string{}
		for k, v := range m {
			out[k] = string(v)
		}
		return out
	}
	x, y := fields(a), fields(b)
	keys := map[string]bool{}
	for k := range x {
		keys[k] = true
	}
	for k := range y {
		keys[k] = true
	}
	var out []string
	for _, k := range slices.Sorted(maps.Keys(keys)) {
		if x[k] != y[k] {
			out = append(out, fmt.Sprintf("%s %s → %s", k, orText(x[k], "–"), orText(y[k], "–")))
		}
	}
	if len(out) == 0 {
		out = []string{"written differently, the same settings"}
	}
	return out
}

// secretsForPreview returns the secrets as the changes would leave them,
// or none when the file can't be read.
func (s *Server) secretsForPreview(before, after *alerts.Config, list []pendingChange) *alerts.Secrets {
	base, err := alerts.ReadSecrets(secretsPathOf(after, before))
	if err != nil {
		base = &alerts.Secrets{}
	}
	values, err := s.control.readPendingSecrets()
	if err != nil {
		values = nil
	}
	return secretsAfter(base, list, values)
}

// alertRef is an alert of a live run, for a destination's preview.
type alertRef struct {
	id    string
	time  time.Time
	app   string
	score int
}

// alertsOf returns the alerts of live runs from since on, oldest first,
// and the id of the newest alert kept, of a live run when there is one.
func (s *store) alertsOf(since time.Time) ([]alertRef, string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []alertRef
	var newest *entry
	newestLive := false
	for _, e := range s.entries {
		if !e.alert {
			continue
		}
		st := s.starts[e.run]
		live := st.Input != nil && st.Input.Kind == record.InputLive
		if live && !newestLive || live == newestLive && (newest == nil || e.time.After(newest.time)) {
			newest, newestLive = e, live
		}
		if live && !e.time.Before(since) {
			app := e.app
			if app == "" {
				app = "none"
			}
			out = append(out, alertRef{id: e.id, time: e.time, app: app, score: max(e.score, e.outbound)})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].time.Before(out[j].time) })
	if newest == nil {
		return out, ""
	}
	return out, newest.id
}

// destinationPreview works out one destination's part of the preview.
func (s *Server) destinationPreview(d alerts.Destination, cfg *alerts.Config, sec *alerts.Secrets, src alerts.Source, refs []alertRef, newest string) destPreview {
	conf, _ := json.Marshal(d)
	srcKey, _ := json.Marshal(src)
	last := ""
	if len(refs) > 0 {
		last = refs[len(refs)-1].id
	}
	key := fmt.Sprintf("%s|%s|%d|%s|%s|%s", conf, srcKey, len(refs), last, newest, s.now().Truncate(time.Minute).Format(time.RFC3339))
	s.previews.mu.Lock()
	if p, ok := s.previews.byID[key]; ok {
		s.previews.mu.Unlock()
		p.Warnings = append(slices.Clone(p.Warnings), waitWarning(d, cfg, sec)...)
		return p
	}
	s.previews.mu.Unlock()

	full := d.WithDefaults()
	p := destPreview{Name: d.Name, Shown: alerts.Describe(d), Since: s.now().Add(-24 * time.Hour).UTC(), Warnings: []string{}}
	// The sample.
	rec, from := s.sampleRecord(newest)
	p.SampleFrom = from
	b, ev, err := alerts.Encode(d, src, src.FromRecord(rec, full.Form), rec, 1)
	if err != nil {
		p.SampleError = err.Error()
	} else {
		p.Sample, p.SampleShortened = string(b), ev.Shortened
		if len(p.Sample) > 64<<10 {
			p.Sample = alerts.Cut(p.Sample, 64<<10)
		}
	}
	// The last 24 hours, with the filter and the limit.
	f := full.Only
	if f == nil {
		f = &alerts.Filter{}
	}
	types := func(t string) bool { return len(f.Types) == 0 || slices.Contains(f.Types, t) }
	var sent []alertRef
	if types(alerts.TypeAlert) {
		perMinute := map[time.Time]int{}
		for _, a := range refs {
			if len(f.Applications) > 0 && !slices.Contains(f.Applications, a.app) || a.score < f.ScoreFrom {
				continue
			}
			m := a.time.UTC().Truncate(time.Minute)
			perMinute[m]++
			if *full.PerMinute == 0 || perMinute[m] <= *full.PerMinute {
				sent = append(sent, a)
				continue
			}
			p.OverLimit++
			if perMinute[m] == *full.PerMinute+1 && types(alerts.TypeSummary) {
				p.Summaries++
			}
		}
	}
	p.Alerts = len(sent)
	for i := len(sent) - 1; i >= 0 && p.Checked < maxSizeChecks; i-- {
		raw, err := s.store.load(sent[i].id)
		if err != nil {
			continue
		}
		var r record.Request
		if json.Unmarshal(raw, &r) != nil {
			continue
		}
		p.Checked++
		_, ev, err := alerts.Encode(d, src, src.FromRecord(&r, full.Form), &r, 1)
		switch {
		case err != nil:
			p.Refused++
		case ev.Shortened != "":
			p.Smaller++
		}
	}
	// The warnings that don't change while the change waits.
	if full.Insecure {
		p.Warnings = append(p.Warnings, "Without TLS to another machine (insecure): whoever is on the way can read and change the events (AO11).")
	}
	if full.Kind == alerts.KindSyslog && full.Transport == alerts.TransportUDP {
		p.Warnings = append(p.Warnings, fmt.Sprintf("UDP is best effort: a message lost on the way is not seen by anyone, and an event over %d bytes is made smaller.", full.MaxBytes))
		if full.MaxBytes > alerts.MaxUnfragmented {
			p.Warnings = append(p.Warnings, fmt.Sprintf("A message over %d bytes is split into fragments on an Ethernet network, and lost when one of them is lost or a firewall drops them (RFC 5426, section 3.2).", alerts.MaxUnfragmented))
		}
	}
	p.Warnings = append(p.Warnings, addressWarnings(full)...)
	s.previews.mu.Lock()
	if s.previews.byID == nil || len(s.previews.byID) >= 64 {
		s.previews.byID = map[string]destPreview{}
	}
	s.previews.byID[key] = p
	s.previews.mu.Unlock()
	p.Warnings = append(slices.Clone(p.Warnings), waitWarning(d, cfg, sec)...)
	return p
}

// waitWarning says when a destination could not send as the changes leave
// it, such as without a secret after an undo.
func waitWarning(d alerts.Destination, cfg *alerts.Config, sec *alerts.Secrets) []string {
	if err := alerts.CheckDestination(cfg, sec, d.Name); err != nil {
		return []string{"It would wait, and send nothing: " + redactSecrets(err.Error(), sec.Destinations[d.Name])}
	}
	return nil
}

// addressWarnings resolves a destination's host, as ids-alerts will, and
// says when an address it has would be refused (AO15).
func addressWarnings(d alerts.Destination) []string {
	host, plain := "", false
	switch d.Kind {
	case alerts.KindSyslog:
		host, _, _ = net.SplitHostPort(d.Address)
		plain = d.Transport != alerts.TransportTLS
	case alerts.KindWebhook:
		u, err := url.Parse(strings.TrimSuffix(d.ShownAs, "…"))
		if err != nil {
			return nil
		}
		host, plain = u.Hostname(), u.Scheme != "https"
	}
	if host == "" {
		return nil
	}
	if _, err := netip.ParseAddr(host); err == nil {
		// An address is checked with the settings.
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return []string{fmt.Sprintf("%s can't be resolved from this machine now (%v); ids-alerts resolves it again each time it connects.", host, err)}
	}
	var out []string
	for _, a := range addrs {
		if err := alerts.CheckAddress(a, plain, d.Insecure); err != nil {
			out = append(out, fmt.Sprintf("%s resolves to %s, which ids-alerts refuses: %v (AO15).", host, a.Unmap(), err))
		}
	}
	return out
}

// sampleRecord returns the record the sample is made from: the newest
// alert kept, or a made-up one.
func (s *Server) sampleRecord(id string) (*record.Request, string) {
	if id != "" {
		if raw, err := s.store.load(id); err == nil {
			var r record.Request
			if json.Unmarshal(raw, &r) == nil {
				st := s.store.startOf(r.Run)
				kind := "of a replay or a run of files"
				if st.Input != nil && st.Input.Kind == record.InputLive {
					kind = "of a live run"
				}
				return &r, fmt.Sprintf("the newest alert kept, %s, %s", kind, r.ID)
			}
		}
	}
	var r record.Request
	json.Unmarshal([]byte(madeUpAlert), &r)
	r.ID, r.Time = alerts.NewID(), s.now().UTC().Round(time.Microsecond)
	return &r, "a made-up alert: the records have none"
}

// startOf returns a run's start record.
func (s *store) startOf(run string) record.Start {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.starts[run]
}

// madeUpAlert is the alert of the sample when the records have none. Its
// addresses and names are those kept for documentation.
const madeUpAlert = `{"type":"request","schema":1,"run":"example","alert":true,"alert_by":["rules"],"decided_by":"rule layer only",
"application":{"name":"shop","paranoia_level":1,"mode":"monitor"},
"client":{"ip":"203.0.113.9","port":47930},"server":{"host":"shop.example.org","ip":"192.0.2.10","port":443},
"request":{"method":"GET","path":"/search","query":"q=1%27+OR+%271%27%3D%271","version":"HTTP/1.1","user_agent":"Mozilla/5.0 (made up)","body_length":0,"header_names":["Host","Accept","User-Agent"]},
"analysis":{"complete":true,"body":"empty"},
"findings":[{"rule_id":942100,"severity":"CRITICAL","message":"SQL Injection Attack Detected via libinjection","location":"ARGS:q","matched":"1' OR '1'='1","action":"matched","tags":["attack-sqli"]},
{"rule_id":949110,"severity":"EMERGENCY","message":"Inbound Anomaly Score Exceeded (Total Score: 5)","action":"matched","tags":["anomaly-evaluation"]}],
"score":{"total":5,"threshold":5,"exceeded":true},"engine":{}}`
