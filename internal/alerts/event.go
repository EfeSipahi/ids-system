// Package alerts turns records into the events that ids-alerts sends to
// syslog servers and webhooks (docs/alerts/development-plan-alerts-out.md):
// an alert of the live input, a summary of a minute past a destination's
// limit, the IDS's health, a heartbeat, and a test. docs/alerts/alerts-format.md
// describes the events for other programs.
package alerts

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/EfeSipahi/ids-system/internal/record"
)

// Schema is the version of the event format; it changes as the record
// format's does (docs/records/records-format.md, section 2).
const Schema = 1

// The event types.
const (
	TypeAlert     = "alert"
	TypeSummary   = "summary"
	TypeHealth    = "health"
	TypeHeartbeat = "heartbeat"
	TypeTest      = "test"
)

// The forms of an alert (AO6): a summary without request content beyond
// the method and the path, or the whole record without full.
const (
	FormSummary = "summary"
	FormRecord  = "record"
)

// The steps by which an event is made smaller to fit its destination
// (AO12), in order. Event.Shortened names the last one taken.
const (
	ShortTexts   = "texts"
	ShortLists   = "lists"
	ShortSummary = "summary"
	ShortRules   = "rules"
)

// Event is one message to a destination. Which fields are set depends on
// the type; docs/alerts/alerts-format.md lists them.
type Event struct {
	Schema int    `json:"schema"`
	Type   string `json:"type"`
	// Form is the form of an alert.
	Form string `json:"form,omitempty"`
	// ID is an alert's record ID, or a new random ID of the same form.
	ID string `json:"id"`
	// Time is an alert's record time, or when the event was made.
	Time time.Time `json:"time"`
	// Host names the IDS machine.
	Host string `json:"host"`
	// Shortened says how far the event was made smaller (AO12).
	Shortened string `json:"shortened,omitempty"`

	// An alert in the summary form.
	Application  string        `json:"application,omitempty"`
	Client       *Client       `json:"client,omitempty"`
	Server       *Server       `json:"server,omitempty"`
	Request      *Request      `json:"request,omitempty"`
	Score        *Score        `json:"score,omitempty"`
	Outbound     *Score        `json:"outbound_score,omitempty"`
	AlertBy      []string      `json:"alert_by,omitempty"`
	FoundBy      []string      `json:"found_by,omitempty"`
	Rules        []Rule        `json:"rules,omitempty"`
	RulesOmitted int           `json:"rules_omitted,omitempty"`
	Profile      []ProfileFind `json:"profile,omitempty"`
	ML           *ML           `json:"ml,omitempty"`

	// An alert in the record form: the record without full.
	Record *record.Request `json:"record,omitempty"`

	// A summary of a minute past a destination's limit, and a gap.
	From       *time.Time `json:"from,omitempty"`
	To         *time.Time `json:"to,omitempty"`
	Alerts     int        `json:"alerts,omitempty"`
	TopClients []Count    `json:"top_clients,omitempty"`
	TopRules   []Count    `json:"top_rules,omitempty"`

	// A health event (section 8 of the plan).
	Check       string         `json:"check,omitempty"`
	State       string         `json:"state,omitempty"`
	Since       *time.Time     `json:"since,omitempty"`
	Missed      map[string]int `json:"missed,omitempty"`
	NotSent     int            `json:"not_sent,omitempty"`
	Late        int            `json:"late,omitempty"`
	Destination string         `json:"destination,omitempty"`

	// Message is a sentence for a person: of a health event, a heartbeat
	// or a test.
	Message string `json:"message,omitempty"`
	// Link leads to the event in the dashboard.
	Link string `json:"link,omitempty"`
}

// Client is who sent the request.
type Client struct {
	IP   string `json:"ip,omitempty"`
	Port int    `json:"port,omitempty"`
}

// Server is the Host header the request named.
type Server struct {
	Host string `json:"host,omitempty"`
}

// Request is the method and the path, without the query, and the scheme:
// "https" when the request came over TLS.
type Request struct {
	Scheme string `json:"scheme"`
	Method string `json:"method"`
	Path   string `json:"path"`
}

// Score is a score and its threshold.
type Score struct {
	Total     int `json:"total"`
	Threshold int `json:"threshold"`
}

// Rule is one rule that found something, with its severity and message.
type Rule struct {
	ID       int    `json:"id"`
	Severity string `json:"severity,omitempty"`
	Message  string `json:"message"`
	// Side is "response" for a rule of the response's phases.
	Side string `json:"side,omitempty"`
}

// ProfileFind is one finding of the application's profile: its kind and
// where. It never holds a value of the request.
type ProfileFind struct {
	Kind     string `json:"kind"`
	Location string `json:"location,omitempty"`
}

// ML is the ML layer's outcome in the summary form (section 6.5 of
// docs/ml/build-plan-ml-layer.md): the model, its score against the
// threshold, where the score came from, and the side rules that hit. It
// never holds the field's name, the excerpt or the pieces of text, which
// come from the request.
type ML struct {
	Model string `json:"model"`
	// Score is nil when the model scored no field.
	Score     *float64 `json:"score,omitempty"`
	Threshold float64  `json:"threshold"`
	Exceeded  bool     `json:"exceeded"`
	// Location is the place of the field that gave the score, such as
	// query or cookie.
	Location string `json:"location,omitempty"`
	// Rules are the side rules that hit, each once: path, deser.
	Rules []string `json:"rules,omitempty"`
}

// Count is how many alerts a client or a rule had.
type Count struct {
	IP     string `json:"ip,omitempty"`
	ID     int    `json:"id,omitempty"`
	Alerts int    `json:"alerts"`
}

// Source says who sends: the IDS machine's name and the dashboard's
// address as people reach it, for the links.
type Source struct {
	Host         string
	DashboardURL string
}

// NewID returns a random ID of 26 letters and digits, as a record's.
func NewID() string {
	return strings.ToLower(rand.Text())
}

// link returns the dashboard's address of path, or "" without one.
func (s Source) link(path string) string {
	if s.DashboardURL == "" {
		return ""
	}
	return strings.TrimRight(s.DashboardURL, "/") + path
}

// FromRecord returns the alert event of a request record in the given
// form. The record is not changed.
func (s Source) FromRecord(rec *record.Request, form string) Event {
	ev := Event{
		Schema: Schema,
		Type:   TypeAlert,
		Form:   form,
		ID:     rec.ID,
		Time:   rec.Time.UTC(),
		Host:   s.Host,
		Link:   s.link("/alerts/" + rec.ID),
	}
	if form == FormRecord {
		r := *rec
		r.Full = nil
		ev.Record = &r
		return ev
	}
	summarise(&ev, rec)
	return ev
}

// summarise fills in the summary form of an alert (AO6, A): no matched
// value, query, cookie or header.
func summarise(ev *Event, rec *record.Request) {
	ev.Form = FormSummary
	ev.Record = nil
	if rec.Application != nil {
		ev.Application = rec.Application.Name
	}
	if rec.Client.IP != "" || rec.Client.Port != 0 {
		ev.Client = &Client{IP: rec.Client.IP, Port: rec.Client.Port}
	}
	if rec.Server.Host != "" {
		ev.Server = &Server{Host: rec.Server.Host}
	}
	scheme := "http"
	if rec.TLS != nil {
		scheme = "https"
	}
	ev.Request = &Request{Scheme: scheme, Method: rec.HTTP.Method, Path: rec.HTTP.Path}
	ev.Score = &Score{Total: rec.Score.Total, Threshold: rec.Score.Threshold}
	if o := rec.Outbound; o != nil && o.Total > 0 {
		ev.Outbound = &Score{Total: o.Total, Threshold: o.Threshold}
	}
	ev.AlertBy = rec.AlertBy
	ev.FoundBy = rec.FoundBy
	ev.Rules = Rules(rec)
	if rec.Profile != nil {
		for _, f := range rec.Profile.Findings {
			ev.Profile = append(ev.Profile, ProfileFind{Kind: f.Kind, Location: f.Location})
		}
	}
	ev.ML = mlSummary(rec.ML)
}

// mlSummary returns the summary of a record's ML section, or nil without
// one.
func mlSummary(m *record.ML) *ML {
	if m == nil {
		return nil
	}
	out := &ML{Model: m.Model, Score: m.Score, Threshold: m.Threshold, Exceeded: m.Exceeded}
	if m.Field != nil {
		out.Location = m.Field.Location
	}
	for _, h := range m.Rules {
		if !slices.Contains(out.Rules, h.Rule) {
			out.Rules = append(out.Rules, h.Rule)
		}
	}
	return out
}

// Found tells whether the ML layer found something: a score over the
// threshold or a side rule's hit.
func (m *ML) Found() bool {
	return m != nil && (m.Exceeded || len(m.Rules) > 0)
}

// Text says what the ML layer found in a sentence, with the score and the
// threshold to the given decimals: "lorica 6: score 4.35 over the
// threshold 1.22, in query; side rules: path".
func (m *ML) Text(decimals int) string {
	num := func(v float64) string { return strconv.FormatFloat(v, 'f', decimals, 64) }
	var b strings.Builder
	b.WriteString(m.Model + ": ")
	switch {
	case m.Score == nil:
		b.WriteString("no field scored")
	case m.Exceeded:
		fmt.Fprintf(&b, "score %s over the threshold %s", num(*m.Score), num(m.Threshold))
	default:
		fmt.Fprintf(&b, "score %s, threshold %s", num(*m.Score), num(m.Threshold))
	}
	if m.Location != "" {
		b.WriteString(", in " + m.Location)
	}
	if len(m.Rules) > 0 {
		b.WriteString("; side rules: " + strings.Join(m.Rules, ", "))
	}
	return b.String()
}

// Rules returns the rules that found something in a record, each once, in
// the order of the findings, the main rule first (choice 15): the first
// finding of the highest severity. Scoring rules (tag anomaly-evaluation,
// such as 949110) and rules tried out are left out: they say nothing of
// the attack.
func Rules(rec *record.Request) []Rule {
	var rules []Rule
	seen := map[int]bool{}
	main, best := -1, -1
	for _, f := range rec.Findings {
		if f.TryOut || seen[f.RuleID] || scoring(f) {
			continue
		}
		seen[f.RuleID] = true
		if w := severityRank(f.Severity); w > best {
			main, best = len(rules), w
		}
		rules = append(rules, Rule{ID: f.RuleID, Severity: f.Severity, Message: f.Message, Side: f.Side})
	}
	if main > 0 {
		m := rules[main]
		copy(rules[1:main+1], rules[:main])
		rules[0] = m
	}
	return rules
}

// scoring tells a rule that adds up the score from one that found
// something in the request.
func scoring(f record.Finding) bool {
	for _, tag := range f.Tags {
		if tag == "anomaly-evaluation" {
			return true
		}
	}
	return false
}

// severityRank orders CRS's severities; an unknown or missing one is
// lowest.
func severityRank(severity string) int {
	switch strings.ToUpper(severity) {
	case "CRITICAL":
		return 4
	case "ERROR":
		return 3
	case "WARNING":
		return 2
	case "NOTICE":
		return 1
	}
	return 0
}

// Encoder turns an event into the bytes a destination sends: a syslog
// message, a webhook's body.
type Encoder func(Event) ([]byte, error)

// Fit encodes ev and makes it smaller, step by step, until it is at most
// limit bytes (AO12): an alert's record first loses its long texts, then
// its lists; then the summary form is sent; then the summary's last rules
// are left out, and at last its path is cut. Nothing is cut in the middle
// of the encoding. rec is the alert's record, for the summary; it may be
// nil for other events. A limit of 0 means none.
func Fit(ev Event, rec *record.Request, limit int, encode Encoder) ([]byte, Event, error) {
	b, err := encode(ev)
	if err != nil || limit <= 0 || len(b) <= limit {
		return b, ev, err
	}
	if ev.Type != TypeAlert || rec == nil {
		return nil, ev, fmt.Errorf("a %s event of %d bytes does not fit in %d", ev.Type, len(b), limit)
	}
	try := func(e Event) (bool, error) {
		b, err = encode(e)
		if err != nil {
			return false, err
		}
		if len(b) <= limit {
			ev = e
			return true, nil
		}
		return false, nil
	}
	if ev.Form == FormRecord {
		for _, step := range []string{ShortTexts, ShortLists} {
			e := ev
			r := *ev.Record
			shorten(&r, step)
			e.Record, e.Shortened = &r, step
			if ok, err := try(e); ok || err != nil {
				return b, ev, err
			}
			ev = e
		}
		e := ev
		e.Shortened = ShortSummary
		summarise(&e, rec)
		if ok, err := try(e); ok || err != nil {
			return b, ev, err
		}
		ev = e
	}
	// The summary's last rules, then its path.
	e := ev
	if e.Form != FormSummary {
		summarise(&e, rec)
	}
	all := len(e.Rules) + e.RulesOmitted
	for n := len(e.Rules) - 1; n >= 0; n-- {
		e.Rules = e.Rules[:n]
		e.RulesOmitted = all - n
		e.Shortened = ShortRules
		if ok, err := try(e); ok || err != nil {
			return b, ev, err
		}
	}
	for max := len(e.Request.Path) / 2; max >= 16; max /= 2 {
		r := *e.Request
		r.Path = Cut(r.Path, max)
		e.Request = &r
		if ok, err := try(e); ok || err != nil {
			return b, ev, err
		}
	}
	return nil, ev, fmt.Errorf("the alert %s does not fit in %d bytes even as a summary without rules", ev.ID, limit)
}

// shorten takes one step of AO12 on a copy of a record. It copies what it
// changes, so the record it came from stays as it was.
func shorten(r *record.Request, step string) {
	switch step {
	case ShortTexts:
		findings := make([]record.Finding, len(r.Findings))
		for i, f := range r.Findings {
			f.Matched = Cut(f.Matched, 64)
			f.Data = Cut(f.Data, 64)
			findings[i] = f
		}
		r.Findings = findings
		r.Analysis.BodyReason = Cut(r.Analysis.BodyReason, 256)
		if r.ML != nil {
			m := *r.ML
			m.Excerpt = Cut(m.Excerpt, 64)
			r.ML = &m
		}
	case ShortLists:
		h := r.HTTP
		h.HeaderNames, h.Cookies = nil, nil
		r.HTTP = h
		r.Analysis.Issues = nil
		findings := make([]record.Finding, len(r.Findings))
		for i, f := range r.Findings {
			f.Tags = nil
			findings[i] = f
		}
		r.Findings = findings
		r.Engine = record.Engine{}
		if r.ML != nil {
			m := *r.ML
			m.Grams, m.Skipped = nil, nil
			r.ML = &m
		}
	}
}

// Cut returns s whole when it is at most max bytes long; otherwise its
// first max bytes, without splitting a character, and "…", as the records
// cut a text (docs/records/records-format.md, section 4).
func Cut(s string, max int) string {
	if len(s) <= max {
		return s
	}
	end := max
	for end > 0 && end > max-utf8.UTFMax && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end] + "…"
}

// JSON encodes v as one line of JSON in ASCII only: every other character
// is written as a \u escape, so no receiver changes the bytes and no
// byte-order mark is needed (choice 4). Like the records, it escapes <, >
// and &.
func JSON(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return asciiOnly(b), nil
}

// asciiOnly writes the characters of a JSON text above 0x7F as \u
// escapes. Outside strings JSON has only ASCII, so this changes strings
// only, and they read back the same.
func asciiOnly(b []byte) []byte {
	ascii := true
	for _, c := range b {
		if c >= 0x80 {
			ascii = false
			break
		}
	}
	if ascii {
		return b
	}
	out := make([]byte, 0, len(b)+32)
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		switch {
		case r < 0x80:
			out = append(out, byte(r))
		case r > 0xFFFF:
			r -= 0x10000
			out = fmt.Appendf(out, `\u%04x\u%04x`, 0xD800+(r>>10), 0xDC00+(r&0x3FF))
		default:
			// json.Marshal writes valid UTF-8: an invalid byte became
			// U+FFFD, which is escaped like any other character.
			out = fmt.Appendf(out, `\u%04x`, r)
		}
		b = b[size:]
	}
	return out
}
