package alerts

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/EfeSipahi/ids-system/internal/record"
)

// The health checks (section 8 of the plan).
const (
	// CheckSilent: ids-live has written nothing for a while.
	CheckSilent = "ids_silent"
	// CheckNoCopier: no proxy sends copies to ids-live.
	CheckNoCopier = "no_copier"
	// CheckGap: copies were dropped, as gap records say.
	CheckGap = "gap"
	// CheckNotSent: events that were lost: past the age limit, refused by
	// a destination, or in files deleted before they were sent.
	CheckNotSent = "not_sent"
	// CheckDestinationFailing: every try to send to a destination has
	// failed for a while; told to the other destinations.
	CheckDestinationFailing = "destination_failing"
	// CheckConfig: the settings changed and don't load.
	CheckConfig = "config"
)

// The states of a problem. A single event, such as a gap, has none.
const (
	StateBegan     = "began"
	StateContinues = "continues"
	StateEnded     = "ended"
)

// The times of section 8 and AO16.
const (
	// SilentAfter is how long ids-live may write nothing: it writes a
	// counts record every minute, so two minutes means one missed, the
	// dashboard's rule since 18 November 2026.
	SilentAfter = 2 * time.Minute
	// NoCopierCounts is how many counts records in a row must have no
	// copier.
	NoCopierCounts = 2
	// GapWindow gathers the gap records of a minute into one event.
	GapWindow = time.Minute
	// RemindEvery repeats a problem that lasts (AO16).
	RemindEvery = 4 * time.Hour
)

// Problem is a health problem that began and has not ended yet. The open
// problems are kept in the state file, so that a restart doesn't tell them
// again.
type Problem struct {
	Check       string    `json:"check"`
	Destination string    `json:"destination,omitempty"`
	Since       time.Time `json:"since"`
	// Told is when the problem was last told: when it began, or its last
	// reminder.
	Told    time.Time `json:"told"`
	Message string    `json:"message"`
}

func (p Problem) key() string { return p.Check + "\x00" + p.Destination }

// Health watches the live input's records and the sender's own problems,
// and makes the health events. It is not safe for use by several
// goroutines at once.
type Health struct {
	src Source
	// Now gives the time. Its monotonic reading measures the silence, so
	// a change of the clock doesn't make ids-live look silent.
	Now func() time.Time

	seenLive   bool
	lastLive   time.Time
	noCopiers  int
	firstEmpty time.Time // the start of the first counts with no copier
	open       map[string]*Problem

	gapStart time.Time // when the first gap of the window was read
	gapFrom  time.Time
	gapTo    time.Time
	missed   map[string]int

	out []Event
}

// NewHealth returns a watcher with the open problems of the state file.
func NewHealth(src Source, open []Problem) *Health {
	h := &Health{src: src, Now: time.Now, open: map[string]*Problem{}}
	for _, p := range open {
		h.open[p.key()] = &p
	}
	return h
}

// SeenLive tells that the files hold a live run whose newest record is age
// old, when ids-alerts starts: silence is then counted from that record.
func (h *Health) SeenLive(age time.Duration) {
	h.seenLive = true
	h.lastLive = h.Now().Add(-age)
}

// Live takes one record of a live run, as it is read.
func (h *Health) Live(line []byte, typ string) {
	h.seenLive = true
	h.lastLive = h.Now()
	h.end(CheckSilent, "", "ids-live writes records again.")
	switch typ {
	case record.TypeCounts:
		var c record.Counts
		if json.Unmarshal(line, &c) != nil || c.Copiers == nil {
			return
		}
		if *c.Copiers > 0 {
			h.noCopiers = 0
			h.end(CheckNoCopier, "", "A proxy sends copies to ids-live again.")
			return
		}
		if h.noCopiers == 0 {
			h.firstEmpty = c.From
		}
		h.noCopiers++
		if h.noCopiers >= NoCopierCounts {
			h.begin(CheckNoCopier, "", h.firstEmpty, fmt.Sprintf("No proxy has sent copies to ids-live since %s: the IDS sees no traffic.", h.firstEmpty.UTC().Format(time.RFC3339)))
		}
	case record.TypeGap:
		var g record.Gap
		if json.Unmarshal(line, &g) != nil || g.Missed < 1 {
			return
		}
		if h.missed == nil {
			h.missed = map[string]int{}
			h.gapStart = h.Now()
			h.gapFrom, h.gapTo = g.From, g.To
		}
		h.missed[g.Reason] += int(g.Missed)
		if g.From.Before(h.gapFrom) {
			h.gapFrom = g.From
		}
		if g.To.After(h.gapTo) {
			h.gapTo = g.To
		}
	}
}

// Tick checks what time alone can show: ids-live silent, the gaps of a
// minute, the reminders. It is called every second.
func (h *Health) Tick() {
	now := h.Now()
	if h.seenLive && now.Sub(h.lastLive) > SilentAfter {
		h.begin(CheckSilent, "", h.lastLive, fmt.Sprintf("ids-live has written nothing for %s: the IDS is not analysing traffic.", roundMinutes(now.Sub(h.lastLive))))
	}
	if h.missed != nil && now.Sub(h.gapStart) >= GapWindow {
		h.flushGaps()
	}
	for _, k := range slices.Sorted(maps.Keys(h.open)) {
		p := h.open[k]
		if now.Sub(p.Told) >= RemindEvery {
			p.Told = now
			h.emit(p, StateContinues, p.Message)
		}
	}
}

// flushGaps makes one event of the gaps of a window.
func (h *Health) flushGaps() {
	total := 0
	var parts []string
	for _, reason := range slices.Sorted(maps.Keys(h.missed)) {
		total += h.missed[reason]
		parts = append(parts, fmt.Sprintf("%d %s", h.missed[reason], reason))
	}
	from, to := h.gapFrom.UTC(), h.gapTo.UTC()
	ev := h.event(CheckGap, "", fmt.Sprintf("%d requests were not analysed (%s).", total, strings.Join(parts, ", ")))
	ev.From, ev.To, ev.Missed = &from, &to, h.missed
	h.out = append(h.out, ev)
	h.missed = nil
}

// Begin tells a problem of the sender itself: a destination failing, the
// settings not loading. It is told once, until End.
func (h *Health) Begin(check, destination string, since time.Time, message string) {
	h.begin(check, destination, since, message)
}

// End tells that a problem of the sender is over.
func (h *Health) End(check, destination, message string) {
	h.end(check, destination, message)
}

// Once tells a single event, such as events not sent.
func (h *Health) Once(ev Event) {
	h.out = append(h.out, ev)
}

// NotSent returns the event that tells events were lost.
func (h *Health) NotSent(destination string, n int, from, to time.Time, why string) Event {
	ev := h.event(CheckNotSent, destination, fmt.Sprintf("%d events for %s were not sent: %s.", n, destination, why))
	f, t := from.UTC(), to.UTC()
	ev.NotSent, ev.From, ev.To = n, &f, &t
	return ev
}

// Events returns the events made since the last call.
func (h *Health) Events() []Event {
	out := h.out
	h.out = nil
	return out
}

// Open returns the open problems, for the state file.
func (h *Health) Open() []Problem {
	var open []Problem
	for _, k := range slices.Sorted(maps.Keys(h.open)) {
		open = append(open, *h.open[k])
	}
	return open
}

func (h *Health) begin(check, destination string, since time.Time, message string) {
	p := Problem{Check: check, Destination: destination}
	if _, ok := h.open[p.key()]; ok {
		return
	}
	p.Since, p.Told, p.Message = since.UTC(), h.Now(), message
	h.open[p.key()] = &p
	h.emit(&p, StateBegan, message)
}

func (h *Health) end(check, destination, message string) {
	k := Problem{Check: check, Destination: destination}.key()
	p, ok := h.open[k]
	if !ok {
		return
	}
	delete(h.open, k)
	h.emit(p, StateEnded, message)
}

func (h *Health) emit(p *Problem, state, message string) {
	ev := h.event(p.Check, p.Destination, message)
	since := p.Since
	ev.State, ev.Since = state, &since
	h.out = append(h.out, ev)
}

// event returns a health event with its link: the Engine page for the
// IDS's own health, the Settings page for the sender's.
func (h *Health) event(check, destination, message string) Event {
	page := "/engine"
	if check == CheckNotSent || check == CheckDestinationFailing || check == CheckConfig {
		page = "/settings"
	}
	return Event{
		Schema:      Schema,
		Type:        TypeHealth,
		ID:          NewID(),
		Time:        h.Now().UTC().Round(time.Microsecond),
		Host:        h.src.Host,
		Check:       check,
		Destination: destination,
		Message:     message,
		Link:        h.src.link(page),
	}
}

// roundMinutes writes a duration in whole minutes.
func roundMinutes(d time.Duration) string {
	m := int(d / time.Minute)
	if m == 1 {
		return "1 minute"
	}
	return fmt.Sprintf("%d minutes", m)
}
