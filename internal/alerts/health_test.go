package alerts

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/EfeSipahi/ids-system/internal/record"
)

// clock is a time that the test moves.
type clock struct{ t time.Time }

func (c *clock) now() time.Time      { return c.t }
func (c *clock) add(d time.Duration) { c.t = c.t.Add(d) }
func newClock() *clock               { return &clock{time.Date(2026, 12, 8, 14, 0, 0, 0, time.UTC)} }
func counts(copiers int, from time.Time) []byte {
	return fmt.Appendf(nil, `{"type":"counts","schema":1,"run":"r","from":%q,"to":%q,"analysed":0,"recorded":0,"alerts":0,"incomplete":0,"copiers":%d}`,
		from.Format(time.RFC3339), from.Add(time.Minute).Format(time.RFC3339), copiers)
}

// told returns the events as "check state" lines.
func told(evs []Event) string {
	var s []string
	for _, ev := range evs {
		s = append(s, strings.TrimSpace(ev.Check+" "+ev.State))
	}
	return strings.Join(s, ", ")
}

// TestHealthSilent: quiet until a live record was seen; told after two
// minutes without one, once; reminded after four hours; over at the next
// record.
func TestHealthSilent(t *testing.T) {
	c := newClock()
	h := NewHealth(testSource, nil)
	h.Now = c.now
	c.add(time.Hour)
	h.Tick()
	if evs := h.Events(); len(evs) != 0 {
		t.Fatalf("before any live record: %s", told(evs))
	}
	h.Live(counts(1, c.t), record.TypeCounts)
	c.add(SilentAfter)
	h.Tick()
	if evs := h.Events(); len(evs) != 0 {
		t.Fatalf("at exactly two minutes: %s", told(evs))
	}
	c.add(time.Second)
	h.Tick()
	h.Tick()
	evs := h.Events()
	if told(evs) != "ids_silent began" || !strings.Contains(evs[0].Message, "2 minutes") || evs[0].Link != "https://ids.example.org:8443/engine" {
		t.Fatalf("after two minutes: %s %+v", told(evs), evs)
	}
	c.add(RemindEvery)
	h.Tick()
	if got := told(h.Events()); got != "ids_silent continues" {
		t.Fatalf("after four hours: %s", got)
	}
	h.Live([]byte(`{"type":"request"}`), record.TypeRequest)
	if got := told(h.Events()); got != "ids_silent ended" {
		t.Fatalf("at the next record: %s", got)
	}
}

// TestHealthRestart: a problem open in the state file is not told again,
// and SeenLive counts the silence from the newest record.
func TestHealthRestart(t *testing.T) {
	c := newClock()
	open := []Problem{{Check: CheckSilent, Since: c.t.Add(-10 * time.Minute), Told: c.t.Add(-8 * time.Minute), Message: "m"}}
	h := NewHealth(testSource, open)
	h.Now = c.now
	h.SeenLive(10 * time.Minute)
	h.Tick()
	if evs := h.Events(); len(evs) != 0 {
		t.Fatalf("an open problem told again: %s", told(evs))
	}
	if got := h.Open(); len(got) != 1 || got[0].Check != CheckSilent {
		t.Fatalf("open %+v", got)
	}

	h2 := NewHealth(testSource, nil)
	h2.Now = c.now
	h2.SeenLive(3 * time.Minute)
	h2.Tick()
	if got := told(h2.Events()); got != "ids_silent began" {
		t.Fatalf("started three minutes after the newest record: %s", got)
	}
}

// TestHealthNoCopier: two counts in a row without a copier; over with one.
func TestHealthNoCopier(t *testing.T) {
	c := newClock()
	h := NewHealth(testSource, nil)
	h.Now = c.now
	first := c.t
	h.Live(counts(0, first), record.TypeCounts)
	if evs := h.Events(); len(evs) != 0 {
		t.Fatalf("after one: %s", told(evs))
	}
	h.Live(counts(0, first.Add(time.Minute)), record.TypeCounts)
	evs := h.Events()
	if told(evs) != "no_copier began" || !evs[0].Since.Equal(first) {
		t.Fatalf("after two: %s %+v", told(evs), evs)
	}
	h.Live(counts(0, first.Add(2*time.Minute)), record.TypeCounts)
	if evs := h.Events(); len(evs) != 0 {
		t.Fatalf("told twice: %s", told(evs))
	}
	h.Live(counts(2, first.Add(3*time.Minute)), record.TypeCounts)
	if got := told(h.Events()); got != "no_copier ended" {
		t.Fatalf("with copiers: %s", got)
	}
}

// TestHealthGaps: the gaps of a minute become one event, missed added up
// per reason.
func TestHealthGaps(t *testing.T) {
	c := newClock()
	h := NewHealth(testSource, nil)
	h.Now = c.now
	gap := func(n int, reason string, at time.Time) []byte {
		return fmt.Appendf(nil, `{"type":"gap","schema":1,"run":"r","from":%q,"to":%q,"missed":%d,"reason":%q,"source":"ids"}`,
			at.Format(time.RFC3339), at.Add(time.Second).Format(time.RFC3339), n, reason)
	}
	h.Live(gap(5, "queue full", c.t), record.TypeGap)
	c.add(20 * time.Second)
	h.Live(gap(7, "queue full", c.t), record.TypeGap)
	h.Live(gap(1, "not connected", c.t), record.TypeGap)
	h.Tick()
	if evs := h.Events(); len(evs) != 0 {
		t.Fatalf("within the minute: %s", told(evs))
	}
	c.add(40 * time.Second)
	h.Tick()
	evs := h.Events()
	if len(evs) != 1 || evs[0].Check != CheckGap || evs[0].State != "" || evs[0].Missed["queue full"] != 12 || evs[0].Missed["not connected"] != 1 {
		t.Fatalf("gaps: %+v", evs)
	}
	if want := "13 requests were not analysed (1 not connected, 12 queue full)."; evs[0].Message != want {
		t.Errorf("message %q, want %q", evs[0].Message, want)
	}
}

// TestHealthSender: the sender's own problems, each told once, with the
// Settings page's link.
func TestHealthSender(t *testing.T) {
	c := newClock()
	h := NewHealth(testSource, nil)
	h.Now = c.now
	h.Begin(CheckDestinationFailing, "siem", c.t.Add(-5*time.Minute), "Sending to siem has failed for 5 minutes.")
	h.Begin(CheckDestinationFailing, "siem", c.t, "again")
	h.Begin(CheckDestinationFailing, "chat", c.t, "chat too")
	h.End(CheckDestinationFailing, "siem", "Sending to siem works again.")
	h.End(CheckConfig, "", "never began")
	evs := h.Events()
	if got := told(evs); got != "destination_failing began, destination_failing began, destination_failing ended" {
		t.Fatalf("got %s", got)
	}
	if evs[0].Destination != "siem" || evs[1].Destination != "chat" || evs[0].Link != "https://ids.example.org:8443/settings" {
		t.Errorf("events %+v", evs)
	}
	ns := h.NotSent("chat", 4, c.t.Add(-2*time.Hour), c.t.Add(-time.Hour), "older than the age limit of 60 minutes")
	if ns.NotSent != 4 || ns.Check != CheckNotSent || ns.Message != "4 events for chat were not sent: older than the age limit of 60 minutes." {
		t.Errorf("not sent %+v", ns)
	}
}
