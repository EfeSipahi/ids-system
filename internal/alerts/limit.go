package alerts

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"time"
)

// Limiter keeps a destination within its alerts a minute (AO8, B). The
// minutes are those of the alerts' own times, so a destination that
// catches up after an outage keeps the same limit per minute of alerts.
// Alerts past the limit are counted, and the minute becomes one summary
// event. Health events are never limited; they don't pass through here.
type Limiter struct {
	// PerMinute is the limit; 0 means none.
	PerMinute int

	minute  time.Time // the minute being counted
	sent    int
	over    int
	clients map[string]int
	rules   map[int]int
}

// Allow tells whether an alert may be sent. An alert of a later minute
// first closes the minute before: its summary, if it has one, is returned
// to be sent before the alert.
func (l *Limiter) Allow(ev Event, src Source) (ok bool, summary *Event) {
	if l.PerMinute <= 0 {
		return true, nil
	}
	m := ev.Time.UTC().Truncate(time.Minute)
	if !m.Equal(l.minute) {
		if m.After(l.minute) {
			summary = l.close(src)
			l.minute, l.sent = m, 0
		}
		// An alert of an earlier minute (records slightly out of order) is
		// counted in the minute being counted.
	}
	if l.sent < l.PerMinute {
		l.sent++
		return true, summary
	}
	l.over++
	if l.clients == nil {
		l.clients, l.rules = map[string]int{}, map[int]int{}
	}
	if ip := clientIP(ev); ip != "" {
		l.clients[ip]++
	}
	for _, id := range ruleIDs(ev) {
		l.rules[id]++
	}
	return false, summary
}

// LimitState is the minute a Limiter is counting, as the state file keeps
// it with the destination's place: the alerts past the limit were moved
// past, and only the minute's summary tells them.
type LimitState struct {
	Minute time.Time `json:"minute"`
	Sent   int       `json:"sent"`
	Over   int       `json:"over,omitempty"`
	// The clients and rules of the alerts over the limit, at most
	// maxKept of each, those with the most alerts.
	Clients map[string]int `json:"clients,omitempty"`
	Rules   map[int]int    `json:"rules,omitempty"`
}

// maxKept bounds the clients and rules a LimitState keeps: a scan from
// many addresses would otherwise make the state file large, and it is
// written every second. The summary names the top three.
const maxKept = 50

// Save returns the minute being counted, or nil when there is none.
func (l *Limiter) Save() *LimitState {
	if l.PerMinute <= 0 || l.minute.IsZero() {
		return nil
	}
	s := &LimitState{Minute: l.minute, Sent: l.sent, Over: l.over}
	if len(l.clients) > 0 {
		s.Clients = map[string]int{}
		for _, c := range topClients(l.clients, maxKept) {
			s.Clients[c.IP] = c.Alerts
		}
	}
	if len(l.rules) > 0 {
		s.Rules = map[int]int{}
		for _, c := range topRules(l.rules, maxKept) {
			s.Rules[c.ID] = c.Alerts
		}
	}
	return s
}

// Restore goes on counting a minute that Save returned.
func (l *Limiter) Restore(s *LimitState) {
	if s == nil {
		return
	}
	l.minute, l.sent, l.over = s.Minute.UTC(), s.Sent, s.Over
	l.clients, l.rules = maps.Clone(s.Clients), maps.Clone(s.Rules)
}

// Due returns the summary of the minute being counted once now is past its
// end, so a summary doesn't wait for the next alert. A destination asks
// when it has read every alert there is; an alert of that minute that
// comes later is still over the limit, in a summary of its own.
func (l *Limiter) Due(now time.Time, src Source) *Event {
	if l.over == 0 || now.Before(l.minute.Add(time.Minute)) {
		return nil
	}
	return l.close(src)
}

// close returns the summary of the minute being counted, or nil when no
// alert was over the limit, and counts what is over afresh.
func (l *Limiter) close(src Source) *Event {
	defer func() { l.over, l.clients, l.rules = 0, nil, nil }()
	if l.over == 0 {
		return nil
	}
	from, to := l.minute, l.minute.Add(time.Minute)
	ev := Event{
		Schema:     Schema,
		Type:       TypeSummary,
		ID:         NewID(),
		Time:       to,
		Host:       src.Host,
		From:       &from,
		To:         &to,
		Alerts:     l.over,
		TopClients: topClients(l.clients, 3),
		TopRules:   topRules(l.rules, 3),
		Message:    fmt.Sprintf("%d more alerts in the minute from %s, past the limit of %d a minute.", l.over, from.Format("15:04"), l.PerMinute),
		Link:       src.link("/alerts?range=1h"),
	}
	return &ev
}

func clientIP(ev Event) string {
	switch {
	case ev.Client != nil:
		return ev.Client.IP
	case ev.Record != nil:
		return ev.Record.Client.IP
	}
	return ""
}

// ruleIDs returns the rules of an alert in either form.
func ruleIDs(ev Event) []int {
	var ids []int
	if ev.Record != nil {
		for _, r := range Rules(ev.Record) {
			ids = append(ids, r.ID)
		}
		return ids
	}
	for _, r := range ev.Rules {
		ids = append(ids, r.ID)
	}
	return ids
}

// topClients returns the n clients with the most alerts, ties by address.
func topClients(m map[string]int, n int) []Count {
	var out []Count
	for _, ip := range slices.Sorted(maps.Keys(m)) {
		out = append(out, Count{IP: ip, Alerts: m[ip]})
	}
	slices.SortStableFunc(out, func(a, b Count) int { return cmp.Compare(b.Alerts, a.Alerts) })
	return out[:min(n, len(out))]
}

// topRules returns the n rules with the most alerts, ties by number.
func topRules(m map[int]int, n int) []Count {
	var out []Count
	for _, id := range slices.Sorted(maps.Keys(m)) {
		out = append(out, Count{ID: id, Alerts: m[id]})
	}
	slices.SortStableFunc(out, func(a, b Count) int { return cmp.Compare(b.Alerts, a.Alerts) })
	return out[:min(n, len(out))]
}
