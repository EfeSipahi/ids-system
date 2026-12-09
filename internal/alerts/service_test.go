package alerts

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/EfeSipahi/ids-system/internal/record"
)

// records writes record files by hand, as ids-live would.
type records struct {
	t    *testing.T
	dir  string
	tmpl map[string]any
}

func newRecords(t *testing.T) *records {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "records")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("testdata/alert-record.json")
	if err != nil {
		t.Fatal(err)
	}
	var tmpl map[string]any
	if err := json.Unmarshal(b, &tmpl); err != nil {
		t.Fatal(err)
	}
	return &records{t: t, dir: dir, tmpl: tmpl}
}

func (r *records) write(v any) {
	r.t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		r.t.Fatal(err)
	}
	f, err := os.OpenFile(filepath.Join(r.dir, record.CurrentFile), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		r.t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Write(append(b, '\n')); err != nil {
		r.t.Fatal(err)
	}
}

// start writes a run's start record; kind "" is a run of files.
func (r *records) start(run, kind string, at time.Time) {
	st := map[string]any{"type": "start", "schema": 1, "run": run, "time": at.UTC(), "engine": map[string]any{}, "rules": []any{}}
	if kind != "" {
		st["input"] = map[string]any{"kind": kind}
	}
	r.write(st)
}

// request writes a request record of the run, an alert or not.
func (r *records) request(run, id string, at time.Time, alert bool) {
	rec := map[string]any{}
	for k, v := range r.tmpl {
		rec[k] = v
	}
	rec["id"], rec["run"], rec["time"], rec["alert"] = id, run, at.UTC(), alert
	r.write(rec)
}

// rotate renames the current file as the writer does.
func (r *records) rotate(at time.Time) {
	r.t.Helper()
	name := "records-" + at.UTC().Format("20060102T150405.000000000Z") + ".jsonl"
	if err := os.Rename(filepath.Join(r.dir, record.CurrentFile), filepath.Join(r.dir, name)); err != nil {
		r.t.Fatal(err)
	}
}

// receiver is a webhook receiver that keeps every event.
type receiver2 struct {
	srv    *httptest.Server
	mu     sync.Mutex
	events []Event
	ids    []string // the webhook-id headers
	status atomic.Int32
	// ignore leaves out the events whose short text starts so.
	ignore string
}

func newReceiver(t *testing.T) *receiver2 {
	r := &receiver2{}
	r.status.Store(200)
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var b bytes.Buffer
		b.ReadFrom(req.Body)
		s := int(r.status.Load())
		if s == 200 {
			var ev Event
			if err := json.Unmarshal(b.Bytes(), &ev); err != nil {
				t.Errorf("a body that is not an event: %v", err)
			}
			r.mu.Lock()
			r.events = append(r.events, ev)
			r.ids = append(r.ids, req.Header.Get("webhook-id"))
			r.mu.Unlock()
		}
		w.WriteHeader(s)
	}))
	t.Cleanup(r.srv.Close)
	return r
}

// got returns the events so far, by a short text each: an alert's id, a
// summary's count, a health event's check and state.
func (r *receiver2) got() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, ev := range r.events {
		if s := short(ev); r.ignore == "" || !strings.HasPrefix(s, r.ignore) {
			out = append(out, s)
		}
	}
	return out
}

func short(ev Event) string {
	switch ev.Type {
	case TypeAlert:
		return ev.ID
	case TypeSummary:
		return fmt.Sprintf("summary %d", ev.Alerts)
	case TypeHealth:
		s := "health " + ev.Check
		if ev.State != "" {
			s += " " + ev.State
		}
		if ev.Destination != "" {
			s += " " + ev.Destination
		}
		if ev.NotSent > 0 {
			s += fmt.Sprintf(" %d", ev.NotSent)
		}
		return s
	}
	return ev.Type
}

// waitFor waits until the receiver has n events, and returns them.
func (r *receiver2) waitFor(t *testing.T, n int) []string {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if got := r.got(); len(got) >= n {
			return got
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("waited for %d events, got %q", n, r.got())
	return nil
}

// settle waits a little and checks nothing more came.
func (r *receiver2) settle(t *testing.T, want []string) {
	t.Helper()
	time.Sleep(150 * time.Millisecond)
	if got := r.got(); !slices.Equal(got, want) {
		t.Fatalf("events:\n got %q\nwant %q", got, want)
	}
}

// setup writes a machine file whose destinations are the receivers, by
// name, and its secrets file. extra is added to each destination.
type setup struct {
	machine, secrets, state string
	rec                     *records
	log                     *safeLog
	// now is the service's clock; time.Now when nil.
	now func() time.Time
}

type safeLog struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *safeLog) Printf(format string, a ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintf(&l.b, format+"\n", a...)
}

func (l *safeLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func newSetup(t *testing.T, rec *records, dests map[string]*receiver2, extra map[string]map[string]any) *setup {
	t.Helper()
	dir := t.TempDir()
	s := &setup{machine: filepath.Join(dir, "ids.machine.json"), secrets: filepath.Join(dir, "alerts-secrets.json"), state: filepath.Join(dir, "state"), rec: rec, log: &safeLog{}}
	if err := os.Mkdir(s.state, 0o750); err != nil {
		t.Fatal(err)
	}
	s.write(t, dests, extra)
	return s
}

func (s *setup) write(t *testing.T, dests map[string]*receiver2, extra map[string]map[string]any) {
	t.Helper()
	var list []map[string]any
	secrets := map[string]any{}
	for _, name := range slices.Sorted(mapKeys(dests)) {
		d := map[string]any{"name": name, "kind": "webhook", "shown_as": "http://127.0.0.1/…"}
		for k, v := range extra[name] {
			d[k] = v
		}
		list = append(list, d)
		secrets[name] = map[string]any{"url": dests[name].srv.URL + "/hook/SECRET-PATH", "signing_secrets": []string{NewSigningSecret()}}
	}
	machine := map[string]any{"format": 1, "policy": "ids.json", "records": map[string]any{"dir": s.rec.dir},
		"alerts": map[string]any{"hostname": "ids-test", "dashboard_url": "https://ids.example.org:8443", "secrets": s.secrets, "destinations": list}}
	for path, v := range map[string]any{s.machine: machine, s.secrets: map[string]any{"schema": 1, "destinations": secrets}} {
		b, _ := json.MarshalIndent(v, "", "  ")
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func mapKeys[V any](m map[string]V) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// running is a service at work.
type running struct {
	cancel context.CancelFunc
	done   chan error
}

func (s *setup) start(t *testing.T) *running {
	t.Helper()
	svc, err := NewService(Options{Machine: s.machine, StateDir: s.state, Log: s.log.Printf, Now: s.now,
		Poll: 10 * time.Millisecond, Watch: 30 * time.Millisecond, Failing: 300 * time.Millisecond, Settings: 50 * time.Millisecond, MaxBackoff: 40 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &running{cancel: cancel, done: make(chan error, 1)}
	go func() { r.done <- svc.Run(ctx) }()
	// Running once the state file is written: the places are taken.
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(s.state, StateFile)); err == nil {
			break
		}
		select {
		case err := <-r.done:
			t.Fatalf("the service stopped: %v\n%s", err, s.log)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("no state file\n%s", s.log)
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Cleanup(func() { r.cancel(); <-r.done })
	return r
}

func (r *running) stop(t *testing.T, s *setup) {
	t.Helper()
	r.cancel()
	if err := <-r.done; err != nil {
		t.Fatalf("stop: %v\n%s", err, s.log)
	}
	r.done <- nil // for the cleanup
}

// TestServiceDelivery: only the alerts of live runs are sent, in order,
// from the end of the files at the first start; after a stop, what was
// written meanwhile is sent and nothing twice, also across a rotation, a
// rewrite (W19) and deleted files.
func TestServiceDelivery(t *testing.T) {
	rec := newRecords(t)
	hook := newReceiver(t)
	// The records are 40 minutes old: at a start, ids-live looks silent.
	hook.ignore = "health ids_silent"
	s := newSetup(t, rec, map[string]*receiver2{"hook": hook}, nil)
	base := time.Now().Add(-40 * time.Minute).Truncate(time.Minute)
	at := func(m int) time.Time { return base.Add(time.Duration(m) * time.Minute) }

	rec.start("live1", record.InputLive, at(0))
	rec.request("live1", "a00", at(0), true) // before the first start: no history
	r := s.start(t)
	rec.request("live1", "a01", at(1), true)
	rec.request("live1", "n01", at(1), false)
	rec.start("files1", "", at(1))
	rec.request("files1", "f01", at(1), true) // a run of files: not sent
	rec.start("replay1", record.InputReplay, at(1))
	rec.request("replay1", "p01", at(1), true) // a replay: not sent
	rec.request("live1", "a02", at(2), true)   // the live run's records go on
	hook.waitFor(t, 2)
	hook.settle(t, []string{"a01", "a02"})
	hook.mu.Lock()
	if !slices.Equal(hook.ids, []string{"a01", "a02"}) {
		t.Errorf("webhook-id %q: an alert's is its record's id", hook.ids)
	}
	hook.mu.Unlock()

	// Stopped: what is written meanwhile is sent at the next start.
	r.stop(t, s)
	rec.request("live1", "a03", at(3), true)
	rec.request("live1", "a04", at(4), true)
	r = s.start(t)
	hook.waitFor(t, 4)
	hook.settle(t, []string{"a01", "a02", "a03", "a04"})

	// A rotation while stopped: the old file is found under its new name.
	r.stop(t, s)
	rec.request("live1", "a05", at(5), true)
	rec.rotate(at(5))
	rec.start("live1", record.InputLive, at(0))
	rec.request("live1", "a06", at(6), true)
	r = s.start(t)
	hook.waitFor(t, 6)
	hook.settle(t, []string{"a01", "a02", "a03", "a04", "a05", "a06"})

	// The dashboard deletes records (W19): the files are written again
	// with new identities. Nothing is sent twice; what comes after is.
	rec.start("files2", "", at(6))
	rec.request("files2", "f06", at(6), true)
	time.Sleep(50 * time.Millisecond) // the place moves past them
	r.stop(t, s)
	if n, err := record.Rewrite(rec.dir, func(l record.Line) bool { return l.Run == "files1" || l.Run == "files2" }); err != nil || n == 0 {
		t.Fatalf("rewrite: %d, %v", n, err)
	}
	rec.request("live1", "a07", at(7), true)
	r = s.start(t)
	hook.waitFor(t, 7)
	hook.settle(t, []string{"a01", "a02", "a03", "a04", "a05", "a06", "a07"})
	if !strings.Contains(s.log.String(), "its place in the records is gone") {
		t.Errorf("the log doesn't say the place was lost:\n%s", s.log)
	}

	// Files deleted while stopped: the span lost is told.
	r.stop(t, s)
	files, _ := filepath.Glob(filepath.Join(rec.dir, "records*.jsonl"))
	for _, f := range files {
		os.Remove(f)
	}
	rec.start("live2", record.InputLive, at(20))
	rec.request("live2", "b20", at(20), true)
	r = s.start(t)
	got := hook.waitFor(t, 9)
	hook.settle(t, append([]string{"a01", "a02", "a03", "a04", "a05", "a06", "a07"}, "health not_sent hook", "b20"))
	hook.mu.Lock()
	var lost Event
	for _, ev := range hook.events {
		if ev.Check == CheckNotSent {
			lost = ev
		}
	}
	hook.mu.Unlock()
	if lost.From == nil || !lost.From.Equal(at(7)) || lost.To == nil || !lost.To.Equal(at(20)) || !strings.Contains(lost.Message, "deleted") || lost.Link != "https://ids.example.org:8443/settings" {
		t.Errorf("the lost span: %+v (%q)", lost, got)
	}
	r.stop(t, s)

	st, err := ReadState(s.state)
	if err != nil {
		t.Fatal(err)
	}
	d := st.Destinations["hook"]
	hook.mu.Lock()
	all := len(hook.events)
	hook.mu.Unlock()
	if d == nil || d.Place == nil || d.Place.LastID != "b20" || d.Sent != all || d.Waiting != 0 || d.LastError != "" || !strings.Contains(d.Shown, "webhook to http://127.0.0.1/…") {
		t.Errorf("state: %+v %+v", d, d.Place)
	}
	if strings.Contains(s.log.String(), "SECRET-PATH") {
		t.Error("the log has the webhook's secret path")
	}
	b, _ := os.ReadFile(filepath.Join(s.state, StateFile))
	if bytes.Contains(b, []byte("SECRET-PATH")) || bytes.Contains(b, []byte("whsec_")) {
		t.Error("the state file has a secret")
	}
}

// TestServiceAgeAndRecovery: alerts past the age limit are told as one
// not_sent event; a reader whose place is gone passes over what is more
// than a minute older than the last alert handled.
func TestServiceAgeAndRecovery(t *testing.T) {
	rec := newRecords(t)
	hook := newReceiver(t)
	s := newSetup(t, rec, map[string]*receiver2{"hook": hook}, nil)
	now := time.Now()
	rec.start("live1", record.InputLive, now.Add(-3*time.Hour))
	s.start(t)
	rec.request("live1", "old1", now.Add(-2*time.Hour), true)
	rec.request("live1", "old2", now.Add(-2*time.Hour+time.Minute), true)
	rec.request("live1", "new1", now, true)
	hook.waitFor(t, 2)
	hook.settle(t, []string{"health not_sent hook 2", "new1"})

	// The way back, alone: no ids, the last alert at now.
	place := &Place{Key: record.FileKey{Dev: 1, Ino: 1}, LastTime: now}
	r, found, err := openReader(rec.dir, place, nil, nil)
	if err != nil || found {
		t.Fatalf("openReader: %v, found %v", err, found)
	}
	rec.request("live1", "late", now.Add(-30*time.Second), true) // within the margin
	rec.request("live1", "next", now.Add(2*time.Minute), true)
	rec.request("live1", "older", now.Add(-5*time.Minute), true) // after the recovery
	items, _, err := r.next(10)
	var ids []string
	for _, it := range items {
		ids = append(ids, it.rec.ID)
	}
	if err != nil || !slices.Equal(ids, []string{"new1", "late", "next", "older"}) {
		t.Errorf("recovered %q, %v", ids, err)
	}
}

// TestServiceFailing: a destination that fails keeps its place and is
// tried again; after Failing, the others are told, and told again when it
// works; the alerts reach it in order.
func TestServiceFailing(t *testing.T) {
	rec := newRecords(t)
	a, b := newReceiver(t), newReceiver(t)
	a.status.Store(503)
	s := newSetup(t, rec, map[string]*receiver2{"a": a, "b": b}, nil)
	now := time.Now()
	rec.start("live1", record.InputLive, now)
	s.start(t)
	rec.request("live1", "x1", now, true)
	rec.request("live1", "x2", now, true)
	b.waitFor(t, 3)
	time.Sleep(100 * time.Millisecond)
	a.status.Store(200)
	got := b.waitFor(t, 4)
	if want := []string{"x1", "x2", "health destination_failing began a", "health destination_failing ended a"}; !slices.Equal(got, want) {
		t.Errorf("b got %q, want %q", got, want)
	}
	a.settle(t, []string{"x1", "x2"})
	b.mu.Lock()
	if m := b.events[3].Message; !strings.Contains(m, "works again") {
		t.Errorf("ended: %q", m)
	}
	b.mu.Unlock()
}

// TestServiceLimit: past per_minute, the rest of a minute becomes one
// summary; an alert of that minute coming later is over the limit too.
func TestServiceLimit(t *testing.T) {
	rec := newRecords(t)
	hook := newReceiver(t)
	s := newSetup(t, rec, map[string]*receiver2{"hook": hook}, map[string]map[string]any{"hook": {"per_minute": 2}})
	m := time.Now().Add(-10 * time.Minute).Truncate(time.Minute)
	rec.start("live1", record.InputLive, m)
	s.start(t)
	for i := range 5 {
		rec.request("live1", fmt.Sprintf("l%d", i), m.Add(time.Duration(i)*time.Second), true)
	}
	hook.waitFor(t, 3)
	hook.settle(t, []string{"l0", "l1", "summary 3"})
	rec.request("live1", "l5", m.Add(30*time.Second), true)
	hook.waitFor(t, 4)
	hook.settle(t, []string{"l0", "l1", "summary 3", "summary 1"})
}

// TestServiceLimitRestart: the minute a limit is counting is kept with the
// place, so a stop doesn't lose the alerts past the limit that were moved
// past, and the minute doesn't get its limit twice after a start.
func TestServiceLimitRestart(t *testing.T) {
	rec := newRecords(t)
	hook := newReceiver(t)
	s := newSetup(t, rec, map[string]*receiver2{"hook": hook}, map[string]map[string]any{"hook": {"per_minute": 2}})
	m := time.Now().Add(-10 * time.Minute).Truncate(time.Minute)
	var clock atomic.Int64
	clock.Store(m.Add(30 * time.Second).UnixNano())
	s.now = func() time.Time { return time.Unix(0, clock.Load()) }
	rec.start("live1", record.InputLive, m)
	r := s.start(t)
	for i := range 5 {
		rec.request("live1", fmt.Sprintf("l%d", i), m.Add(time.Duration(i)*time.Second), true)
	}
	hook.waitFor(t, 2)
	// The minute is still open: the three over the limit wait for its end.
	waitState(t, s, func(st *State) bool { d := st.Destinations["hook"]; return d.Place != nil && d.Place.LastID == "l4" })
	r.stop(t, s)
	st, err := ReadState(s.state)
	if err != nil {
		t.Fatal(err)
	}
	if l := st.Destinations["hook"].Limit; l == nil || l.Sent != 2 || l.Over != 3 || !l.Minute.Equal(m) {
		t.Fatalf("the limit kept: %+v", l)
	}
	s.start(t)
	rec.request("live1", "l5", m.Add(40*time.Second), true)
	time.Sleep(150 * time.Millisecond)
	clock.Store(m.Add(61 * time.Second).UnixNano())
	hook.waitFor(t, 3)
	hook.settle(t, []string{"l0", "l1", "summary 4"})
	hook.mu.Lock()
	defer hook.mu.Unlock()
	if sum := hook.events[2]; len(sum.TopRules) == 0 || len(sum.TopClients) == 0 || sum.TopClients[0].Alerts != 4 {
		t.Errorf("the summary's counts: %+v %+v", sum.TopClients, sum.TopRules)
	}
}

// waitState waits until the state file satisfies ok.
func waitState(t *testing.T, s *setup, ok func(*State) bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if st, err := ReadState(s.state); err == nil && st.Destinations["hook"] != nil && ok(st) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("the state file did not get there\n%s", s.log)
}

// TestServiceSettings: a change that doesn't load is told once and the
// old settings stay; when it loads again, that is told; a filter narrows
// what a destination gets; a destination without its secret waits.
func TestServiceSettings(t *testing.T) {
	rec := newRecords(t)
	hook, narrow := newReceiver(t), newReceiver(t)
	dests := map[string]*receiver2{"hook": hook, "narrow": narrow}
	extra := map[string]map[string]any{"narrow": {"only": map[string]any{"types": []string{"alert"}, "score_from": 1000}}}
	s := newSetup(t, rec, dests, extra)
	now := time.Now()
	rec.start("live1", record.InputLive, now)
	s.start(t)

	good, _ := os.ReadFile(s.machine)
	os.WriteFile(s.machine, []byte(`{"records": {"dir": "x"}, "alerts": {"destinations": [{"name": "bad name"}]}}`), 0o600)
	hook.waitFor(t, 1)
	rec.request("live1", "k1", now, true) // still sent, by the old settings
	hook.waitFor(t, 2)
	os.WriteFile(s.machine, good, 0o600)
	hook.waitFor(t, 3)
	hook.settle(t, []string{"health config began", "k1", "health config ended"})
	narrow.settle(t, nil) // its filter: alerts from a score of 1000

	// A secret removed: that destination waits, the other goes on.
	os.WriteFile(s.secrets, []byte(`{"schema": 1, "destinations": {}}`), 0o600)
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(s.log.String(), "destination hook waits: destination hook: secret not set: its address") {
		if time.Now().After(deadline) {
			t.Fatalf("no wait for the secret:\n%s", s.log)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if strings.Contains(s.log.String(), "SECRET-PATH") {
		t.Error("the log has the webhook's secret path")
	}
}

// TestServiceSyslog: syslog over TCP, with a sequenceId per destination.
func TestServiceSyslog(t *testing.T) {
	rec := newRecords(t)
	tcp := listenStream(t, nil)
	dir := t.TempDir()
	machine := filepath.Join(dir, "m.json")
	os.WriteFile(machine, []byte(`{"records": {"dir": "`+rec.dir+`"}, "alerts": {"hostname": "ids-test", "secrets": "none.json",
		"destinations": [{"name": "siem", "kind": "syslog", "address": "`+tcp.addr+`", "transport": "tcp", "format": "cef"}]}}`), 0o600)
	s := &setup{machine: machine, state: dir, rec: rec, log: &safeLog{}}
	now := time.Now()
	rec.start("live1", record.InputLive, now)
	s.start(t)
	rec.request("live1", "s1", now, true)
	rec.request("live1", "s2", now, true)
	for i, id := range []string{"s1", "s2"} {
		msg := tcp.next(t)
		if !strings.Contains(msg, fmt.Sprintf(`[meta sequenceId="%d"]`, i+1)) || !strings.Contains(msg, "externalId="+id) || !strings.HasPrefix(msg, "<132>1 ") {
			t.Errorf("message %d: %s", i+1, msg)
		}
	}
}
