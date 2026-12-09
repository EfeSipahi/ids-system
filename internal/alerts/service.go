package alerts

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/EfeSipahi/ids-system/internal/record"
	"github.com/EfeSipahi/ids-system/internal/version"
)

// Options says where a Service finds its settings and keeps its state.
type Options struct {
	// Machine is the machine file; Secrets the secrets file, "" for the
	// one the machine file names; StateDir the folder of the state file.
	Machine  string
	Secrets  string
	StateDir string
	// Log writes a line to the journal.
	Log func(format string, a ...any)
	// Now gives the time; time.Now when nil.
	Now func() time.Time
	// Poll is how often the files are read (one second), Watch how often
	// the settings (three seconds, as ids-live, W13).
	Poll  time.Duration
	Watch time.Duration
	// Failing is how long a destination fails before the others are told
	// (five minutes); Settings how long a settings error waits before the
	// next try (five minutes); MaxBackoff the longest wait between tries
	// (five minutes). Tests shorten them.
	Failing    time.Duration
	Settings   time.Duration
	MaxBackoff time.Duration
}

func (o *Options) defaults() {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = func(string, ...any) {}
	}
	if o.Poll == 0 {
		o.Poll = time.Second
	}
	if o.Watch == 0 {
		o.Watch = 3 * time.Second
	}
	if o.Failing == 0 {
		o.Failing = 5 * time.Minute
	}
	if o.Settings == 0 {
		o.Settings = 5 * time.Minute
	}
	if o.MaxBackoff == 0 {
		o.MaxBackoff = 5 * time.Minute
	}
}

// batchSize is how many alerts a destination holds at once (choice 14).
// Seven destinations catching up at once held 21 MB of parsed alerts with
// 100 each; with 16, 13 MB (stage 9, note 6 of the plan).
const batchSize = 16

// Service is ids-alerts: it follows the record files and sends to each
// destination (section 2 of the plan).
type Service struct {
	opt Options

	// mu guards what follows, and the fields of each dest marked so.
	mu      sync.Mutex
	state   *State
	health  *Health
	src     Source
	records string
	dests   map[string]*dest
	// headAlerts counts the alerts of live runs the head has read, for
	// each destination's count of alerts waiting.
	headAlerts int

	// Only the goroutine of Run uses these.
	machineSum, secretsSum [32]byte
	loaded                 bool
	head                   *reader
	wg                     sync.WaitGroup
}

// NewService reads the state file; Run does the rest.
func NewService(opt Options) (*Service, error) {
	opt.defaults()
	st, err := ReadState(opt.StateDir)
	if err != nil {
		return nil, fmt.Errorf("the state file in %s: %w", opt.StateDir, err)
	}
	st.Schema = 1
	return &Service{opt: opt, state: st, dests: map[string]*dest{}}, nil
}

// settings is what one read of the files gave.
type settings struct {
	records string
	cfg     *Config
	secrets *Secrets
}

// load reads the machine file and the secrets file, and returns their
// checksums.
func (s *Service) load() (*settings, [32]byte, [32]byte, error) {
	var none [32]byte
	raw, err := os.ReadFile(s.opt.Machine)
	if err != nil {
		return nil, none, none, err
	}
	m, err := ReadMachine(s.opt.Machine, raw)
	if err != nil {
		return nil, none, none, err
	}
	if m.RecordsDir == "" {
		return nil, none, none, fmt.Errorf("%s has no records folder (records.dir)", s.opt.Machine)
	}
	cfg := m.Alerts
	if cfg == nil {
		cfg = &Config{}
	}
	path := s.opt.Secrets
	if path == "" {
		path = cfg.SecretsPath()
	}
	secRaw, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, none, none, err
	}
	sec, err := ParseSecrets(path, secRaw)
	if err != nil {
		return nil, none, none, err
	}
	return &settings{records: m.RecordsDir, cfg: cfg, secrets: sec}, sha256.Sum256(raw), sha256.Sum256(secRaw), nil
}

// Run sends until ctx ends, then writes the state file a last time.
func (s *Service) Run(ctx context.Context) error {
	if err := s.reload(true); err != nil {
		return err
	}
	if err := s.startHead(); err != nil {
		s.stopAll()
		return err
	}
	poll := time.NewTicker(s.opt.Poll)
	defer poll.Stop()
	watch := time.NewTicker(s.opt.Watch)
	defer watch.Stop()
	for {
		if err := s.writeState(); err != nil {
			s.opt.Log("the state file can't be written: %v", err)
		}
		select {
		case <-ctx.Done():
			s.stopAll()
			return s.writeState()
		case <-poll.C:
			s.pollHead()
		case <-watch.C:
			s.reload(false)
		}
	}
}

// stopAll stops every destination and waits for them.
func (s *Service) stopAll() {
	s.mu.Lock()
	for _, d := range s.dests {
		close(d.stop)
	}
	s.mu.Unlock()
	s.wg.Wait()
}

// reload reads the settings again when a file changed. A change that
// doesn't load is told once, by a config health event, and the old
// settings stay; at the start, it is an error.
func (s *Service) reload(first bool) error {
	set, msum, ssum, err := s.load()
	if err != nil {
		if first {
			return err
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.state.Error != err.Error() {
			s.opt.Log("the alerts settings don't load; the old ones stay: %v", err)
			s.state.Error = err.Error()
			s.health.Begin(CheckConfig, "", s.opt.Now(), "The alerts settings changed and don't load: "+err.Error()+". The old settings stay.")
			s.fanOut()
		}
		return nil
	}
	if s.loaded && msum == s.machineSum && ssum == s.secretsSum {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.state.Error != "" {
			// Changed back to what is running.
			s.state.Error = ""
			s.health.End(CheckConfig, "", "The alerts settings load again.")
			s.fanOut()
		}
		return nil
	}
	s.machineSum, s.secretsSum = msum, ssum
	src := set.cfg.Source()

	// Destinations to stop: removed or changed ones, or all of them when
	// what names this IDS changed.
	want := map[string]Destination{}
	for _, d := range set.cfg.Destinations {
		want[d.Name] = d.WithDefaults()
	}
	s.mu.Lock()
	var stopping []*dest
	for name, d := range s.dests {
		if w, ok := want[name]; ok && src == s.src && sameDest(d.conf, w) && d.secrets.equal(set.secrets.Destinations[name]) {
			delete(want, name)
			continue
		}
		stopping = append(stopping, d)
		delete(s.dests, name)
	}
	s.mu.Unlock()
	for _, d := range stopping {
		close(d.stop)
		<-d.done
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.health == nil {
		s.health = NewHealth(src, s.state.Open)
		s.health.Now = s.opt.Now
	}
	s.health.src = src
	s.src = src
	if s.state.Error != "" {
		s.state.Error = ""
		s.health.End(CheckConfig, "", "The alerts settings load again.")
		s.fanOut()
	}
	if s.loaded && set.records != s.records {
		s.opt.Log("the records folder changed from %s to %s; restart ids-alerts to follow it", s.records, set.records)
	} else {
		s.records = set.records
	}
	s.loaded = true

	// A destination no longer set loses its place: renamed, it is a new
	// destination (section 9 of the plan).
	for name := range s.state.Destinations {
		if _, ok := want[name]; !ok {
			if _, running := s.dests[name]; !running {
				delete(s.state.Destinations, name)
				s.opt.Log("destination %s removed", name)
			}
		}
	}
	if len(set.cfg.Destinations) == 0 {
		s.opt.Log("no destination is set; waiting for one in the machine file's alerts section")
	}
	for _, name := range slices.Sorted(maps.Keys(want)) {
		st := s.destState(name)
		st.Shown = Describe(want[name])
		d, err := s.newDest(want[name], set.secrets.Destinations[name], src)
		if err != nil {
			s.opt.Log("destination %s waits: %v", name, err)
			st.LastError = err.Error()
			continue
		}
		if st.ErrorSince.IsZero() {
			st.LastError = "" // a settings error, now gone
		}
		s.dests[name] = d
		s.opt.Log("sending to %s", Describe(d.conf))
		s.wg.Add(1)
		go d.run()
	}
	s.fanOut()
	return nil
}

// sameDest tells whether a destination's settings are unchanged.
func sameDest(a, b Destination) bool {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return string(ja) == string(jb)
}

func (a DestinationSecrets) equal(b DestinationSecrets) bool {
	return a.URL == b.URL && a.ClientKeyPEM == b.ClientKeyPEM && slices.Equal(a.SigningSecrets, b.SigningSecrets)
}

// destState returns a destination's state, made when missing. s.mu is
// held.
func (s *Service) destState(name string) *DestinationState {
	st := s.state.Destinations[name]
	if st == nil {
		st = &DestinationState{}
		s.state.Destinations[name] = st
	}
	return st
}

// writeState writes the state file.
func (s *Service) writeState() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.opt.Now()
	s.state.Written = now.UTC()
	s.state.Version = version.Version
	if s.health != nil {
		s.state.Open = s.health.Open()
	}
	for name, d := range s.dests {
		st := s.destState(name)
		last := time.Time{}
		if st.Place != nil {
			last = st.Place.LastTime
		}
		st.Recent = pruneRecent(st.Recent, last, now)
		st.Waiting = max(0, d.backlog+s.headAlerts-d.headAtStart-d.handled)
	}
	return WriteState(s.opt.StateDir, s.state)
}

// startHead starts the head, the reader of the newest records for the
// health checks, at the end of the files, and tells the checks how old the
// newest record of a live run is.
func (s *Service) startHead() error {
	r, _, err := openReader(s.records, nil, nil, nil)
	if err != nil {
		return err
	}
	s.head = r
	if newest := newestLive(filepath.Join(s.records, record.CurrentFile)); !newest.IsZero() {
		s.mu.Lock()
		s.health.SeenLive(max(0, s.opt.Now().Sub(newest)))
		s.mu.Unlock()
	}
	return nil
}

// newestLive returns the time of the newest record of a live run in a
// file, or zero.
func newestLive(path string) time.Time {
	f, err := os.Open(path)
	if err != nil {
		return time.Time{}
	}
	defer f.Close()
	kinds := map[string]string{}
	var newest time.Time
	scanLines(f, func(line []byte) bool {
		var h struct {
			Type  string        `json:"type"`
			Run   string        `json:"run"`
			Time  time.Time     `json:"time"`
			To    time.Time     `json:"to"`
			Input *record.Input `json:"input"`
		}
		if json.Unmarshal(line, &h) != nil {
			return true
		}
		if h.Type == record.TypeStart && h.Input != nil {
			kinds[h.Run] = h.Input.Kind
		}
		if kinds[h.Run] == record.InputLive {
			t := h.Time
			if h.To.After(t) {
				t = h.To
			}
			if t.After(newest) {
				newest = t
			}
		}
		return true
	})
	return newest
}

// pollHead reads the newest lines for the health checks, ticks them, and
// gives their events to the destinations.
func (s *Service) pollHead() {
	r := s.head
	type live struct {
		line []byte
		typ  string
	}
	var lines []live
	err := r.follow.Poll(func(*record.FollowedFile) {}, func(_ *record.FollowedFile, _ int64, line []byte) {
		var h lineHead
		if line == nil || json.Unmarshal(line, &h) != nil {
			return
		}
		if h.Type == record.TypeStart {
			r.start(line)
		}
		if r.kinds[h.Run] == record.InputLive {
			lines = append(lines, live{line, h.Type})
		}
	})
	if err != nil {
		s.opt.Log("reading the records: %v", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, l := range lines {
		s.health.Live(l.line, l.typ)
		if l.typ == record.TypeRequest && strings.Contains(string(l.line), `"alert":true`) {
			s.headAlerts++
		}
	}
	s.health.Tick()
	s.fanOut()
}

// fanOut puts the health events into every destination's queue, but a
// destination_failing event not into the destination it names. s.mu is
// held.
func (s *Service) fanOut() {
	evs := s.health.Events()
	for _, ev := range evs {
		s.opt.Log("health: %s %s %s: %s", ev.Check, ev.State, ev.Destination, ev.Message)
	}
	if len(evs) == 0 {
		return
	}
	for name, d := range s.dests {
		st := s.destState(name)
		for _, ev := range evs {
			if ev.Check == CheckDestinationFailing && ev.Destination == name {
				continue
			}
			if d.passes(ev) {
				st.Queue = append(st.Queue, ev)
			}
		}
		if n := len(st.Queue) - maxQueue; n > 0 {
			st.Queue = st.Queue[n:]
		}
		d.poke()
	}
}

// dest is one destination at work, in its own goroutine.
type dest struct {
	s *Service
	*sender
	secrets DestinationSecrets
	reader  *reader
	limiter Limiter

	stop chan struct{}
	done chan struct{}
	wake chan struct{}

	// Under s.mu: the alerts waiting at the start, the head's count then,
	// and how many it has handled since; events sent since the last
	// heartbeat; whether its failing was told; tries since the last
	// success.
	backlog, headAtStart, handled int
	sinceBeat                     int
	failingTold                   bool
	tries                         int

	// Only its goroutine uses these.
	nextBeat time.Time
	lost     lostRun
}

// lostRun gathers alerts not sent for one reason, told as one event.
type lostRun struct {
	n        int
	from, to time.Time
	why      string
}

// newDest prepares a destination at its place. s.mu is held.
func (s *Service) newDest(conf Destination, sec DestinationSecrets, src Source) (*dest, error) {
	snd, err := newSender(conf, sec, src)
	if err != nil {
		return nil, err
	}
	d := &dest{s: s, sender: snd, secrets: sec, stop: make(chan struct{}), done: make(chan struct{}), wake: make(chan struct{}, 1)}
	d.limiter.PerMinute = *d.conf.PerMinute
	st := s.destState(conf.Name)
	d.limiter.Restore(st.Limit)
	r, found, err := openReader(s.records, st.Place, st.Recent, func(name string) {
		// Called from the destination's goroutine, without s.mu.
		s.mu.Lock()
		defer s.mu.Unlock()
		s.health.Once(s.health.event(CheckNotSent, conf.Name, fmt.Sprintf("Events for %s were not sent: the record file %s was deleted before all of it was read.", conf.Name, name)))
		s.fanOut()
	})
	if err != nil {
		snd.close()
		return nil, err
	}
	if st.Place != nil && !found {
		s.opt.Log("destination %s: its place in the records is gone (files rewritten or deleted); reading them again from the oldest, without what was sent", conf.Name)
		// Files deleted while it was stopped: what they held is lost, from
		// the last alert handled to the oldest record still there.
		if oldest := oldestTime(s.records, r); !st.Place.LastTime.IsZero() && oldest.After(st.Place.LastTime.Add(margin)) {
			ev := s.health.NotSent(conf.Name, 0, st.Place.LastTime, oldest, "")
			ev.Message = fmt.Sprintf("Events for %s from %s to %s were not sent: the record files that held them were deleted.", conf.Name, st.Place.LastTime.UTC().Format(time.RFC3339), oldest.UTC().Format(time.RFC3339))
			s.health.Once(ev) // given out by reload, once the destination runs
		}
	}
	d.reader = r
	d.backlog = countAlerts(s.records, r)
	d.headAtStart = s.headAlerts
	if conf.HeartbeatMinutes > 0 {
		d.nextBeat = s.opt.Now().Add(time.Duration(conf.HeartbeatMinutes) * time.Minute)
	}
	return d, nil
}

// countAlerts counts the alerts of live runs a reader would still read,
// without moving it.
func countAlerts(dir string, r *reader) int {
	n := 0
	kinds := map[string]string{}
	for k, v := range r.kinds {
		kinds[k] = v
	}
	for _, ff := range r.follow.Files() {
		f, err := os.Open(filepath.Join(dir, ff.Name))
		if err != nil {
			continue
		}
		if _, err := f.Seek(ff.Offset, 0); err == nil {
			scanLines(f, func(line []byte) bool {
				var h lineHead
				if json.Unmarshal(line, &h) != nil {
					return true
				}
				if h.Type == record.TypeStart {
					var st struct {
						Run   string        `json:"run"`
						Input *record.Input `json:"input"`
					}
					if json.Unmarshal(line, &st) == nil && st.Input != nil {
						kinds[st.Run] = st.Input.Kind
					}
				}
				if h.Type == record.TypeRequest && h.Alert && kinds[h.Run] == record.InputLive {
					n++
				}
				return true
			})
		}
		f.Close()
	}
	return n
}

func (d *dest) poke() {
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

func (d *dest) stopped() bool {
	select {
	case <-d.stop:
		return true
	default:
		return false
	}
}

// sleep waits w, or until the destination stops; it returns false when it
// stopped.
func (d *dest) sleep(w time.Duration) bool {
	t := time.NewTimer(w)
	defer t.Stop()
	select {
	case <-d.stop:
		return false
	case <-t.C:
		return true
	}
}

// passes applies the destination's filter (choice 7). A test always
// passes, and a heartbeat, sent only when asked for.
func (d *dest) passes(ev Event) bool {
	f := d.conf.Only
	if f == nil || ev.Type == TypeTest || ev.Type == TypeHeartbeat {
		return true
	}
	if len(f.Types) > 0 && !slices.Contains(f.Types, ev.Type) {
		return false
	}
	if ev.Type != TypeAlert {
		return true
	}
	app, score := ev.Application, 0
	if ev.Score != nil {
		score = ev.Score.Total
	}
	if ev.Outbound != nil && ev.Outbound.Total > score {
		score = ev.Outbound.Total
	}
	if rec := ev.Record; rec != nil {
		app = ""
		if rec.Application != nil {
			app = rec.Application.Name
		}
		score = rec.Score.Total
		if o := rec.Outbound; o != nil && o.Total > score {
			score = o.Total
		}
	}
	if len(f.Applications) > 0 {
		if app == "" {
			app = "none"
		}
		if !slices.Contains(f.Applications, app) {
			return false
		}
	}
	return score >= f.ScoreFrom
}

// run sends until the destination is stopped: first the health events of
// its queue, then the alerts of the records, a batch at a time.
func (d *dest) run() {
	s := d.s
	defer s.wg.Done()
	defer close(d.done)
	defer d.close()
	defer d.flushLost()
	var batch []item
	var last position
	for !d.stopped() {
		now := s.opt.Now()
		d.heartbeat(now)

		// The health events first.
		if ev, ok := d.peek(); ok {
			if wait, done := d.after(d.sendNext(ev, nil), now); done {
				d.pop(ev.ID)
			} else if !d.sleep(wait) {
				return
			}
			continue
		}

		// The alerts.
		if len(batch) == 0 {
			var err error
			batch, last, err = d.reader.next(batchSize)
			if err != nil {
				s.opt.Log("destination %s: reading the records: %v", d.conf.Name, err)
			}
			if len(batch) == 0 {
				d.flushLost()
				if last.file != nil {
					d.moveTo(last, nil)
				}
				// Every alert there is was read: the summary of a minute
				// that is over goes now, not with the next alert.
				if sum := d.limiter.Due(now, d.src); sum != nil {
					if d.passes(*sum) && !d.sendUntilDone(*sum) {
						return
					}
					d.saveLimit()
					continue
				}
				t := time.NewTimer(s.opt.Poll)
				select {
				case <-d.stop:
					t.Stop()
					return
				case <-d.wake:
				case <-t.C:
				}
				t.Stop()
				continue
			}
		}
		it := batch[0]
		next := func() {
			batch = batch[1:]
			pos := it.pos
			if len(batch) == 0 {
				pos = last
			}
			d.moveTo(pos, it.rec)
		}
		ev := d.src.FromRecord(it.rec, d.conf.Form)
		if !d.passes(ev) {
			next()
			continue
		}
		if age := time.Duration(d.conf.MaxAgeMinutes) * time.Minute; now.Sub(it.rec.Time) > age {
			d.addLost(it.rec.Time, fmt.Sprintf("they were older than the age limit of %d minutes", d.conf.MaxAgeMinutes))
			next()
			continue
		}
		// The alerts not sent before this one are told first.
		if d.lost.n > 0 {
			d.flushLost()
			continue
		}
		ok, sum := d.limiter.Allow(ev, d.src)
		if sum != nil {
			if d.passes(*sum) && !d.sendUntilDone(*sum) {
				return
			}
			d.saveLimit()
		}
		if !ok {
			next()
			continue
		}
		res := d.sendNext(ev, it.rec)
		wait, done := d.after(res, now)
		if !done {
			if !d.sleep(wait) {
				return
			}
			continue
		}
		if res.Outcome == Refused {
			d.addLost(it.rec.Time, "the destination refused them: "+errText(res.Err))
		}
		next()
	}
}

// heartbeat queues a heartbeat when it is due (AO17).
func (d *dest) heartbeat(now time.Time) {
	if d.nextBeat.IsZero() || now.Before(d.nextBeat) {
		return
	}
	d.nextBeat = now.Add(time.Duration(d.conf.HeartbeatMinutes) * time.Minute)
	s := d.s
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.destState(d.conf.Name)
	st.Queue = append(st.Queue, Event{Schema: Schema, Type: TypeHeartbeat, ID: NewID(), Time: now.UTC().Round(time.Microsecond), Host: d.src.Host,
		Message: fmt.Sprintf("ids-alerts runs; %d events were sent here since the last heartbeat.", d.sinceBeat), Link: d.src.link("/settings")})
	d.sinceBeat = 0
}

// peek returns the oldest health event waiting.
func (d *dest) peek() (Event, bool) {
	d.s.mu.Lock()
	defer d.s.mu.Unlock()
	st := d.s.destState(d.conf.Name)
	if len(st.Queue) == 0 {
		return Event{}, false
	}
	return st.Queue[0], true
}

// pop removes a health event sent, unless the queue lost it meanwhile.
func (d *dest) pop(id string) {
	d.s.mu.Lock()
	defer d.s.mu.Unlock()
	st := d.s.destState(d.conf.Name)
	if len(st.Queue) > 0 && st.Queue[0].ID == id {
		st.Queue = st.Queue[1:]
	}
}

// sendUntilDone sends an event, trying again until it is sent or refused;
// it returns false when the destination stopped first.
func (d *dest) sendUntilDone(ev Event) bool {
	for {
		now := d.s.opt.Now()
		wait, done := d.after(d.sendNext(ev, nil), now)
		if done {
			return true
		}
		if !d.sleep(wait) {
			return false
		}
	}
}

// sendNext sends with the destination's next syslog sequenceId, kept when
// the message went out.
func (d *dest) sendNext(ev Event, rec *record.Request) Result {
	s := d.s
	s.mu.Lock()
	st := s.destState(d.conf.Name)
	seq := st.Sequence%2147483647 + 1
	s.mu.Unlock()
	res := d.send(ev, rec, seq, d.stop, s.opt.Now())
	if res.Outcome == Sent && d.syslog != nil {
		s.mu.Lock()
		st.Sequence = seq
		s.mu.Unlock()
	}
	return res
}

// after notes the result of a try, tells the other destinations when this
// one keeps failing, and returns how long to wait before the next try, or
// done when the event is finished with: sent, or refused.
func (d *dest) after(res Result, now time.Time) (wait time.Duration, done bool) {
	s := d.s
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.destState(d.conf.Name)
	switch res.Outcome {
	case Refused:
		d.tries = 0
		st.LastError = errText(res.Err)
		s.opt.Log("destination %s: an event was refused: %s", d.conf.Name, st.LastError)
		return 0, true
	case Sent:
		d.tries = 0
		st.Sent++
		d.sinceBeat++
		st.LastSent = now.UTC()
		if !st.ErrorSince.IsZero() {
			if d.failingTold {
				late := max(0, d.backlog+s.headAlerts-d.headAtStart-d.handled)
				s.health.End(CheckDestinationFailing, d.conf.Name, fmt.Sprintf("Sending to %s works again; about %d alerts come late.", d.conf.Name, late))
				s.fanOut()
				d.failingTold = false
			}
			st.ErrorSince = time.Time{}
			s.opt.Log("destination %s: sending works again", d.conf.Name)
		}
		st.LastError = ""
		return 0, true
	}
	msg := errText(res.Err)
	if st.ErrorSince.IsZero() {
		st.ErrorSince = now.UTC()
		s.opt.Log("destination %s: %s", d.conf.Name, msg)
	}
	st.LastError = msg
	if !d.failingTold && now.Sub(st.ErrorSince) >= s.opt.Failing {
		s.health.Begin(CheckDestinationFailing, d.conf.Name, st.ErrorSince, fmt.Sprintf("Sending to %s has failed since %s: %s", d.conf.Name, st.ErrorSince.UTC().Format(time.RFC3339), msg))
		s.fanOut()
		d.failingTold = true
	}
	if res.Outcome == SettingsError {
		return s.opt.Settings, false
	}
	// 1 second, then twice as long each time, up to the most, with a
	// random part; at least what Retry-After asked.
	w := min(s.opt.MaxBackoff, time.Second<<min(d.tries, 20))
	d.tries++
	w = w/2 + rand.N(w/2+1)
	if res.RetryAfter > w {
		w = min(res.RetryAfter, 30*time.Minute)
	}
	return w, false
}

// moveTo moves the destination's place past a line, and notes the alert
// rec handled, when there is one.
func (d *dest) moveTo(pos position, rec *record.Request) {
	s := d.s
	now := s.opt.Now()
	var handled SentID
	if rec != nil {
		handled = SentID{ID: rec.ID, Time: rec.Time.UTC(), At: now.UTC()}
		d.reader.handled(handled)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.destState(d.conf.Name)
	p := st.Place
	if p == nil {
		p = &Place{}
		st.Place = p
	}
	p.File, p.Key, p.Offset, p.LastStart, p.LastSum = pos.file.Name, record.KeyOf(pos.file.Info), pos.end, pos.start, pos.sum
	st.Limit = d.limiter.Save()
	if rec != nil {
		d.handled++
		p.LastID = rec.ID
		if handled.Time.After(p.LastTime) {
			p.LastTime = handled.Time
		}
		st.Recent = append(st.Recent, handled)
		if len(st.Recent) > maxRecent+maxRecent/4 {
			st.Recent = pruneRecent(st.Recent, p.LastTime, now)
		}
	}
}

// saveLimit writes the limit's minute into the state after its summary
// went: a stop then doesn't send the summary again.
func (d *dest) saveLimit() {
	d.s.mu.Lock()
	defer d.s.mu.Unlock()
	d.s.destState(d.conf.Name).Limit = d.limiter.Save()
}

// addLost counts an alert not sent; alerts in a row not sent for the same
// reason are told as one event.
func (d *dest) addLost(t time.Time, why string) {
	if d.lost.n > 0 && d.lost.why != why {
		d.flushLost()
	}
	if d.lost.n == 0 {
		d.lost = lostRun{from: t, to: t, why: why}
	}
	d.lost.n++
	if t.Before(d.lost.from) {
		d.lost.from = t
	}
	if t.After(d.lost.to) {
		d.lost.to = t
	}
	d.s.mu.Lock()
	d.s.destState(d.conf.Name).NotSent++
	d.s.mu.Unlock()
}

// flushLost tells the alerts not sent, gathered so far.
func (d *dest) flushLost() {
	if d.lost.n == 0 {
		return
	}
	s := d.s
	s.mu.Lock()
	defer s.mu.Unlock()
	s.health.Once(s.health.NotSent(d.conf.Name, d.lost.n, d.lost.from, d.lost.to, d.lost.why))
	s.fanOut()
	d.lost = lostRun{}
}
