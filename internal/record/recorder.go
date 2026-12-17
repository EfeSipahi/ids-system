package record

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/EfeSipahi/ids-system/internal/analysis"
	"github.com/EfeSipahi/ids-system/internal/engine"
	"github.com/EfeSipahi/ids-system/internal/httpmodel"
	"github.com/EfeSipahi/ids-system/internal/profile"
	"github.com/EfeSipahi/ids-system/internal/result"
	"github.com/EfeSipahi/ids-system/internal/version"
)

// KeyFile is the file in the record directory that holds the key of the
// cookie hashes. It is made on the first run and kept, so the same cookie
// gives the same hash across runs.
const KeyFile = "hash.key"

// LockFile is the file in the record directory that a writer locks, so that
// two writers never use the same directory (C5).
const LockFile = "records.lock"

// ErrInUse is returned by Open when another writer has the directory.
var ErrInUse = errors.New("the records folder is in use by another writer")

// countsInterval is how often a counts record is written while requests
// arrive.
const countsInterval = time.Minute

// Recorder writes the records of one run of the IDS. It is safe for use by
// many goroutines.
type Recorder struct {
	w *writer
	// lock keeps other writers out of the directory until Close.
	lock *os.File
	// state is the run's: its ID and how its records are built. Restart
	// replaces it.
	state atomic.Pointer[runState]
	dir   string
	key   []byte
	input *Input
	now   func() time.Time

	// live is true for a live input, whose counts records say how many
	// copiers were connected.
	live bool

	mu     sync.Mutex
	counts Counts
	// copiers is how many copiers are connected now, and copiersMax the
	// most in the period of counts.
	copiers, copiersMax int
}

// runState is what the records of one run are built with.
type runState struct {
	b builder
	// apps holds the builder of each application, whose masker also knows
	// the profile's secrets (F8). profiled is true when there are
	// applications.
	apps     map[*profile.App]builder
	profiled bool
	run      string
}

// NewEngine describes the running engine for the records. fingerprint
// identifies the configuration and rule files (see config.Product).
func NewEngine(rs *engine.RuleSet, fingerprint string) Engine {
	return Engine{
		Version:       version.Version,
		Revision:      version.Revision(),
		CRS:           rs.Signature(),
		ParanoiaLevel: rs.ParanoiaLevel(),
		Config:        fingerprint,
	}
}

// Open starts a run: it opens the record files of cfg.Dir and writes the
// start record, with the status of every rule and the applications of
// apps. apps may be nil when the configuration has no applications.
//
// Only one writer may use a directory at a time. On Linux, Open locks the
// directory until Close, and a second writer gets ErrInUse.
func Open(cfg Config, eng Engine, statuses []engine.RuleStatus, apps *profile.Set) (*Recorder, error) {
	return open(cfg, eng, statuses, apps, nil, time.Now, time.Now)
}

// OpenWith is Open for a run whose requests come from input, which the
// start record names.
func OpenWith(cfg Config, eng Engine, statuses []engine.RuleStatus, apps *profile.Set, input *Input) (*Recorder, error) {
	return open(cfg, eng, statuses, apps, input, time.Now, time.Now)
}

// OpenReplay is Open for a replay (ids-offline -replay): the start record,
// each record and the counts take their time from clock, which the caller
// sets to each request's own time before adding it. The start record
// names the input as a replay run at replayed. Rotated files are still
// named by the real time, so that their names sort from oldest to newest.
func OpenReplay(cfg Config, eng Engine, statuses []engine.RuleStatus, apps *profile.Set, replayed time.Time, clock func() time.Time) (*Recorder, error) {
	return open(cfg, eng, statuses, apps, &Input{Kind: InputReplay, Replayed: replayed.UTC()}, clock, time.Now)
}

// open starts a run. now is the clock of the records; files is the clock
// that names rotated files.
func open(cfg Config, eng Engine, statuses []engine.RuleStatus, apps *profile.Set, input *Input, now, files func() time.Time) (*Recorder, error) {
	cfg = cfg.WithDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("records: %w", err)
	}
	lock, err := lockDir(cfg.Dir)
	if err != nil {
		return nil, fmt.Errorf("records: %s: %w", cfg.Dir, err)
	}
	w, err := openWriter(cfg.Dir, int64(cfg.MaxFileMB)<<20, cfg.KeepFiles, files)
	if err != nil {
		unlock(lock)
		return nil, fmt.Errorf("records: %w", err)
	}
	w.setLimits(int64(cfg.MaxFileMB)<<20, cfg.KeepFiles, time.Duration(cfg.MaxAgeDays)*24*time.Hour)
	if err := w.pruneDaily(); err != nil {
		w.close()
		unlock(lock)
		return nil, fmt.Errorf("records: %w", err)
	}
	key, err := loadKey(filepath.Join(cfg.Dir, KeyFile))
	if err != nil {
		w.close()
		unlock(lock)
		return nil, fmt.Errorf("records: %w", err)
	}
	r := &Recorder{
		w:     w,
		lock:  lock,
		dir:   cfg.Dir,
		key:   key,
		input: input,
		now:   now,
		live:  input != nil && input.Kind == InputLive,
	}
	st, start := r.prepare(cfg, eng, statuses, apps)
	start.Time = now().UTC()
	if err := w.setHeader(start); err != nil {
		w.close()
		unlock(lock)
		return nil, fmt.Errorf("records: %w", err)
	}
	r.state.Store(st)
	r.counts = Counts{Type: TypeCounts, Schema: Schema, Run: st.run, From: start.Time}
	return r, nil
}

// prepare makes the state and the start record of a new run.
func (r *Recorder) prepare(cfg Config, eng Engine, statuses []engine.RuleStatus, apps *profile.Set) (*runState, Start) {
	st := &runState{b: builder{masker: newMasker(cfg.SecretNames, r.key), full: cfg.FullRequests, engine: eng}, run: newID()}
	start := Start{Type: TypeStart, Schema: Schema, Run: st.run, Engine: eng, Rules: []Rule{}, Input: r.input, ML: startML(eng.ml)}
	if apps != nil && len(apps.Apps()) > 0 {
		st.profiled = true
		st.apps = map[*profile.App]builder{}
		for _, a := range apps.Apps() {
			b := st.b
			b.masker = b.masker.forProfile(a.Profile)
			st.apps[a] = b
		}
		start.Applications = result.AppStartups(apps)
		start.RequireProfile = apps.RequireProfile()
	}
	for _, rs := range statuses {
		start.Rules = append(start.Rules, Rule{
			ID:            rs.ID,
			File:          filepath.Base(rs.Pos.File),
			Line:          rs.Pos.Line,
			Phase:         rs.Phase,
			ParanoiaLevel: rs.ParanoiaLevel,
			Msg:           rs.Msg,
			Active:        rs.Active,
			Reason:        rs.Reason,
			Own:           rs.Own,
			Applications:  rs.Applications,
			TryOut:        rs.TryOut,
			TryOutReason:  rs.TryOutReason,
		})
	}
	return st, start
}

// Restart starts a new run in the same files, for new rules and settings
// (W13 of docs/dashboard/development-plan-dashboard-control.md): it writes the
// counts of the old run and the start record of the new one, and the
// records after it carry the new run's ID. The records folder stays the
// one Open locked; cfg must name it.
func (r *Recorder) Restart(cfg Config, eng Engine, statuses []engine.RuleStatus, apps *profile.Set) error {
	cfg = cfg.WithDefaults()
	if err := cfg.Validate(); err != nil {
		return err
	}
	if filepath.Clean(cfg.Dir) != filepath.Clean(r.dir) {
		return fmt.Errorf("records: the folder %s can't change to %s while the IDS runs; start it again", r.dir, cfg.Dir)
	}
	st, start := r.prepare(cfg, eng, statuses, apps)
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	if err := r.flushLocked(now); err != nil {
		return err
	}
	r.w.setLimits(int64(cfg.MaxFileMB)<<20, cfg.KeepFiles, time.Duration(cfg.MaxAgeDays)*24*time.Hour)
	start.Time = now.UTC()
	if err := r.w.setHeader(start); err != nil {
		return fmt.Errorf("records: %w", err)
	}
	r.state.Store(st)
	r.counts = Counts{Type: TypeCounts, Schema: Schema, Run: st.run, From: start.Time}
	return nil
}

// Run returns the ID of this run, which every record of it carries.
func (r *Recorder) Run() string {
	return r.state.Load().run
}

// Add counts one analysed request and writes its record when it gets one
// (R1). req must be the request as the rules of phase 2 saw it, which is
// res.Request. prof is the result of checking req against its application's
// profile; it is nil when the configuration has no applications.
func (r *Recorder) Add(req *httpmodel.Request, res *engine.Result, prof *profile.Result) error {
	return r.AddWith(req, res, prof, nil)
}

// Live is what a live input knows of a request besides the request itself:
// where the proxy got it and what the application answered.
type Live struct {
	Proxy Proxy
	// Connection is the address the proxy's connection came from.
	Connection Client
	TLS        *TLS
	Response   *Response
	// UnknownApplication is the application name the proxy gave, when the
	// configuration has no application of that name (T6). The request is
	// then one of no application.
	UnknownApplication string
}

// AddWith is Add for a request of a live input; live may be nil.
func (r *Recorder) AddWith(req *httpmodel.Request, res *engine.Result, prof *profile.Result, live *Live) error {
	return r.add(req, analysis.Outcome{Rules: res, Profile: prof}, live)
}

// AddOutcome counts one request that analysis.Run analysed, with what every
// layer gave, and writes its record when it gets one (R1, ML4). live is set
// for a request of a live input.
func (r *Recorder) AddOutcome(o analysis.Outcome, live *Live) error {
	return r.add(o.Rules.Request, o, live)
}

func (r *Recorder) add(req *httpmodel.Request, o analysis.Outcome, live *Live) error {
	st := r.state.Load()
	prof := o.Profile
	if st.profiled && prof == nil {
		prof = &profile.Result{BodyChecked: req.Status.Body.Complete()}
		o.Profile = prof
	}
	b := st.b
	if prof != nil && prof.App != nil {
		if ab, ok := st.apps[prof.App]; ok {
			b = ab
		} else {
			b.masker = b.masker.forProfile(prof.App.Profile)
		}
	}
	now := r.now()
	wanted := Wanted(req, o.Rules, prof) || o.ML.Found() || mlPartly(o.ML)
	var rec Request
	if wanted {
		rec = b.build(req, o, live, newID(), st.run, now)
		if err := r.w.write(rec); err != nil {
			return fmt.Errorf("records: %w", err)
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	r.counts.Analysed++
	if wanted {
		r.counts.Recorded++
		if rec.Alert {
			r.counts.Alerts++
		}
	}
	if !req.Complete() || mlPartly(o.ML) {
		r.counts.Incomplete++
	}
	if o.ML != nil {
		app := profile.NoApplication
		if prof != nil && prof.App != nil {
			app = prof.App.Name
		}
		r.counts.addML(app, o.ML, st.b.engine.ml)
	}
	if resp := req.Response; resp != nil {
		r.counts.addResponse(resp.Status)
	}
	if prof != nil && prof.App == nil {
		r.counts.NoProfile++
	}
	if live != nil && live.UnknownApplication != "" {
		if r.counts.UnknownApplications == nil {
			r.counts.UnknownApplications = map[string]int{}
		}
		r.counts.UnknownApplications[live.UnknownApplication]++
	}
	if now.Sub(r.counts.From) >= countsInterval {
		return r.flushLocked(now)
	}
	return nil
}

// Flush writes the counts since the last counts record. A service calls it
// from time to time, so that quiet periods are counted too.
func (r *Recorder) Flush() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.w.pruneDaily(); err != nil {
		return fmt.Errorf("records: %w", err)
	}
	return r.flushLocked(r.now())
}

func (r *Recorder) flushLocked(now time.Time) error {
	r.counts.To = now.UTC()
	if r.live {
		n := r.copiersMax
		r.counts.Copiers = &n
	}
	if err := r.w.write(r.counts); err != nil {
		return fmt.Errorf("records: %w", err)
	}
	r.counts = Counts{Type: TypeCounts, Schema: Schema, Run: r.counts.Run, From: r.counts.To}
	r.copiersMax = r.copiers
	return nil
}

// SetCopiers says how many copiers are connected now. The next counts
// record gives the most that were connected at the same time in its period.
func (r *Recorder) SetCopiers(n int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.copiers = n
	r.copiersMax = max(r.copiersMax, n)
}

// Gap writes a gap record: missed requests that reached the proxy between
// from and to were not analysed, for reason, and source says who dropped
// them (GapCopier or GapIDS).
func (r *Recorder) Gap(from, to time.Time, missed int64, reason, source string) error {
	g := Gap{Type: TypeGap, Schema: Schema, Run: r.Run(), From: from.UTC(), To: to.UTC(), Missed: missed, Reason: reason, Source: source}
	if err := r.w.write(g); err != nil {
		return fmt.Errorf("records: %w", err)
	}
	return nil
}

// Close writes the last counts record, closes the file and lets other
// writers use the directory.
func (r *Recorder) Close() error {
	err := r.Flush()
	err = errors.Join(err, r.w.close())
	unlock(r.lock)
	r.lock = nil
	return err
}

// newID returns a random ID of 26 letters and digits.
func newID() string {
	return strings.ToLower(rand.Text())
}

// loadKey reads the hash key, or makes one when the file does not exist.
func loadKey(path string) ([]byte, error) {
	text, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		key := make([]byte, 32)
		rand.Read(key)
		f, err := openFile(path, os.O_WRONLY|os.O_EXCL)
		if err != nil {
			return nil, err
		}
		if _, err := f.WriteString(hex.EncodeToString(key) + "\n"); err != nil {
			f.Close()
			return nil, err
		}
		return key, f.Close()
	}
	if err != nil {
		return nil, err
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(text)))
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("%s: not a key of 64 hex digits", path)
	}
	return key, nil
}
