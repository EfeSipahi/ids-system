package dashboard

// Running a mix of the rule sandbox (X8–X10): each request of the mix runs
// with the mix and, for the comparison, as the IDS runs it; one request
// can be traced, rule by rule.

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/EfeSipahi/ids-system/internal/analysis"
	"github.com/EfeSipahi/ids-system/internal/config"
	"github.com/EfeSipahi/ids-system/internal/engine"
	"github.com/EfeSipahi/ids-system/internal/httpmodel"
	"github.com/EfeSipahi/ids-system/internal/offline"
	"github.com/EfeSipahi/ids-system/internal/profile"
	"github.com/EfeSipahi/ids-system/internal/result"
)

// What a rule of a configuration is to a mix.
const (
	ruleMixable   = "mixable"    // a detection rule: it has a paranoia level
	ruleAlways    = "always"     // setup, exceptions, gates, score, helpers
	ruleNotLoaded = "not loaded" // the configuration leaves it out
)

// thresholdSetting is CRS's inbound threshold, which a mix may replace.
const thresholdSetting = "inbound_anomaly_score_threshold"

// sandboxRule is a rule of a mix's configuration, as the mix lists it.
type sandboxRule struct {
	ID    int    `json:"id"`
	Msg   string `json:"msg,omitempty"`
	Level int    `json:"level,omitempty"`
	File  string `json:"file"`
	// Group is the CRS file's number, such as "942", or "own".
	Group  string `json:"group"`
	Kind   string `json:"kind"`
	Reason string `json:"reason,omitempty"`
	Own    bool   `json:"own,omitempty"`
	// Applications are an own rule's applications; in a mix it runs for
	// every request.
	Applications []string `json:"applications,omitempty"`
	// Pending is an own rule that is only in the pending changes; Draft a
	// rule of the mix's drafts.
	Pending bool `json:"pending,omitempty"`
	Draft   bool `json:"draft,omitempty"`
}

type sandboxCatalogue struct {
	Config string `json:"config"`
	// Level is the configuration's paranoia level: the IDS runs the rules
	// up to it.
	Level int           `json:"level"`
	Rules []sandboxRule `json:"rules"`
	Notes []string      `json:"notes,omitempty"`
	// Drafts are the mix's draft rules, and Form the own-rule form's
	// choices for them, with the configuration's applications.
	Drafts []draftRow    `json:"drafts"`
	Form   ownFormChoice `json:"form"`
	// MLModel and MLThreshold are the configuration's ML model and its
	// threshold, which a mix may run (ML11); empty without an ML layer.
	MLModel     string  `json:"ml_model,omitempty"`
	MLThreshold float64 `json:"ml_threshold,omitempty"`
}

// ownFormChoice is what the own-rule form offers.
type ownFormChoice struct {
	Places       []ownPlace    `json:"places"`
	Tests        []ownTest     `json:"tests"`
	Severities   []ownSeverity `json:"severities"`
	Applications []string      `json:"applications"`
}

var crsFileGroup = regexp.MustCompile(`^(?:REQUEST|RESPONSE)-(\d{3})-`)

func mixGroup(st engine.RuleStatus) string {
	if st.Own {
		return "own"
	}
	if m := crsFileGroup.FindStringSubmatch(filepath.Base(st.Pos.File)); m != nil {
		return m[1]
	}
	return "other"
}

// mixSets are the prepared rules a mix runs with: those of its
// configuration as on disk, for the comparison, and those of the mix
// (with the pending changes or drafts when it has them).
type mixSets struct {
	ci        int
	disk, mix *ruleSet
	notes     []string
	// pending are the own rules only in the pending changes; drafts the
	// mix's drafts, by number.
	pending, drafts map[int]bool
}

func (s *Server) sandboxSets(mix sandboxMix) (mixSets, error) {
	t := s.test
	ms := mixSets{ci: t.configIndex(mix.Config), pending: map[int]bool{}, drafts: map[int]bool{}}
	for _, d := range mix.Drafts {
		ms.drafts[d.ID] = true
	}
	if ms.ci < 0 {
		return ms, sandboxErr(http.StatusNotFound, "the Test tab no longer has the configuration %s; choose another for this mix", mix.Config)
	}
	disk, err := t.ruleSet(setKey{ms.ci, 0, ""}, nil)
	if err != nil {
		return ms, sandboxErr(http.StatusInternalServerError, "the configuration %s can't be loaded: %v", mix.Config, err)
	}
	ms.disk, ms.mix = disk, disk
	built, err := s.mixProduct(mix, &ms)
	if err != nil || built == nil {
		return ms, err
	}
	key := setKey{ms.ci, 0, "global"}
	if len(mix.Drafts) > 0 {
		key.pending = "sandbox:" + mix.ID
	}
	if ms.mix, err = t.ruleSet(key, built); err != nil {
		return ms, sandboxErr(http.StatusUnprocessableEntity, "the mix's rules can't be loaded: %v", err)
	}
	onDisk := map[int]bool{}
	for _, st := range disk.rules.Statuses() {
		onDisk[st.ID] = true
	}
	for _, st := range ms.mix.rules.Statuses() {
		if st.Own && !onDisk[st.ID] && !ms.drafts[st.ID] {
			ms.pending[st.ID] = true
		}
	}
	return ms, nil
}

// sandboxCatalogue lists the rules of a mix's configuration.
func (s *Server) sandboxCatalogue(mix sandboxMix) (sandboxCatalogue, error) {
	ms, err := s.sandboxSets(mix)
	if err != nil {
		return sandboxCatalogue{}, err
	}
	cat := sandboxCatalogue{Config: mix.Config, Level: ms.disk.level, Rules: []sandboxRule{}, Notes: ms.notes,
		Form: ownFormChoice{Places: ownPlaces, Tests: ownTests, Severities: ownSeverities, Applications: []string{}}}
	var apps []profile.AppConfig
	if p, err := config.Load(s.test.configs[ms.ci]); err == nil {
		apps = p.Applications
		for _, a := range apps {
			cat.Form.Applications = append(cat.Form.Applications, a.Name)
		}
	}
	cat.Drafts = draftRows(mix.Drafts, apps)
	if l := ms.mix.ml; l != nil {
		cat.MLModel, cat.MLThreshold = l.Main.ID(), l.Main.Manifest.Threshold
	}
	for _, st := range ms.mix.rules.Statuses() {
		r := sandboxRule{ID: st.ID, Msg: st.Msg, Level: st.ParanoiaLevel, File: filepath.Base(st.Pos.File), Group: mixGroup(st), Own: st.Own,
			Applications: st.Applications, Pending: ms.pending[st.ID], Draft: ms.drafts[st.ID]}
		switch {
		case !st.Active:
			r.Kind, r.Reason = ruleNotLoaded, st.Reason
		case st.ParanoiaLevel > 0:
			r.Kind = ruleMixable
		default:
			r.Kind = ruleAlways
		}
		cat.Rules = append(cat.Rules, r)
	}
	return cat, nil
}

// mixTuning turns a mix into a tuning of its rules (X4, X5, X11): every
// detection rule outside the mix off, level 4, the settings and
// exceptions. missing are the mix's rules the rules do not have.
func mixTuning(rs *engine.RuleSet, mix sandboxMix, drafts map[int]bool) (tuning *engine.Tuning, in map[int]bool, missing []int, notes []string, err error) {
	in = map[int]bool{}
	for _, id := range mix.Rules {
		in[id] = true
	}
	for id := range drafts {
		in[id] = true
	}
	spec := engine.TuningSpec{ParanoiaLevel: engine.MaxParanoiaLevel, Settings: map[string]string{}, Skips: map[int][]string{}}
	loaded := map[int]bool{}
	for _, st := range rs.Statuses() {
		if !st.Active || st.ParanoiaLevel == 0 {
			continue
		}
		loaded[st.ID] = true
		if !in[st.ID] {
			spec.Off = append(spec.Off, st.ID)
		}
	}
	for _, id := range mix.Rules {
		if !loaded[id] {
			missing = append(missing, id)
			delete(in, id)
		}
	}
	for name, value := range mix.Settings {
		spec.Settings[name] = value
	}
	if mix.Threshold > 0 {
		spec.Settings[thresholdSetting] = strconv.Itoa(mix.Threshold)
	}
	for key, vars := range mix.Skips {
		id, _ := strconv.Atoi(key)
		if !in[id] {
			notes = append(notes, fmt.Sprintf("the exception of rule %d does nothing: the rule is not in the mix", id))
			continue
		}
		spec.Skips[id] = vars
	}
	tuning, more, err := rs.NewTuning(spec)
	if err != nil {
		return nil, nil, nil, nil, sandboxErr(http.StatusUnprocessableEntity, "the mix can't be run: %v", err)
	}
	return tuning, in, missing, append(notes, more...), nil
}

// sandboxOutcome is what one request gave, with the mix or as the IDS
// runs it.
type sandboxOutcome struct {
	Score     int   `json:"score"`
	Threshold int   `json:"threshold"`
	Alert     bool  `json:"alert"`
	Rules     []int `json:"rules"`
	// Outbound is the response's outbound score and OutboundThreshold its
	// threshold, when the request has a response (B6).
	Outbound          *int `json:"outbound,omitempty"`
	OutboundThreshold int  `json:"outbound_threshold,omitempty"`
	// Application and AlertBy are the IDS's: the request's application
	// and what made it an alert.
	Application string   `json:"application,omitempty"`
	AlertBy     []string `json:"alert_by,omitempty"`
	// ML is the ML layer's score and threshold, when the configuration
	// has an ML layer that scored the request; MLFound is true when the
	// layer found the request (a score over the threshold or a side
	// rule's hit), whatever its mode.
	ML          *float64 `json:"ml_score,omitempty"`
	MLThreshold float64  `json:"ml_threshold,omitempty"`
	MLFound     bool     `json:"ml_found,omitempty"`
}

type sandboxRow struct {
	Name  string          `json:"name"`
	Error string          `json:"error,omitempty"`
	Mix   *sandboxOutcome `json:"mix,omitempty"`
	IDS   *sandboxOutcome `json:"ids,omitempty"`
	// Met says whether the request gave what it should; Missed what it
	// did not. Met is absent when nothing is expected.
	Met    *bool    `json:"met,omitempty"`
	Missed []string `json:"missed,omitempty"`
}

// sandboxCount is one rule of the mix over all its requests (X9).
type sandboxCount struct {
	ID    int    `json:"id"`
	Msg   string `json:"msg,omitempty"`
	Level int    `json:"level,omitempty"`
	Group string `json:"group"`
	// Matched is how many requests it matched; Alone how many of them no
	// other rule of the mix matched.
	Matched int  `json:"matched"`
	Alone   int  `json:"alone"`
	Draft   bool `json:"draft,omitempty"`
}

type sandboxRunAnswer struct {
	Mix    string `json:"mix"`
	Config string `json:"config"`
	// Level is the level the IDS runs the configuration at; the mix runs
	// every rule it has.
	Level  int            `json:"level"`
	Rows   []sandboxRow   `json:"rows"`
	Counts []sandboxCount `json:"counts"`
	// Missing are rules of the mix the configuration does not have.
	Missing []int    `json:"missing,omitempty"`
	Notes   []string `json:"notes,omitempty"`
	Millis  float64  `json:"millis"`
}

// mixRequest is a request of a mix, read from its text, with its
// response when it has one.
type mixRequest struct {
	rec  httpmodel.Received
	resp *httpmodel.ReceivedResponse
	err  error
}

func readMixRequests(mix sandboxMix) []mixRequest {
	out := make([]mixRequest, len(mix.Requests))
	for i, q := range mix.Requests {
		rec, err := offline.ParseRaw(q.Text, q.BodyCRLF)
		rec.RemoteAddr = q.Client
		var resp *httpmodel.ReceivedResponse
		if err == nil {
			resp, err = readResponse(q.Response)
		}
		out[i] = mixRequest{rec: rec, resp: resp, err: err}
	}
	return out
}

func (t *tester) takeSlot(ctx context.Context) (func(), error) {
	select {
	case t.slots <- struct{}{}:
		return func() { <-t.slots }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// runMix runs every request of a mix with the mix and as the IDS runs it.
func (s *Server) runMix(ctx context.Context, mix sandboxMix) (sandboxRunAnswer, error) {
	ms, err := s.sandboxSets(mix)
	if err != nil {
		return sandboxRunAnswer{}, err
	}
	tuning, in, missing, notes, err := mixTuning(ms.mix.rules, mix, ms.drafts)
	if err != nil {
		return sandboxRunAnswer{}, err
	}
	reqs := readMixRequests(mix)
	release, err := s.test.takeSlot(ctx)
	if err != nil {
		return sandboxRunAnswer{}, err
	}
	defer release()

	start := time.Now()
	a := sandboxRunAnswer{Mix: mix.ID, Config: mix.Config, Level: ms.disk.level, Rows: []sandboxRow{}, Counts: []sandboxCount{}, Missing: missing,
		Notes: append(ms.notes, notes...)}
	matched := map[int]int{}
	alone := map[int]int{}
	withML := mix.ML && ms.mix.ml != nil
	if mix.ML && ms.mix.ml == nil {
		a.Notes = append(a.Notes, "the configuration has no ML layer, so the mix runs the rules alone")
	}
	for i, q := range mix.Requests {
		row := sandboxRow{Name: q.Name}
		if reqs[i].err != nil {
			row.Error = reqs[i].err.Error()
			a.Rows = append(a.Rows, row)
			continue
		}
		mixOut, _ := runOneMix(ms.mix, tuning, reqs[i].rec, reqs[i].resp, nil)
		if withML {
			mixML(ms.mix, mix.MLThreshold, reqs[i].rec, &mixOut)
		}
		row.Mix = &mixOut
		idsOut := runAsIDS(ms.disk, reqs[i].rec, reqs[i].resp)
		row.IDS = &idsOut
		row.Met, row.Missed = expectation(q, mixOut, in)
		var ofMix []int
		for _, id := range mixOut.Rules {
			if in[id] {
				ofMix = append(ofMix, id)
				matched[id]++
			}
		}
		if len(ofMix) == 1 {
			alone[ofMix[0]]++
		}
		a.Rows = append(a.Rows, row)
	}
	a.Millis = float64(time.Since(start).Microseconds()) / 1000

	byID := map[int]engine.RuleStatus{}
	for _, st := range ms.mix.rules.Statuses() {
		byID[st.ID] = st
	}
	for _, id := range slices.Sorted(maps.Keys(in)) {
		st := byID[id]
		a.Counts = append(a.Counts, sandboxCount{ID: id, Msg: st.Msg, Level: st.ParanoiaLevel, Group: mixGroup(st), Matched: matched[id], Alone: alone[id], Draft: ms.drafts[id]})
	}
	return a, nil
}

// runOneMix runs one request, with its response when resp is not nil,
// with a mix; with tr, traced.
func runOneMix(rs *ruleSet, tuning *engine.Tuning, rec httpmodel.Received, resp *httpmodel.ReceivedResponse, tr *engine.Trace) (sandboxOutcome, result.Record) {
	req := withResponse(httpmodel.NewWith(rec, rs.parsing), resp)
	var res *engine.Result
	if tr != nil {
		res = rs.rules.EvaluateTraced(req, tuning, tr)
	} else {
		res = rs.rules.EvaluateWith(req, tuning)
	}
	r := result.NewRecord(res.Request, res, result.Options{ShowValues: true})
	out := sandboxOutcome{Score: r.Score.Total, Threshold: r.Score.Threshold, Alert: r.RulesAlert(), Rules: nonNilInts(res.MatchedIDs())}
	out.outbound(r.Outbound)
	return out, r
}

// outbound adds the response's outbound score, when the response rules
// ran (B6).
func (o *sandboxOutcome) outbound(s *result.Score) {
	if s != nil {
		o.Outbound, o.OutboundThreshold = &s.Total, s.Threshold
	}
}

// runAsIDS runs one request as the IDS runs it: its application by Host
// and path, with the application's exceptions and profile; with its
// response when resp is not nil.
func runAsIDS(rs *ruleSet, rec httpmodel.Received, resp *httpmodel.ReceivedResponse) sandboxOutcome {
	req := withResponse(httpmodel.NewWith(rec, rs.parsing), resp)
	app := rs.apps.Match(req)
	o := analysis.Run(rs.layers(), req, app)
	res := o.Rules
	a := result.NewAnalysed(res, o.Profile, o.ML, app, rs.level, result.Options{})
	out := sandboxOutcome{Score: a.Score.Total, Threshold: a.Score.Threshold, Alert: a.RulesAlert() || len(a.AlertBy) > 0, Rules: nonNilInts(res.MatchedIDs()), AlertBy: a.AlertBy}
	out.outbound(a.Outbound)
	if a.ML != nil {
		out.ML, out.MLThreshold = a.ML.Score, a.ML.Threshold
		out.MLFound = o.ML.Found()
	}
	if app != nil {
		out.Application = app.Name
	}
	return out
}

// mixML runs a mix's ML layer on one request: the configuration's model,
// on no application's exceptions, with the mix's threshold or the
// model's. Its finding makes the request an alert, as in alert mode.
func mixML(rs *ruleSet, mixThreshold *float64, rec httpmodel.Received, out *sandboxOutcome) {
	l := *rs.ml
	l.Mode = profile.MLAlert
	o := l.Evaluate(httpmodel.NewWith(rec, rs.parsing), nil)
	if o == nil {
		return
	}
	threshold := o.Threshold
	if mixThreshold != nil {
		threshold = *mixThreshold
	}
	out.MLThreshold = threshold
	if o.Result.Scored {
		score := o.Result.Score
		out.ML = &score
	}
	out.MLFound = o.Result.Scored && o.Result.Score > threshold || len(o.Result.Rules) > 0
	out.Alert = out.Alert || out.MLFound
}

func nonNilInts(list []int) []int {
	if list == nil {
		return []int{}
	}
	return list
}

// expectation says whether a request gave what it should with the mix.
func expectation(q sandboxRequest, o sandboxOutcome, in map[int]bool) (*bool, []string) {
	if q.Expect == "" && len(q.ExpectIDs) == 0 && len(q.NoExpectIDs) == 0 {
		return nil, nil
	}
	missed := []string{}
	switch {
	case q.Expect == "alert" && !o.Alert:
		missed = append(missed, "no alert")
	case q.Expect == "no alert" && o.Alert:
		missed = append(missed, "an alert")
	}
	for _, id := range q.ExpectIDs {
		switch {
		case slices.Contains(o.Rules, id):
		case !in[id]:
			missed = append(missed, fmt.Sprintf("rule %d is not in the mix", id))
		default:
			missed = append(missed, fmt.Sprintf("rule %d did not match", id))
		}
	}
	for _, id := range q.NoExpectIDs {
		if slices.Contains(o.Rules, id) {
			missed = append(missed, fmt.Sprintf("rule %d matched", id))
		}
	}
	met := len(missed) == 0
	return &met, missed
}

// sandboxPoints is one rule's part of a score.
type sandboxPoints struct {
	ID    int    `json:"id"`
	Msg   string `json:"msg,omitempty"`
	Score int    `json:"score"`
}

type sandboxTraceAnswer struct {
	Index    int                `json:"index"`
	Row      sandboxRow         `json:"row"`
	Findings []result.Finding   `json:"findings"`
	BuildUp  []sandboxPoints    `json:"build_up"`
	Trace    []engine.RuleTrace `json:"trace"`
	Read     testRead           `json:"read"`
	Millis   float64            `json:"millis"`
}

// traceMix runs one request of a mix with a trace of the mix's rules.
func (s *Server) traceMix(ctx context.Context, mix sandboxMix, index int) (sandboxTraceAnswer, error) {
	if index < 0 || index >= len(mix.Requests) {
		return sandboxTraceAnswer{}, sandboxErr(http.StatusNotFound, "the mix has no request %d", index+1)
	}
	q := mix.Requests[index]
	rec, err := offline.ParseRaw(q.Text, q.BodyCRLF)
	if err != nil {
		return sandboxTraceAnswer{}, sandboxErr(http.StatusBadRequest, "request %q can't be read: %v", q.Name, err)
	}
	rec.RemoteAddr = q.Client
	resp, err := readResponse(q.Response)
	if err != nil {
		return sandboxTraceAnswer{}, sandboxErr(http.StatusBadRequest, "request %q: %v", q.Name, err)
	}
	ms, err := s.sandboxSets(mix)
	if err != nil {
		return sandboxTraceAnswer{}, err
	}
	tuning, in, _, _, err := mixTuning(ms.mix.rules, mix, ms.drafts)
	if err != nil {
		return sandboxTraceAnswer{}, err
	}
	release, err := s.test.takeSlot(ctx)
	if err != nil {
		return sandboxTraceAnswer{}, err
	}
	defer release()

	start := time.Now()
	tr := &engine.Trace{Only: in}
	out, record := runOneMix(ms.mix, tuning, rec, resp, tr)
	took := time.Since(start)
	ids := runAsIDS(ms.disk, rec, resp)
	a := sandboxTraceAnswer{Index: index, Row: sandboxRow{Name: q.Name, Mix: &out, IDS: &ids}, Findings: record.Findings, BuildUp: []sandboxPoints{},
		Trace: tr.Rules, Read: newTestRead(httpmodel.NewWith(rec, ms.mix.parsing)), Millis: float64(took.Microseconds()) / 1000}
	if a.Findings == nil {
		a.Findings = []result.Finding{}
	}
	if a.Trace == nil {
		a.Trace = []engine.RuleTrace{}
	}
	a.Row.Met, a.Row.Missed = expectation(q, out, in)
	msgs := map[int]string{}
	for _, st := range ms.mix.rules.Statuses() {
		msgs[st.ID] = st.Msg
	}
	for _, r := range tr.Rules {
		if r.Outcome == engine.TraceMatched && r.Score != 0 {
			a.BuildUp = append(a.BuildUp, sandboxPoints{ID: r.ID, Msg: msgs[r.ID], Score: r.Score})
		}
	}
	return a, nil
}

// mixOf reads one of the user's mixes for a handler; it writes the error.
func (s *Server) mixOf(w http.ResponseWriter, r *http.Request) (sandboxMix, bool) {
	sf, err := s.sandbox.read(s.sandboxUser(r))
	if err != nil {
		s.writeTestError(w, sandboxErr(http.StatusInternalServerError, "your mixes can't be read: %v", err))
		return sandboxMix{}, false
	}
	i := sf.find(r.PathValue("id"))
	if i < 0 {
		s.writeTestError(w, sandboxErr(http.StatusNotFound, "you have no mix %q", r.PathValue("id")))
		return sandboxMix{}, false
	}
	return sf.Mixes[i], true
}

// apiSandboxCatalogue lists the rules a mix can hold and those that
// always run.
func (s *Server) apiSandboxCatalogue(w http.ResponseWriter, r *http.Request) {
	mix, ok := s.mixOf(w, r)
	if !ok {
		return
	}
	cat, err := s.sandboxCatalogue(mix)
	if err != nil {
		s.writeTestError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, cat)
}

// apiSandboxRun runs a mix's requests.
func (s *Server) apiSandboxRun(w http.ResponseWriter, r *http.Request) {
	mix, ok := s.mixOf(w, r)
	if !ok || !s.tokenLimit(w, s.who(r), limitHeavy) {
		return
	}
	a, err := s.runMix(r.Context(), mix)
	if err != nil {
		s.writeTestError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, a)
}

// apiSandboxTrace traces one request of a mix.
func (s *Server) apiSandboxTrace(w http.ResponseWriter, r *http.Request) {
	mix, ok := s.mixOf(w, r)
	if !ok || !s.tokenLimit(w, s.who(r), limitHeavy) {
		return
	}
	var in struct {
		Request int `json:"request"`
	}
	if err := readJSON(w, r, maxAdminBody, &in); err != nil {
		badRequest(w, err)
		return
	}
	a, err := s.traceMix(r.Context(), mix, in.Request)
	if err != nil {
		s.writeTestError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, a)
}
