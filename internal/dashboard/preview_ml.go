package dashboard

// The ML layer in the preview of a change (section 6.4 of
// docs/ml/build-plan-ml-layer.md). Every request record of a run with an
// ML layer holds the request's score, the field it came from and the side
// rules' hits, so what a change of the mode, the threshold or the
// exceptions does to the requests recorded can be worked out from them.
// What a lower threshold finds in requests that were not recorded comes
// from the score histograms of the counts records, as a range.

import (
	"fmt"
	"math"
	"slices"
	"sort"
	"time"

	"github.com/EfeSipahi/ids-system/internal/config"
	"github.com/EfeSipahi/ids-system/internal/profile"
)

// mlState is a configuration's ML layer: its model, the model's threshold
// and the policy's mode.
type mlState struct {
	model     string
	threshold float64
	mode      string
}

// mlTuning is an application's ML settings, from its profile.
type mlTuning struct {
	mode      string   // "" for the policy's
	threshold *float64 // nil for the model's
	profile   *profile.Profile
	// exceptions are the keys of its ML exceptions.
	exceptions []string
}

// newMLState opens a configuration's ML layer, or gives nil without one.
func newMLState(p *config.Product) (*mlState, error) {
	l, err := p.OpenML()
	if err != nil || l == nil {
		return nil, err
	}
	return &mlState{model: l.Main.ID(), threshold: l.Main.Manifest.Threshold, mode: l.Mode}, nil
}

// newMLTuning is an application's ML settings.
func newMLTuning(p *profile.Profile) mlTuning {
	t := mlTuning{profile: p}
	if m := p.ML; m != nil {
		t.mode, t.threshold = m.Mode, m.Threshold
		for _, ex := range m.Exceptions {
			t.exceptions = append(t.exceptions, mlExceptionKey(ex))
		}
	}
	return t
}

// mlMode is the ML mode in force for an application, "" without a layer.
func (st *state) mlMode(app string) string {
	if st.ml == nil {
		return ""
	}
	if t := st.apps[app]; t != nil && t.ml.mode != "" {
		return t.ml.mode
	}
	return st.ml.mode
}

// mlThreshold is the ML threshold in force for an application.
func (st *state) mlThreshold(app string) float64 {
	if t := st.apps[app]; t != nil && t.ml.threshold != nil {
		return *t.ml.threshold
	}
	return st.ml.threshold
}

// mlFinds reports whether the ML layer finds a record's request under the
// state: the mode for its application is not off, and its score is over
// the threshold in force, or a side rule hit, on a field no exception
// skips; alert when the mode is alert as well. known is false when the
// record can't tell: it has no ML section where the state has a layer
// (made while the layer was off, or before it), or another model scored
// it.
func (st *state) mlFinds(e *entry, app string) (found, alert, known bool) {
	mode := st.mlMode(app)
	if mode == "" || mode == profile.MLOff {
		return false, false, true
	}
	if e.ml == nil || e.ml.model != st.ml.model {
		return false, false, false
	}
	var skip func(location, name string) bool
	if t := st.apps[app]; t != nil && t.ml.profile != nil {
		skip = t.ml.profile.MLSkip(e.path)
	}
	skipped := func(location, name string) bool { return skip != nil && skip(location, name) }
	if s := e.ml.score; s != nil && *s > st.mlThreshold(app) && !skipped(e.ml.field.Location, e.ml.field.Name) {
		found = true
	}
	for _, f := range e.ml.hits {
		if !skipped(f.Location, f.Name) {
			found = true
		}
	}
	return found, found && mode == profile.MLAlert, true
}

// mlUntested names what the changes do to the ML layer that the records
// can't tell.
func mlUntested(old, now *state) []string {
	var out []string
	switch {
	case old.ml == nil && now.ml != nil:
		out = append(out, fmt.Sprintf("The ML layer starts with %s: the records have no ML scores, so what it would find can't be told from them. Try it as a try model first, or on request files with Analyse files.", now.ml.model))
	case old.ml != nil && now.ml != nil && old.ml.model != now.ml.model:
		out = append(out, fmt.Sprintf("The ML model changes from %s to %s: the records hold the scores of %s, so what %s would find can't be told from them. Its results as a try model show it.", old.ml.model, now.ml.model, old.ml.model, now.ml.model))
	}
	if old.ml == nil || now.ml == nil || old.ml.model != now.ml.model {
		return out
	}
	var more []string
	for name, t := range now.apps {
		o := old.apps[name]
		if o == nil {
			continue
		}
		who := name
		if name == profile.NoApplication {
			who = "requests of no application"
		}
		if old.mlMode(name) == profile.MLOff && now.mlMode(name) != profile.MLOff {
			more = append(more, fmt.Sprintf("The ML layer starts for %s: records made while it was off have no ML score, so what it finds in them can't be told.", who))
		}
		if from, to := old.mlThreshold(name), now.mlThreshold(name); to < from {
			more = append(more, fmt.Sprintf("The ML threshold for %s goes down from %s to %s: a request between the two without another finding has no record. The threshold preview counts such requests from the score histograms.", who, formatThreshold(from), formatThreshold(to)))
		}
		if slices.ContainsFunc(t.ml.exceptions, func(k string) bool { return !slices.Contains(o.ml.exceptions, k) }) {
			more = append(more, fmt.Sprintf("A new ML exception for %s skips a field: where a record's score came from that field, the record does not hold the score of the request's other fields, so it counts as no longer found by the model.", who))
		}
	}
	sort.Strings(more)
	return append(out, more...)
}

// mlThresholdChange is an application's ML threshold before and after the
// changes, for the threshold preview.
type mlThresholdChange struct {
	app, model string
	from, to   float64
}

// mlThresholdPreview is what an application's new ML threshold would find
// in the last hour, day and week (section 6.4 of
// docs/ml/build-plan-ml-layer.md).
type mlThresholdPreview struct {
	Application string  `json:"application"`
	Model       string  `json:"model"`
	From        float64 `json:"from"`
	To          float64 `json:"to"`
	// Periods are the last 1 hour, 24 hours and 7 days.
	Periods []mlPeriod `json:"periods"`
}

// mlPeriod is one period of the threshold preview. Scored counts the
// application's requests the model scored, from the histograms; Now those
// over the threshold in force, from the records. Low and High bound those
// over the new threshold: equal when it is not lower than the threshold
// in force, as every request over it has a record; else the requests
// between the two come from the histograms, whose bins are 0.25 wide.
type mlPeriod struct {
	Period string `json:"period"`
	Scored int    `json:"scored"`
	Now    int    `json:"now"`
	Low    int    `json:"low"`
	High   int    `json:"high"`
	Exact  bool   `json:"exact"`
}

// mlPeriods are the periods of the threshold preview.
var mlPeriods = []struct {
	name string
	d    time.Duration
}{{"1h", time.Hour}, {"24h", 24 * time.Hour}, {"7d", 7 * 24 * time.Hour}}

// mlThresholdPreview works out the threshold preview from the records and
// the histograms of the runs of the same model.
func (s *store) mlThresholdPreview(c mlThresholdChange, now time.Time) *mlThresholdPreview {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := &mlThresholdPreview{Application: c.app, Model: c.model, From: c.from, To: c.to, Periods: []mlPeriod{}}
	runs := map[string]bool{}
	for run, st := range s.starts {
		if st.ML != nil && st.ML.Model == c.model {
			runs[run] = true
		}
	}
	for _, period := range mlPeriods {
		since := now.Add(-period.d)
		p := mlPeriod{Period: period.name, Exact: c.to >= c.from}
		over := 0 // records over the higher of the two thresholds
		for _, e := range s.entries {
			if e.ml == nil || e.ml.model != c.model || e.ml.score == nil || e.time.Before(since) || !sameApp(e.app, c.app) {
				continue
			}
			score := *e.ml.score
			if score > c.from {
				p.Now++
			}
			if score > math.Max(c.from, c.to) {
				over++
			}
		}
		low, high := 0, 0
		for _, ce := range s.counts {
			if !runs[ce.Run] || ce.From.Before(since) {
				continue
			}
			h := ce.MLScores[c.app]
			if h == nil {
				continue
			}
			p.Scored += h.Under + h.Over
			end := h.From + float64(len(h.Bins))*h.Width
			for i, n := range h.Bins {
				p.Scored += n
				a := h.From + float64(i)*h.Width
				b := a + h.Width
				// The bin [a, b) against the scores between the two
				// thresholds, (to, from].
				if a > c.to && b <= c.from {
					low += n
				}
				if a <= c.from && b > c.to {
					high += n
				}
			}
			if c.to < h.From {
				high += h.Under
			}
			if c.from >= end {
				high += h.Over
			}
		}
		p.Low, p.High = over, over
		if !p.Exact {
			p.Low, p.High = over+low, over+high
		}
		out.Periods = append(out.Periods, p)
	}
	return out
}
