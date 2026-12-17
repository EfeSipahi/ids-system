package record

import (
	"math"
	"strings"

	"github.com/EfeSipahi/ids-system/internal/httpmodel"
	"github.com/EfeSipahi/ids-system/internal/ml"
	"github.com/EfeSipahi/ids-system/internal/ml/lorica"
	"github.com/EfeSipahi/ids-system/internal/result"
)

// ML is a request record's "ml" section (result.ML); the record masks its
// request content as a CRS finding's (ML6).
type ML = result.ML

// MLTry is the try model's part of a record.
type MLTry = result.MLTry

// How far the ML layer read a request.
const (
	InspectedComplete = result.InspectedComplete
	InspectedPartly   = result.InspectedPartly
)

// IssuePartML is the part of an analysis issue that the ML layer raises.
const IssuePartML = result.IssuePartML

// StartML is the start record's "ml" section: the model's facts, which the
// request records only name (choice 4 of the build plan).
type StartML struct {
	Model     string       `json:"model"`
	Engine    string       `json:"engine"`
	SHA256    string       `json:"sha256"`
	Threshold float64      `json:"threshold"`
	Mode      string       `json:"mode"`
	MaxChars  int          `json:"max_chars"`
	Try       *StartMLTry  `json:"try,omitempty"`
	Histogram ml.Histogram `json:"histogram"`
}

// StartMLTry is the try model's facts.
type StartMLTry struct {
	Model     string       `json:"model"`
	Engine    string       `json:"engine"`
	SHA256    string       `json:"sha256"`
	Threshold float64      `json:"threshold"`
	Histogram ml.Histogram `json:"histogram"`
}

// MLHistogram counts the ML scores of all the requests of an application in
// a counts period (ML4), so a threshold can be tried on all traffic (ML5).
type MLHistogram struct {
	From  float64 `json:"from"`
	Width float64 `json:"width"`
	// Bins[i] counts the scores from From+i×Width, included, to the next.
	Bins     []int `json:"bins"`
	Under    int   `json:"under"`
	Over     int   `json:"over"`
	Unscored int   `json:"unscored"`
}

// WithML returns the engine with the ML layer's model named in every
// request record; l nil leaves it as it is.
func (e Engine) WithML(l *ml.Layer) Engine {
	if l != nil {
		e.Model = l.Main.ID()
		e.ml = l
	}
	return e
}

func startML(l *ml.Layer) *StartML {
	if l == nil {
		return nil
	}
	m := l.Main.Manifest
	s := &StartML{Model: l.Main.ID(), Engine: m.Engine, SHA256: l.Main.SHA256, Threshold: m.Threshold,
		Mode: l.Mode, MaxChars: l.MaxChars, Histogram: m.Histogram}
	if l.Try != nil {
		t := l.Try.Manifest
		s.Try = &StartMLTry{Model: l.Try.ID(), Engine: t.Engine, SHA256: l.Try.SHA256, Threshold: t.Threshold, Histogram: t.Histogram}
	}
	return s
}

// add counts one score.
func (h *MLHistogram) add(r ml.Result) {
	switch {
	case !r.Scored:
		h.Unscored++
	case r.Score < h.From:
		h.Under++
	default:
		i := int(math.Floor((r.Score - h.From) / h.Width))
		if i >= len(h.Bins) {
			h.Over++
		} else {
			h.Bins[i]++
		}
	}
}

func histogramFor(m map[string]*MLHistogram, app string, spec ml.Histogram) *MLHistogram {
	h, ok := m[app]
	if !ok {
		h = &MLHistogram{From: spec.From, Width: spec.Width, Bins: make([]int, spec.Bins())}
		m[app] = h
	}
	return h
}

// addML counts a request's ML scores for its application.
func (c *Counts) addML(app string, o *ml.Outcome, l *ml.Layer) {
	if o == nil || l == nil {
		return
	}
	if c.MLScores == nil {
		c.MLScores = map[string]*MLHistogram{}
	}
	histogramFor(c.MLScores, app, l.Main.Manifest.Histogram).add(o.Result)
	if o.Try != nil && l.Try != nil {
		if c.MLTryScores == nil {
			c.MLTryScores = map[string]*MLHistogram{}
		}
		histogramFor(c.MLTryScores, app, l.Try.Manifest.Histogram).add(o.Try.Result)
	}
}

// mlPlace gives a field the place a CRS finding would have for it, such
// as REQUEST_COOKIES:sid or ARGS:json.items.0.cvc, so that the masker
// judges both the same; "" for the fields that have no such place.
func mlPlace(f ml.Field) string {
	switch f.Location {
	case lorica.LocCookie:
		return "REQUEST_COOKIES:" + f.Name
	case lorica.LocHeader:
		return "REQUEST_HEADERS:" + f.Name
	case lorica.LocQuery, lorica.LocBodyForm, lorica.LocRefererQuery:
		return "ARGS:" + f.Name
	case lorica.LocBodyJSON:
		return "ARGS:json." + jsonArgsName(f.Name)
	}
	return ""
}

// jsonArgsName turns Lorica's JSON path, such as items[0].cvc, into the
// IDS's ARGS name, items.0.cvc.
func jsonArgsName(path string) string {
	r := strings.NewReplacer("[", ".", "]", "")
	return r.Replace(path)
}

// mlSection builds a record's ml section. Request content in it (names,
// grams, the excerpt) passes the same masking as a CRS finding's, and the
// explanation is masked whole when its field is a secret place or holds a
// secret value: the model reads a value decoded, lower-cased and from
// base64, forms of a secret that the masker would not know.
func (b builder) mlSection(req *httpmodel.Request, o *ml.Outcome, s secrets) *ML {
	r := o.Result
	m := &ML{Model: o.Model, Mode: o.Mode, Threshold: o.Threshold, Exceeded: o.Exceeded, Inspected: InspectedComplete}
	if r.Partly != "" {
		m.Inspected, m.Reason = InspectedPartly, r.Partly
	}
	if r.Scored {
		score := r.Score
		m.Score = &score
		f := b.mlField(r.Field, s)
		m.Field = &f
		grams, excerpt := r.Explain()
		place := mlPlace(r.Field)
		if place != "" && b.secretLocation(place) || mlHoldsSecret(req, r.Field, s) {
			m.Masked, m.Excerpt = true, Masked
		} else {
			text := s.text
			if r.Field.Location == lorica.LocBodyRaw {
				text = s.wholeText
			}
			for _, g := range grams {
				m.Grams = append(m.Grams, ml.Gram{Text: text(g.Text, maxShortText), Share: g.Share})
			}
			m.Excerpt = text(excerpt, maxMatched)
		}
	}
	m.Rules = b.mlRules(r.Rules, s)
	for _, f := range r.Skipped {
		m.Skipped = append(m.Skipped, b.mlField(f, s))
	}
	if t := o.Try; t != nil {
		mt := &MLTry{Model: t.Model, Threshold: t.Threshold, Exceeded: t.Exceeded, Rules: b.mlRules(t.Result.Rules, s)}
		if t.Result.Scored {
			score := t.Result.Score
			f := b.mlField(t.Result.Field, s)
			mt.Score, mt.Field = &score, &f
		}
		m.Try = mt
	}
	return m
}

// mlHoldsSecret reports whether a field of the request, as Lorica splits
// it, holds a secret value; a whole raw body counts the short ones too, as
// a CRS finding on REQUEST_BODY does. It holds when the request has a
// secret and the field is not found.
func mlHoldsSecret(req *httpmodel.Request, f ml.Field, s secrets) bool {
	if s.replacer == nil && s.whole == nil {
		return false
	}
	clean := s.clean
	if f.Location == lorica.LocBodyRaw {
		clean = s.cleanWhole
	}
	found := false
	for _, lf := range lorica.Split(&req.Received) {
		if lf.Location == f.Location && lf.Name == f.Name {
			found = true
			if clean(lf.Value) != lf.Value {
				return true
			}
		}
	}
	// A field the splitter does not give is another engine's: its text
	// can't be checked, so it is masked.
	return !found
}

func (b builder) mlField(f ml.Field, s secrets) ml.Field {
	f.Name = s.text(f.Name, maxHeaderName)
	return f
}

func (b builder) mlRules(hits []ml.RuleHit, s secrets) []ml.RuleHit {
	var out []ml.RuleHit
	for _, h := range hits {
		if h.Field != nil {
			f := b.mlField(*h.Field, s)
			h.Field = &f
		}
		out = append(out, h)
	}
	return out
}

// mlIssue adds the ML layer's issue to a record's analysis.
func mlIssue(a *result.Analysis, o *ml.Outcome) { result.MLIssue(a, o) }

// mlPartly reports whether the ML layer read the request only partly.
func mlPartly(o *ml.Outcome) bool {
	return o != nil && o.Result.Partly != ""
}
