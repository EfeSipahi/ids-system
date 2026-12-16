// Package ngramlr is the engine "ngram-logreg": a logistic regression on
// hashed character n-grams of each field, as Lorica's baseline models
// (model_features.py, train_model.py). It reads its settings from the
// package's model.json, so a retrained model of the same kind is only a new
// package (decision ML1). The arithmetic follows scikit-learn and scipy to
// the bit, so the scores are Lorica's (docs/ml/build-plan-ml-layer.md,
// section 3, item 9).
package ngramlr

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/EfeSipahi/ids-system/internal/httpmodel"
	"github.com/EfeSipahi/ids-system/internal/ml"
	"github.com/EfeSipahi/ids-system/internal/ml/lorica"
	"github.com/EfeSipahi/ids-system/internal/ml/pytext"
	"github.com/EfeSipahi/ids-system/internal/ml/rules"
)

// Name is the engine's name in model.json.
const Name = "ngram-logreg"

func init() { ml.Register(engine{}) }

type engine struct{}

func (engine) Name() string { return Name }

// settings are model.json's "settings" for this engine.
type settings struct {
	Weights struct {
		Count int     `json:"count"`
		Bias  float64 `json:"bias"`
	} `json:"weights"`
	FeatureVersion int      `json:"feature_version"`
	Normalisation  int      `json:"normalisation"`
	HashColumns    int      `json:"hash_columns"`
	Ngrams         [2]int   `json:"ngrams"`
	MaxChars       int      `json:"max_chars"`
	Head           int      `json:"head"`
	Tail           int      `json:"tail"`
	MinChars       int      `json:"min_chars"`
	Base64         bool     `json:"base64"`
	HeaderOption   string   `json:"header_option"`
	Locations      []string `json:"locations"`
}

// extraColumns is model_features.EXTRA_COLUMNS of feature version 2: three
// for the decoding passes and one for the length.
const extraColumns = 4

// Model is a loaded package of this engine.
type Model struct {
	w        []float32
	bias     float64
	nHash    int
	lo, hi   int
	locIndex map[string]int
	nLoc     int
	cut      lorica.Cut
	minChars int
	base64   bool
	path     *rules.PathRules
	deser    bool
	pool     sync.Pool
}

func (engine) Load(p *ml.Package) (ml.Model, error) {
	var s settings
	dec := json.NewDecoder(bytes.NewReader(p.Manifest.Settings))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("settings: %w", err)
	}
	if err := s.check(); err != nil {
		return nil, err
	}
	m := &Model{
		bias: s.Weights.Bias, nHash: s.HashColumns, lo: s.Ngrams[0], hi: s.Ngrams[1],
		locIndex: map[string]int{}, nLoc: len(s.Locations),
		cut:      lorica.Cut{Max: s.MaxChars, Head: s.Head, Tail: s.Tail},
		minChars: s.MinChars, base64: s.Base64,
	}
	for i, l := range s.Locations {
		m.locIndex[l] = i
	}
	raw, err := os.ReadFile(filepath.Join(p.Dir, "weights.f32"))
	if err != nil {
		return nil, err
	}
	if len(raw) != 4*s.Weights.Count {
		return nil, fmt.Errorf("weights.f32 holds %d bytes; settings give %d weights", len(raw), s.Weights.Count)
	}
	m.w = make([]float32, s.Weights.Count)
	for i := range m.w {
		m.w[i] = math.Float32frombits(binary.LittleEndian.Uint32(raw[4*i:]))
	}
	if err := m.loadRules(p); err != nil {
		return nil, err
	}
	if err := m.checkVectors(p); err != nil {
		return nil, err
	}
	return m, nil
}

func (s *settings) check() error {
	switch {
	case s.FeatureVersion != 2:
		return fmt.Errorf("feature version %d; this IDS knows 2", s.FeatureVersion)
	case s.Normalisation != lorica.NormVersion3:
		return fmt.Errorf("the model needs normalisation %d; this IDS knows %d", s.Normalisation, lorica.NormVersion3)
	case s.HeaderOption != "C":
		return fmt.Errorf("header option %q; this IDS scores every header (C)", s.HeaderOption)
	case s.HashColumns < 1<<10 || s.HashColumns > 1<<24:
		return fmt.Errorf("hash_columns %d is out of range", s.HashColumns)
	case s.Ngrams[0] < 1 || s.Ngrams[1] < s.Ngrams[0] || s.Ngrams[1] > 8:
		return fmt.Errorf("ngrams %v is not a range within 1 to 8", s.Ngrams)
	case s.MaxChars < 16 || s.Head < 0 || s.Tail < 0 || s.Head+s.Tail != s.MaxChars:
		return errors.New("max_chars must be head + tail")
	case s.MinChars < 0:
		return errors.New("min_chars is negative")
	case s.Weights.Count != s.HashColumns+len(s.Locations)+extraColumns:
		return fmt.Errorf("%d weights; hash columns, locations and extra columns make %d", s.Weights.Count, s.HashColumns+len(s.Locations)+extraColumns)
	}
	known := slices.Clone(lorica.Locations)
	got := slices.Clone(s.Locations)
	slices.Sort(known)
	slices.Sort(got)
	if !slices.Equal(known, got) {
		return fmt.Errorf("locations %v; this IDS splits requests into %v", s.Locations, lorica.Locations)
	}
	return nil
}

type ruleRef struct {
	Version int    `json:"version"`
	File    string `json:"file,omitempty"`
}

func (m *Model) loadRules(p *ml.Package) error {
	for name, raw := range p.Manifest.Rules {
		var ref ruleRef
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&ref); err != nil {
			return fmt.Errorf("rule %s: %w", name, err)
		}
		switch name {
		case ml.RulePath:
			if ref.File == "" || ref.File != filepath.Base(ref.File) {
				return errors.New("rule path: give its file in the package")
			}
			pr, err := rules.LoadPath(filepath.Join(p.Dir, ref.File))
			if err != nil {
				return err
			}
			if pr.Version != ref.Version {
				return fmt.Errorf("rule path: model.json gives version %d, its file %d", ref.Version, pr.Version)
			}
			m.path = pr
		case ml.RuleDeser:
			if ref.Version != rules.DeserVersion {
				return fmt.Errorf("rule deser: version %d; this IDS has %d", ref.Version, rules.DeserVersion)
			}
			m.deser = true
		default:
			return fmt.Errorf("rule %s: this IDS does not have it", name)
		}
	}
	return nil
}

// scratch is the memory of one scoring, reused through a pool.
type scratch struct {
	starts []int
	cols   []int
	tmp    []int
	counts []colCount
}

type colCount struct {
	col   int
	count float32
}

// featureText is the text whose n-grams are counted: scikit-learn's char
// analyser first turns each run of two or more white-space characters into
// one space (_white_spaces); after normalisation version 3 such a run is
// left only where a long value was cut.
func featureText(norm string) string {
	prev := false
	for _, r := range norm {
		sp := pytext.IsSpace(r)
		if sp && prev {
			return collapse(norm)
		}
		prev = sp
	}
	return norm
}

func collapse(s string) string {
	var b strings.Builder
	runes := []rune(s)
	for i := 0; i < len(runes); {
		if pytext.IsSpace(runes[i]) && i+1 < len(runes) && pytext.IsSpace(runes[i+1]) {
			j := i
			for j < len(runes) && pytext.IsSpace(runes[j]) {
				j++
			}
			b.WriteByte(' ')
			i = j
			continue
		}
		b.WriteRune(runes[i])
		i++
	}
	return b.String()
}

// columns hashes the n-grams of text into s.cols, sorted.
func (m *Model) columns(s *scratch, text string) {
	starts := s.starts[:0]
	for i := range text {
		starts = append(starts, i)
	}
	n := len(starts)
	starts = append(starts, len(text))
	cols := s.cols[:0]
	for k := m.lo; k <= m.hi && k <= n; k++ {
		for i := 0; i+k <= n; i++ {
			cols = append(cols, column(text[starts[i]:starts[i+k]], m.nHash))
		}
	}
	s.starts = starts
	if cap(s.tmp) < len(cols) {
		s.tmp = make([]int, len(cols))
	}
	s.cols = radixSort(cols, s.tmp[:len(cols)], m.nHash)
}

// score is decision_function of one (location, value) entry, given its
// normalised text and passes.
func (m *Model) score(s *scratch, loc string, norm string, passes, rawLen int) float64 {
	m.columns(s, featureText(norm))
	counts := s.counts[:0]
	var sum float64
	cols := s.cols
	for i := 0; i < len(cols); {
		j := i + 1
		for j < len(cols) && cols[j] == cols[i] {
			j++
		}
		c := float32(j - i)
		counts = append(counts, colCount{cols[i], c})
		sum += float64(c * c)
		i = j
	}
	s.counts = counts
	var z float32
	if sum > 0 {
		norm := math.Sqrt(sum)
		for _, x := range counts {
			// Each product is rounded to float32 before the sum, as scipy
			// does; the conversion also keeps Go from fusing them.
			z += float32(float32(float64(x.count)/norm) * m.w[x.col])
		}
	}
	z += m.w[m.nHash+m.locIndex[loc]]
	z += m.w[m.nHash+m.nLoc+passes]
	z += float32(float32(math.Log1p(float64(rawLen))/8.0) * m.w[m.nHash+m.nLoc+3])
	return float64(z) + m.bias
}

func (m *Model) scratch() *scratch {
	if s, ok := m.pool.Get().(*scratch); ok {
		return s
	}
	return &scratch{}
}

// ScoreValue scores one (location, value) as Lorica's score_fields does.
func (m *Model) ScoreValue(loc, value string) float64 {
	s := m.scratch()
	defer m.pool.Put(s)
	norm, passes := lorica.Normalize(value, lorica.NormVersion3, m.cut)
	return m.score(s, loc, norm, passes, utf8.RuneCountInString(value))
}

// Score is the contract's Score: the request split into Lorica's fields.
func (m *Model) Score(rec *httpmodel.Received, opt ml.Options) ml.Result {
	return m.ScoreFields(lorica.Split(rec), opt)
}

type entry struct {
	field  int
	b64    bool
	value  string
	norm   string
	passes int
}

// ScoreFields scores a request's fields as Lorica's main system does: each
// value of min_chars or more and its base64 text, each distinct (location,
// value) once, the highest score, the later field at equal scores; and the
// two side rules.
func (m *Model) ScoreFields(fields []lorica.Field, opt ml.Options) ml.Result {
	res, _ := m.ScoreFieldsTop(fields, opt)
	return res
}

// ScoreFieldsTop is ScoreFields that also gives the normalised text of the
// top entry, which Lorica's score files hold (top_value_C, its first 200
// characters); tools/ml-check compares it.
func (m *Model) ScoreFieldsTop(fields []lorica.Field, opt ml.Options) (ml.Result, string) {
	var res ml.Result
	s := m.scratch()
	defer m.pool.Put(s)
	skipped := make([]bool, len(fields))
	type cached struct {
		score float64
		norm  string
	}
	scores := map[[2]string]cached{}
	used, stopped := 0, false
	var best entry
	bestScore := math.Inf(-1)
	for i, f := range fields {
		if opt.Skip != nil && opt.Skip(f.Location, f.Name) {
			skipped[i] = true
			res.Skipped = append(res.Skipped, ml.Field{Location: f.Location, Name: f.Name})
			continue
		}
		if lorica.Short(f.Value, m.minChars) {
			continue
		}
		values := []entry{{field: i, value: f.Value}}
		if m.base64 {
			if t, ok := lorica.Base64Text(f.Value); ok && !lorica.Short(t, m.minChars) {
				values = append(values, entry{field: i, value: t, b64: true})
			}
		}
		for _, e := range values {
			key := [2]string{f.Location, e.value}
			c, ok := scores[key]
			if !ok {
				if stopped {
					continue
				}
				norm, passes := lorica.Normalize(e.value, lorica.NormVersion3, m.cut)
				n := utf8.RuneCountInString(norm)
				if opt.MaxChars > 0 && used+n > opt.MaxChars {
					stopped = true
					res.Partly = fmt.Sprintf("the ML layer's budget of %d characters was used before the request's end", opt.MaxChars)
					continue
				}
				used += n
				c = cached{m.score(s, f.Location, norm, passes, utf8.RuneCountInString(e.value)), norm}
				scores[key] = c
			}
			if c.score >= bestScore {
				bestScore = c.score
				e.norm = c.norm
				best = e
			}
		}
	}
	if !math.IsInf(bestScore, -1) {
		res.Scored, res.Score = true, bestScore
		f := fields[best.field]
		res.Field = ml.Field{Location: f.Location, Name: f.Name, Base64: best.b64}
		loc, norm := f.Location, best.norm
		res.SetExplain(func() ([]ml.Gram, string) { return m.explain(loc, norm) })
	}
	res.Rules = m.sideRules(fields, skipped)
	return res, best.norm
}

// sideRules are path_rules.request_match and deser_rules.request_scan.
func (m *Model) sideRules(fields []lorica.Field, skipped []bool) []ml.RuleHit {
	var hits []ml.RuleHit
	if m.path != nil {
		for i, f := range fields {
			if skipped[i] || f.Location != lorica.LocPath {
				continue
			}
			if name := m.path.Match(f.Value); name != "" {
				hits = append(hits, ml.RuleHit{Rule: ml.RulePath, Name: name})
				break
			}
		}
	}
	if m.deser {
		for i, f := range fields {
			if skipped[i] {
				continue
			}
			if o, ok := rules.Match(f.Value); ok {
				hits = append(hits, ml.RuleHit{Rule: ml.RuleDeser, Format: o.Format, Check: o.Check, Decoding: o.Decoding,
					Field: &ml.Field{Location: f.Location, Name: f.Name}})
				break
			}
		}
	}
	return hits
}

// MaxGrams is how many n-grams an explanation gives (ML6).
const MaxGrams = 8

// ExcerptBytes is the most an excerpt holds (ML6).
const ExcerptBytes = 200

// explain gives the n-grams of a field's normalised text that raised its
// score most: each distinct n-gram's weight × count / norm, as Lorica's lab
// does; and an excerpt of the text around the strongest.
func (m *Model) explain(loc, norm string) ([]ml.Gram, string) {
	text := featureText(norm)
	runes := []rune(text)
	counts := map[string]int{}
	colCount := map[int]float64{}
	for k := m.lo; k <= m.hi && k <= len(runes); k++ {
		for i := 0; i+k <= len(runes); i++ {
			g := string(runes[i : i+k])
			counts[g]++
			colCount[column(g, m.nHash)]++
		}
	}
	var sum float64
	for _, c := range colCount {
		sum += c * c
	}
	if sum == 0 {
		return nil, ""
	}
	n := math.Sqrt(sum)
	grams := make([]ml.Gram, 0, len(counts))
	for g, c := range counts {
		share := float64(m.w[column(g, m.nHash)]) * float64(c) / n
		if share > 0 {
			grams = append(grams, ml.Gram{Text: g, Share: share})
		}
	}
	sort.Slice(grams, func(i, j int) bool {
		if grams[i].Share != grams[j].Share {
			return grams[i].Share > grams[j].Share
		}
		return grams[i].Text < grams[j].Text
	})
	if len(grams) > MaxGrams {
		grams = grams[:MaxGrams]
	}
	excerpt := text
	if len(grams) > 0 && len(text) > ExcerptBytes {
		at := max(0, strings.Index(text, grams[0].Text))
		start := max(0, at-(ExcerptBytes-len(grams[0].Text))/2)
		end := min(len(text), start+ExcerptBytes)
		start = max(0, end-ExcerptBytes)
		for start > 0 && !utf8.RuneStart(text[start]) {
			start++
		}
		for end < len(text) && !utf8.RuneStart(text[end]) {
			end--
		}
		excerpt = text[start:end]
	}
	return grams, excerpt
}
