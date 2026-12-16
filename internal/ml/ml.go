// Package ml is the IDS's ML layer as a module (decision ML1 of
// docs/ml/development-plan-ml-layer.md): a fixed contract between the IDS
// and a model, model packages chosen by name and version, and engines that
// run them. Records, alerts, the dashboard, exceptions and thresholds use
// only this contract, so a new model is a new package, and a new kind of
// model a new engine, without changes elsewhere.
package ml

import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"

	"github.com/EfeSipahi/ids-system/internal/httpmodel"
)

// A Field names a field of a request: its location (such as query or
// cookie) and its name, if it has one. Base64 marks the readable text
// inside the field's base64, which a model may score as one more value of
// the field.
type Field struct {
	Location string `json:"location"`
	Name     string `json:"name,omitempty"`
	Base64   bool   `json:"base64,omitempty"`
}

// A Gram is part of an explanation: a piece of text and how much it added
// to the score.
type Gram struct {
	Text  string
	Share float64
}

// MarshalJSON writes a Gram as [text, share], with the share to 3 decimals.
func (g Gram) MarshalJSON() ([]byte, error) {
	share := math.Round(g.Share*1000) / 1000
	return json.Marshal([]any{g.Text, json.Number(strconv.FormatFloat(share, 'f', -1, 64))})
}

// UnmarshalJSON reads [text, share].
func (g *Gram) UnmarshalJSON(b []byte) error {
	var pair []json.RawMessage
	if err := json.Unmarshal(b, &pair); err != nil || len(pair) != 2 {
		return fmt.Errorf("a gram is [text, share], not %s", b)
	}
	if err := json.Unmarshal(pair[0], &g.Text); err != nil {
		return err
	}
	return json.Unmarshal(pair[1], &g.Share)
}

// A RuleHit is what a package's side rule found: for v6 the sensitive-path
// rule (Name is the pattern) or the deserialization rule (Format, Check,
// Decoding and the Field).
type RuleHit struct {
	Rule     string `json:"rule"`
	Name     string `json:"name,omitempty"`
	Format   string `json:"format,omitempty"`
	Check    string `json:"check,omitempty"`
	Decoding string `json:"decoding,omitempty"`
	Field    *Field `json:"field,omitempty"`
}

// The side rules of the v6 package.
const (
	RulePath  = "path"
	RuleDeser = "deser"
)

// Result is all that the rest of the IDS sees of a model's look at one
// request. The threshold, the mode and the masking are the IDS's, not the
// model's.
type Result struct {
	// Scored is false when no field was scored (all too short, skipped or
	// past the budget); Score is then meaningless and the request is never
	// over the threshold.
	Scored bool
	Score  float64
	// Field is where the score came from.
	Field Field
	// Rules are the side rules' hits.
	Rules []RuleHit
	// Partly says why the model read only part of the request, or is "".
	Partly string
	// Skipped are the fields that the application's exceptions skipped.
	Skipped []Field

	explain func() ([]Gram, string)
}

// SetExplain gives the result its explanation, worked out only when asked
// for: most requests get no record (R1), so no explanation is needed.
func (r *Result) SetExplain(f func() ([]Gram, string)) { r.explain = f }

// Explain gives the strongest pieces of text and an excerpt of the field's
// value around them, before masking; nil when the model has none.
func (r *Result) Explain() ([]Gram, string) {
	if r.explain == nil {
		return nil, ""
	}
	return r.explain()
}

// Options are what the IDS decides for a request, not the model.
type Options struct {
	// MaxChars is the budget of characters to score (ML7); 0 is none.
	MaxChars int
	// Skip reports whether an application's exception skips a field
	// (ML8); nil skips nothing.
	Skip func(location, name string) bool
}

// A Model is one loaded package, shared read-only by every worker (M21).
type Model interface {
	Score(rec *httpmodel.Received, opt Options) Result
}

// An Engine runs the models of one kind; model.json's "engine" names it.
type Engine interface {
	Name() string
	// Load reads the package's settings and files and checks the
	// package's vectors of its own kinds. The request vectors, which every
	// engine must pass, are checked by Open after Load.
	Load(p *Package) (Model, error)
}

var engines = map[string]Engine{}

// Register makes an engine available to packages. Engines register in
// their package's init.
func Register(e Engine) {
	if _, dup := engines[e.Name()]; dup {
		panic("ml: engine " + e.Name() + " registered twice")
	}
	engines[e.Name()] = e
}

// EngineNames lists the engines this IDS has.
func EngineNames() []string {
	names := make([]string, 0, len(engines))
	for n := range engines {
		names = append(names, n)
	}
	return names
}
