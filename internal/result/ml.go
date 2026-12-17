package result

import (
	"github.com/EfeSipahi/ids-system/internal/ml"
)

// ML is what the ML layer found in one request: a request record's "ml"
// section and the "ml" of ids-offline's output and the test tab
// (docs/ml/build-plan-ml-layer.md, section 6.1). A record has it below the
// threshold too (ML4).
type ML struct {
	Model string `json:"model"`
	Mode  string `json:"mode"`
	// Score is nil when no field was scored; Exceeded is then false.
	Score     *float64 `json:"score,omitempty"`
	Threshold float64  `json:"threshold"`
	Exceeded  bool     `json:"exceeded"`
	// Field is where the score came from.
	Field *ml.Field `json:"field,omitempty"`
	// Grams are the pieces of text that raised the score most, and Excerpt
	// the field's normalised text around the strongest. In a record, at a
	// secret place, Masked is true, Grams are left out and Excerpt is
	// "[masked]" (ML6); in ids-offline's output and the test tab they are
	// shown only with ShowValues.
	Grams   []ml.Gram `json:"grams,omitempty"`
	Masked  bool      `json:"masked,omitempty"`
	Excerpt string    `json:"excerpt,omitempty"`
	// Rules are the side rules' hits.
	Rules []ml.RuleHit `json:"rules,omitempty"`
	// Skipped are the fields the application's ML exceptions skipped.
	Skipped []ml.Field `json:"skipped,omitempty"`
	// Inspected is InspectedComplete or InspectedPartly, with Reason.
	Inspected string `json:"inspected"`
	Reason    string `json:"reason,omitempty"`
	// Try is the try model's result (ML12); it never makes an alert.
	Try *MLTry `json:"try,omitempty"`
}

// MLTry is the try model's part.
type MLTry struct {
	Model     string       `json:"model"`
	Score     *float64     `json:"score,omitempty"`
	Threshold float64      `json:"threshold"`
	Exceeded  bool         `json:"exceeded"`
	Field     *ml.Field    `json:"field,omitempty"`
	Rules     []ml.RuleHit `json:"rules,omitempty"`
}

// How far the ML layer read a request.
const (
	InspectedComplete = "complete"
	InspectedPartly   = "partly inspected"
)

// NewML describes the ML layer's outcome for ids-offline's output and the
// test tab: names made printable, and the grams and excerpt only with
// opt.ShowValues. It returns nil for a nil outcome.
func NewML(o *ml.Outcome, opt Options) *ML {
	if o == nil {
		return nil
	}
	r := o.Result
	m := &ML{Model: o.Model, Mode: o.Mode, Threshold: o.Threshold, Exceeded: o.Exceeded, Inspected: InspectedComplete}
	if r.Partly != "" {
		m.Inspected, m.Reason = InspectedPartly, r.Partly
	}
	if r.Scored {
		score := r.Score
		f := printableField(r.Field)
		m.Score, m.Field = &score, &f
		if opt.ShowValues {
			grams, excerpt := r.Explain()
			for _, g := range grams {
				m.Grams = append(m.Grams, ml.Gram{Text: Printable(g.Text), Share: g.Share})
			}
			m.Excerpt = Printable(excerpt)
		}
	}
	m.Rules = printableRules(r.Rules)
	for _, f := range r.Skipped {
		m.Skipped = append(m.Skipped, printableField(f))
	}
	if t := o.Try; t != nil {
		mt := &MLTry{Model: t.Model, Threshold: t.Threshold, Exceeded: t.Exceeded, Rules: printableRules(t.Result.Rules)}
		if t.Result.Scored {
			score := t.Result.Score
			f := printableField(t.Result.Field)
			mt.Score, mt.Field = &score, &f
		}
		m.Try = mt
	}
	return m
}

func printableField(f ml.Field) ml.Field {
	f.Name = Printable(f.Name)
	return f
}

func printableRules(hits []ml.RuleHit) []ml.RuleHit {
	var out []ml.RuleHit
	for _, h := range hits {
		if h.Field != nil {
			f := printableField(*h.Field)
			h.Field = &f
		}
		out = append(out, h)
	}
	return out
}

// MLIssue adds the ML layer's issue to an analysis: a request it read only
// partly is not complete (M05).
func MLIssue(a *Analysis, o *ml.Outcome) {
	if o == nil || o.Result.Partly == "" {
		return
	}
	a.Complete = false
	a.Issues = append(a.Issues, Issue{Part: IssuePartML, Message: o.Result.Partly})
}

// IssuePartML is the part of an analysis issue that the ML layer raises.
const IssuePartML = "ml"
