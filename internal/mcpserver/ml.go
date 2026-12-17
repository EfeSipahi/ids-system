package mcpserver

// The ML layer's part of a record, a test and the alerts list (section 6.5
// of docs/ml/build-plan-ml-layer.md). The texts that come from the request
// (the field's name, the excerpt and the pieces of text) are under
// from_request, as every such text of the tools is, and cut as a finding's
// matched value is.

import (
	"github.com/EfeSipahi/ids-system/internal/ml"
)

// AlertML is what the ML layer found in a request.
type AlertML struct {
	Model     string   `json:"model" jsonschema:"the model, such as lorica 6"`
	Mode      string   `json:"mode" jsonschema:"monitor (its finding is recorded, never an alert) or alert (its finding makes the request an alert)"`
	Score     *float64 `json:"score,omitempty" jsonschema:"the request's score: the highest of its fields' scores; left out when no field was scored"`
	Threshold float64  `json:"threshold" jsonschema:"a score over it is the model's finding"`
	Exceeded  bool     `json:"exceeded" jsonschema:"the score is over the threshold"`
	Location  string   `json:"location,omitempty" jsonschema:"where the field that gave the score is: query, body-form, body-json, cookie, header, path and others; give it to an ml_exception"`
	Base64    bool     `json:"base64,omitempty" jsonschema:"the score came from the field's text decoded from base64"`
	Masked    bool     `json:"masked,omitempty" jsonschema:"the field holds a secret, so its text and pieces are not shown"`
	// Rules are the side rules' hits: rules of the model's package, not
	// CRS rules.
	Rules     []MLRuleHit `json:"rules,omitempty" jsonschema:"the side rules of the model that hit: path (a sensitive path, such as a version control folder) or deser (a serialized object)"`
	Skipped   []MLSkipped `json:"skipped,omitempty" jsonschema:"fields the application's ML exceptions skipped"`
	Inspected string      `json:"inspected" jsonschema:"complete, or partly inspected with reason"`
	Reason    string      `json:"reason,omitempty"`
	Try       *MLTry      `json:"try,omitempty" jsonschema:"a second model the IDS runs beside this one to compare; it never makes an alert"`
	// FromRequest holds what the sender wrote.
	FromRequest *MLFromRequest `json:"from_request,omitempty"`
}

// MLRuleHit is one hit of a side rule of the model.
type MLRuleHit struct {
	Rule     string `json:"rule" jsonschema:"path or deser"`
	Name     string `json:"name,omitempty" jsonschema:"for path, the kind of path, such as vcs"`
	Format   string `json:"format,omitempty" jsonschema:"for deser, the format, such as java"`
	Check    string `json:"check,omitempty"`
	Decoding string `json:"decoding,omitempty"`
	Location string `json:"location,omitempty"`
}

// MLSkipped is a field an ML exception skipped. Its name is the
// exception's, from the application's settings.
type MLSkipped struct {
	Location string `json:"location"`
	Name     string `json:"name,omitempty"`
}

// MLTry is the try model's result.
type MLTry struct {
	Model     string   `json:"model"`
	Score     *float64 `json:"score,omitempty"`
	Threshold float64  `json:"threshold"`
	Exceeded  bool     `json:"exceeded"`
	Location  string   `json:"location,omitempty"`
}

// MLFromRequest are the texts of the request the model read.
type MLFromRequest struct {
	FieldName string    `json:"field_name,omitempty" jsonschema:"the name of the field that gave the score, as the request named it"`
	Excerpt   string    `json:"excerpt,omitempty" jsonschema:"the field's text as the model read it: decoded and in lower case, around the pieces that raised the score most"`
	Pieces    []MLPiece `json:"pieces,omitempty" jsonschema:"the pieces of text that raised the score most, strongest first"`
}

// MLPiece is a piece of text and what it added to the score.
type MLPiece struct {
	Text string  `json:"text"`
	Adds float64 `json:"adds" jsonschema:"what the piece added to the score, in the score's units"`
}

// dashML is a record's ml section, or the test's, as the dashboard gives
// it.
type dashML struct {
	Model     string       `json:"model"`
	Mode      string       `json:"mode"`
	Score     *float64     `json:"score"`
	Threshold float64      `json:"threshold"`
	Exceeded  bool         `json:"exceeded"`
	Field     *ml.Field    `json:"field"`
	Grams     []ml.Gram    `json:"grams"`
	Masked    bool         `json:"masked"`
	Excerpt   string       `json:"excerpt"`
	Rules     []ml.RuleHit `json:"rules"`
	Skipped   []ml.Field   `json:"skipped"`
	Inspected string       `json:"inspected"`
	Reason    string       `json:"reason"`
	Try       *struct {
		Model     string    `json:"model"`
		Score     *float64  `json:"score"`
		Threshold float64   `json:"threshold"`
		Exceeded  bool      `json:"exceeded"`
		Field     *ml.Field `json:"field"`
	} `json:"try"`
}

// mlView returns the ML part of a record or a test, or nil without one.
func mlView(d *dashML, c *cuts) *AlertML {
	if d == nil {
		return nil
	}
	m := &AlertML{Model: d.Model, Mode: d.Mode, Score: d.Score, Threshold: d.Threshold, Exceeded: d.Exceeded, Masked: d.Masked,
		Inspected: d.Inspected, Reason: c.text(d.Reason, cutText)}
	from := &MLFromRequest{Excerpt: c.text(d.Excerpt, cutText)}
	if f := d.Field; f != nil {
		m.Location, m.Base64 = f.Location, f.Base64
		from.FieldName = c.text(f.Name, cutText)
	}
	for _, g := range d.Grams {
		from.Pieces = append(from.Pieces, MLPiece{Text: c.text(g.Text, cutText), Adds: g.Share})
	}
	if from.FieldName != "" || from.Excerpt != "" || len(from.Pieces) > 0 {
		m.FromRequest = from
	}
	for _, h := range d.Rules {
		hit := MLRuleHit{Rule: h.Rule, Name: h.Name, Format: h.Format, Check: h.Check, Decoding: h.Decoding}
		if h.Field != nil {
			hit.Location = h.Field.Location
		}
		m.Rules = append(m.Rules, hit)
	}
	for _, f := range d.Skipped {
		m.Skipped = append(m.Skipped, MLSkipped{Location: f.Location, Name: c.text(f.Name, cutText)})
	}
	if t := d.Try; t != nil {
		m.Try = &MLTry{Model: t.Model, Score: t.Score, Threshold: t.Threshold, Exceeded: t.Exceeded}
		if t.Field != nil {
			m.Try.Location = t.Field.Location
		}
	}
	return m
}

// AppML is an application's ML settings, as written now.
type AppML struct {
	Model        string        `json:"model"`
	Mode         string        `json:"mode" jsonschema:"off, monitor or alert: the application's own, or the default for every application"`
	OwnMode      bool          `json:"own_mode" jsonschema:"the mode is the application's own; propose ml_mode to change it"`
	Threshold    float64       `json:"threshold" jsonschema:"the threshold in force"`
	OwnThreshold bool          `json:"own_threshold" jsonschema:"the threshold is the application's own, not the model's"`
	Exceptions   []MLException `json:"exceptions" jsonschema:"fields the model skips for the application"`
	Locations    []string      `json:"locations" jsonschema:"the locations an ml_exception may name"`
}

// MLException is a field the model skips, with its reason.
type MLException struct {
	Location string   `json:"location"`
	Name     string   `json:"name,omitempty"`
	Paths    []string `json:"paths,omitempty"`
	Reason   string   `json:"reason"`
}

// dashAppML is the ML part of an application's settings, as the dashboard
// gives it.
type dashAppML struct {
	Model      string        `json:"model"`
	Threshold  float64       `json:"threshold"`
	Default    string        `json:"default_mode"`
	Mode       string        `json:"mode"`
	Own        *float64      `json:"own_threshold"`
	Exceptions []MLException `json:"exceptions"`
	Locations  []string      `json:"locations"`
}

func appML(d *dashAppML) *AppML {
	if d == nil {
		return nil
	}
	a := &AppML{Model: d.Model, Mode: d.Mode, OwnMode: d.Mode != "", Threshold: d.Threshold, Exceptions: nonNil(d.Exceptions), Locations: nonNil(d.Locations)}
	if a.Mode == "" {
		a.Mode = d.Default
	}
	if d.Own != nil {
		a.Threshold, a.OwnThreshold = *d.Own, true
	}
	return a
}

// RunML is the ML layer of a run, from its start record.
type RunML struct {
	Model     string  `json:"model"`
	Engine    string  `json:"engine"`
	Threshold float64 `json:"threshold" jsonschema:"the model's own threshold; an application may have another"`
	Mode      string  `json:"mode" jsonschema:"the default mode: off, monitor or alert"`
	TryModel  string  `json:"try_model,omitempty" jsonschema:"a second model run beside it to compare, never making an alert"`
}

type dashRunML struct {
	Model     string  `json:"model"`
	Engine    string  `json:"engine"`
	Threshold float64 `json:"threshold"`
	Mode      string  `json:"mode"`
	Try       *struct {
		Model string `json:"model"`
	} `json:"try"`
}

func runML(d *dashRunML) *RunML {
	if d == nil {
		return nil
	}
	r := &RunML{Model: d.Model, Engine: d.Engine, Threshold: d.Threshold, Mode: d.Mode}
	if d.Try != nil {
		r.TryModel = d.Try.Model
	}
	return r
}
