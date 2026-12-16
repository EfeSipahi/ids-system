package ngramlr

import (
	"encoding/json"
	"fmt"
	"math"
	"slices"

	"github.com/EfeSipahi/ids-system/internal/ml"
	"github.com/EfeSipahi/ids-system/internal/ml/lorica"
	"github.com/EfeSipahi/ids-system/internal/ml/rules"
)

// FieldVector is one value with Lorica's normalisation, base64 text and
// score of it.
type FieldVector struct {
	Loc    string  `json:"loc"`
	V      string  `json:"v"`
	Norm   string  `json:"norm"`
	Passes int     `json:"passes"`
	B64    *string `json:"b64"`
	Score  float64 `json:"score"`
}

// RuleVector is one value with Lorica's answer of one side rule.
type RuleVector struct {
	Rule string     `json:"rule"`
	V    string     `json:"v"`
	Path *string    `json:"path"`
	Scan [][]string `json:"scan"`
}

// Check gives the first difference from Lorica's answers, or "".
func (v *FieldVector) Check(m *Model) string {
	norm, passes := lorica.Normalize(v.V, lorica.NormVersion3, m.cut)
	if norm != v.Norm {
		return fmt.Sprintf("normalised %+q; Lorica's %+q", norm, v.Norm)
	}
	if passes != v.Passes {
		return fmt.Sprintf("%d decoding passes; Lorica's %d", passes, v.Passes)
	}
	b, ok := lorica.Base64Text(v.V)
	if ok != (v.B64 != nil) || ok && b != *v.B64 {
		return fmt.Sprintf("base64 text %+q (%v); Lorica's %v", b, ok, v.B64)
	}
	if s := m.ScoreValue(v.Loc, v.V); math.Abs(s-v.Score) > ml.ScoreTolerance {
		return fmt.Sprintf("score %.9f; Lorica's %.9f", s, v.Score)
	}
	return ""
}

// Check gives the first difference from Lorica's answer, or "".
func (v *RuleVector) Check(m *Model) string {
	switch v.Rule {
	case ml.RulePath:
		if m.path == nil {
			return ""
		}
		want := ""
		if v.Path != nil {
			want = *v.Path
		}
		if got := m.path.Match(v.V); got != want {
			return fmt.Sprintf("path rule %q; Lorica's %q", got, want)
		}
	case ml.RuleDeser:
		var got [][]string
		for _, o := range rules.Scan(v.V) {
			got = append(got, []string{o.Format, o.Outcome, o.Check, o.Decoding})
		}
		if !slices.EqualFunc(got, v.Scan, slices.Equal) {
			return fmt.Sprintf("deserialization scan %v; Lorica's %v", got, v.Scan)
		}
	default:
		return "a rule vector of an unknown rule " + v.Rule
	}
	return ""
}

// checkVectors checks the field and rule vectors of the package.
func (m *Model) checkVectors(p *ml.Package) error {
	fields, rs := p.Vectors("field"), p.Vectors("rule")
	if len(fields) == 0 {
		return fmt.Errorf("vectors.jsonl.gz has no field vectors")
	}
	bad, first := 0, ""
	for _, raw := range fields {
		var v FieldVector
		if err := json.Unmarshal(raw.Raw, &v); err != nil {
			return err
		}
		if d := v.Check(m); d != "" {
			if bad == 0 {
				first = fmt.Sprintf("%s %+q: %s", v.Loc, cut(v.V), d)
			}
			bad++
		}
	}
	if bad > 0 {
		return fmt.Errorf("the engine does not give Lorica's answers for %d of %d field vectors; the first: %s", bad, len(fields), first)
	}
	for _, raw := range rs {
		var v RuleVector
		if err := json.Unmarshal(raw.Raw, &v); err != nil {
			return err
		}
		if d := v.Check(m); d != "" {
			if bad == 0 {
				first = fmt.Sprintf("%+q: %s", cut(v.V), d)
			}
			bad++
		}
	}
	if bad > 0 {
		return fmt.Errorf("the side rules do not give Lorica's answers for %d of %d rule vectors; the first: %s", bad, len(rs), first)
	}
	return nil
}

func cut(s string) string {
	if len(s) > 120 {
		return s[:120] + "…"
	}
	return s
}
