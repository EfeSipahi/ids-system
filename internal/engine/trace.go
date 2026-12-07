package engine

import (
	"strconv"
	"unicode/utf8"

	"github.com/EfeSipahi/ids-system/internal/engine/operator"
	"github.com/EfeSipahi/ids-system/internal/httpmodel"
)

// A Trace records why each rule did or did not match one request: the
// rule sandbox's "why" (X10 of docs/dashboard/development-plan-rule-sandbox.md).
// Only EvaluateTraced fills one; Evaluate and EvaluateWith, which ids-live
// and ids-offline call, pass none and do the same work as before.
type Trace struct {
	// Only, when not nil, limits the trace to the chains whose first rule
	// has one of these ids. Every rule still runs as always.
	Only map[int]bool

	// Rules has one entry per chain the trace covers, in the order the
	// rules came: those that ran and those that did not.
	Rules []RuleTrace
}

// The outcomes of a chain in a trace.
const (
	TraceMatched = "matched"  // every rule of the chain matched
	TraceNoMatch = "no match" // a rule of the chain did not match
	TraceSkipped = "skipped"  // an earlier rule's skipAfter jumped over it
	TraceOff     = "off"      // the tuning switches it off
	TraceRemoved = "removed"  // an earlier rule's ctl took it out
)

// Limits of a trace, so that one request's trace stays small.
const (
	// TraceValueBytes is the length a value is cut to.
	TraceValueBytes = 256
	// TraceValues is how many values of one rule are listed; the rest are
	// only counted.
	TraceValues = 64
	// traceOperatorBytes is the length an operator's argument is cut to.
	traceOperatorBytes = 200
)

// RuleTrace is what happened to one chain.
type RuleTrace struct {
	ID      int    `json:"id"`
	Phase   int    `json:"phase"`
	Outcome string `json:"outcome"`
	// By is the rule whose skipAfter skipped this one, or whose ctl took it
	// out.
	By int `json:"by,omitempty"`
	// Links are the rules of the chain that ran, the first one first. When
	// the chain did not match, the last one is the rule that failed.
	Links []LinkTrace `json:"links,omitempty"`
	// Score is what the chain added to the anomaly score of its side: the
	// sum of tx.inbound_anomaly_score_pl1 to pl4 for a rule of the
	// request's phases, of tx.outbound_anomaly_score_pl1 to pl4 for one of
	// the response's.
	Score int `json:"score,omitempty"`
}

// LinkTrace is one rule of a chain: its test and the values it tested.
type LinkTrace struct {
	// Operator is the test as written, such as "@rx ^[0-9]+$", its
	// argument cut; empty for a rule that tests nothing (SecAction).
	Operator string `json:"operator,omitempty"`
	// Transforms are the transformations applied before the test.
	Transforms []string     `json:"transforms,omitempty"`
	Values     []ValueTrace `json:"values,omitempty"`
	// More is how many values were tested beyond those listed.
	More    int  `json:"more,omitempty"`
	Matched bool `json:"matched"`
}

// ValueTrace is one value a rule tested, after its transformations.
type ValueTrace struct {
	Variable string `json:"variable"`
	Value    string `json:"value"`
	// Cut is true when Value is only the start of the value tested.
	Cut     bool `json:"cut,omitempty"`
	Matched bool `json:"matched"`
}

// EvaluateTraced is EvaluateWith that also fills tr, which must not be
// nil. The result is the same as EvaluateWith's.
func (rs *RuleSet) EvaluateTraced(req *httpmodel.Request, t *Tuning, tr *Trace) *Result {
	return rs.evaluate(req, t, tr)
}

// traceStart adds an entry for a chain that runs and returns it, or nil
// when nothing is traced for it.
func (tx *transaction) traceStart(first *rule) *RuleTrace {
	if tx.trace == nil || (tx.trace.Only != nil && !tx.trace.Only[first.id]) {
		return nil
	}
	tx.trace.Rules = append(tx.trace.Rules, RuleTrace{ID: first.id, Phase: first.phase})
	return &tx.trace.Rules[len(tx.trace.Rules)-1]
}

// traceNotRun adds an entry for a chain that did not run: skipped after
// the skipAfter of rule skipBy, or switched off or taken out.
func (tx *transaction) traceNotRun(first *rule, skipped bool, skipBy int) {
	rt := tx.traceStart(first)
	if rt == nil {
		return
	}
	switch {
	case skipped:
		rt.Outcome, rt.By = TraceSkipped, skipBy
	case tx.tuning != nil && tx.tuning.off != nil && tx.tuning.off[first.index]:
		rt.Outcome = TraceOff
	default:
		rt.Outcome = TraceRemoved
		for i, rr := range tx.removedRules {
			if rr.removes(first) && i < len(tx.removedBy) {
				rt.By = tx.removedBy[i]
				break
			}
		}
	}
}

// traceLink adds an entry for one rule of a chain that runs.
func (tx *transaction) traceLink(rt *RuleTrace, r *rule) *LinkTrace {
	lt := LinkTrace{Operator: tx.rs.opTexts[r]}
	for _, t := range r.transforms {
		lt.Transforms = append(lt.Transforms, t.Name)
	}
	rt.Links = append(rt.Links, lt)
	return &rt.Links[len(rt.Links)-1]
}

// add records one tested value.
func (lt *LinkTrace) add(name, value string, matched bool) {
	if len(lt.Values) >= TraceValues {
		lt.More++
		return
	}
	v := ValueTrace{Variable: name, Value: value, Matched: matched}
	if len(value) > TraceValueBytes {
		v.Value, v.Cut = cutUTF8(value, TraceValueBytes), true
	}
	lt.Values = append(lt.Values, v)
}

// sideScore is the sum of the anomaly scores of the four levels of the
// phase's side, as rule 949110 adds up the inbound ones and file 959 the
// outbound ones.
func (tx *transaction) sideScore() int {
	side := "inbound"
	if tx.phase >= phaseResponseHeaders {
		side = "outbound"
	}
	n := 0
	for level := 1; level <= 4; level++ {
		n += int(operator.ParseInt(tx.vars[side+"_anomaly_score_pl"+strconv.Itoa(level)]))
	}
	return n
}

// operatorText writes an operator as a rule has it, its argument cut.
func operatorText(name, argument string, negated bool) string {
	s := "@" + name
	if negated {
		s = "!" + s
	}
	if argument != "" {
		if len(argument) > traceOperatorBytes {
			argument = cutUTF8(argument, traceOperatorBytes) + "…"
		}
		s += " " + argument
	}
	return s
}

// cutUTF8 returns at most n bytes of s, not cutting a character in two.
func cutUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
