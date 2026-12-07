package engine

import (
	"fmt"
	"maps"
	"strconv"
	"strings"
	"unicode/utf8"
	"unsafe"

	"github.com/EfeSipahi/ids-system/internal/engine/operator"
	"github.com/EfeSipahi/ids-system/internal/httpmodel"
)

// Match is one logged rule match on one value. A rule that matches in two
// places of a request gives two entries.
//
// Value and Data come from the request and may hold sensitive content. They
// are here for the analysis; what is written to a record is decided by the
// output layer (M11).
type Match struct {
	RuleID   int
	Phase    int
	Message  string
	Severity string
	Tags     []string

	// Action is "pass" or "deny". deny means the rule would block in a
	// blocking deployment; this engine never blocks.
	Action string

	// VarName is where the match was found, such as "ARGS:arg". It is
	// empty for a SecAction, which tests nothing.
	VarName string
	// Value is the value that matched, after the rule's transformations.
	Value string
	// Excerpt is, for a match in RESPONSE_BODY, the part of the body that
	// matched with the bytes around it, at most ExcerptBytes; "" when the
	// rule's test does not say where it matched. A record keeps it in
	// place of the whole body (B9 of
	// docs/engine/development-plan-response-rules.md).
	Excerpt string
	// Data is the rule's logdata text with its macros filled in.
	Data string

	// MessageSensitive and DataSensitive are true when Message or Data
	// can contain content of the request, because the rule's text uses the
	// matched value or a capture.
	MessageSensitive bool
	DataSensitive    bool

	// TryOut is true for a match of a rule that is tried out (Q5 of
	// docs/engine/development-plan-config-format.md): it is recorded, but
	// nothing the rule changed counts, so it adds nothing to the score.
	TryOut bool
}

// Result is what the rules produced for one request.
type Result struct {
	// Matches are the matches of rules that log, in the order they
	// happened. Setup and control rules do not log and are not listed.
	Matches []Match

	// Variables are the TX variables at the end, with lower-case names.
	// The anomaly scores are among them.
	Variables map[string]string

	// Request is the request as the rules of phase 2 saw it. It is the one
	// passed to Evaluate, unless a rule chose another body reader; then it
	// is a copy with the body read that way, and its Status says how far
	// that got.
	Request *httpmodel.Request

	// Inbound are the TX variables as the request's phases left them, when
	// the response's phases ran after them; nil otherwise, as Variables
	// are then the same.
	Inbound map[string]string
}

// LogLine returns the match as one line of text, in the bracket form of a
// ModSecurity log line:
//
//	[id "930110"] [msg "Path Traversal Attack (/../)"] [data "Matched Data: ..."]
//
// The CRS regression tests that look at log text are written for that
// form. The line can contain content of the request, so it is for tests and
// not for records.
func (m Match) LogLine() string {
	return fmt.Sprintf("[id %q] [msg %q] [data %q]", strconv.Itoa(m.RuleID), m.Message, m.Data)
}

// LogLines returns the log line of every match.
func (r *Result) LogLines() []string {
	lines := make([]string, len(r.Matches))
	for i, m := range r.Matches {
		lines[i] = m.LogLine()
	}
	return lines
}

// MatchedIDs returns the ids of the rules in Matches, each once, in the
// order of their first match.
func (r *Result) MatchedIDs() []int {
	var ids []int
	seen := map[int]bool{}
	for _, m := range r.Matches {
		if !seen[m.RuleID] {
			seen[m.RuleID] = true
			ids = append(ids, m.RuleID)
		}
	}
	return ids
}

// Score returns a TX variable as a number, or 0 if it is not set.
func (r *Result) Score(name string) int {
	return int(operator.ParseInt(r.Variables[name]))
}

// InboundScore returns a TX variable as the request's phases left it, as
// a number: the request's own scores, before any response rule added to
// them.
func (r *Result) InboundScore(name string) int {
	if r.Inbound != nil {
		return int(operator.ParseInt(r.Inbound[name]))
	}
	return r.Score(name)
}

// Responded reports whether the response's phases ran.
func (r *Result) Responded() bool {
	return r.Request != nil && r.Request.Response != nil
}

// transaction is the working state of one request (M21). It is created by
// Evaluate, used by one goroutine, and dropped when Evaluate returns.
type transaction struct {
	rs  *RuleSet
	req *httpmodel.Request
	// phase is the phase that runs.
	phase int

	vars           map[string]string // TX variables, lower-case names
	matchedVar     string            // %{MATCHED_VAR}
	matchedVarName string            // %{MATCHED_VAR_NAME}
	matchedExcerpt string            // Match.Excerpt of the last match
	matches        []Match

	// matchedVars is what the rules of the current chain have matched so
	// far. It is the MATCHED_VARS variable and starts empty for every
	// chain.
	matchedVars []namedValue
	// removedTargets holds the ctl:ruleRemoveTargetByTag actions that ran
	// in this request, and removedRules the ctl:ruleRemoveById and
	// ctl:ruleRemoveByTag actions.
	removedTargets []targetRemoval
	removedRules   []ruleRemoval
	// trace, when not nil, records why each rule did or did not match
	// (trace.go); removedBy then holds, for each of removedRules, the id of
	// the rule whose ctl added it.
	trace     *Trace
	removedBy []int
	// bodyFormat is the body reader that a ctl:requestBodyProcessor action
	// chose, or "" when none did.
	bodyFormat string

	// valueCache holds the values of variables that depend on the request
	// only, by what they select; see namedValuesOf. collected is memory
	// that collect reuses.
	valueCache map[targetKey][]keyedValue
	collected  []namedValue

	// tuning holds the exceptions of the request's application, or nil.
	tuning *Tuning

	// scans holds the shared scan of each large value read so far, by
	// where its bytes are and its length: every rule that reads the same
	// value without changing it shares one.
	scans map[scanKey]*operator.Scan

	// trying is true while a tried-out chain runs; saved then holds the
	// value each TX variable it changed had before, to be put back.
	trying bool
	saved  map[string]savedVar
}

// savedVar is a TX variable's value before a tried-out rule changed it.
type savedVar struct {
	value string
	had   bool
}

// Evaluate runs the rules on one request. It does not change the RuleSet or
// the request, and it may be called from many goroutines at once.
func (rs *RuleSet) Evaluate(req *httpmodel.Request) *Result {
	return rs.EvaluateWith(req, nil)
}

// EvaluateWith runs the rules on one request with the exceptions of the
// request's application, made by NewTuning from this RuleSet. A nil t is
// the same as Evaluate. Neither the RuleSet nor t is changed, so both may
// be used by many goroutines at once.
func (rs *RuleSet) EvaluateWith(req *httpmodel.Request, t *Tuning) *Result {
	return rs.evaluate(req, t, nil)
}

// evaluate runs the rules with a tuning and, when tr is not nil, fills the
// trace (trace.go).
func (rs *RuleSet) evaluate(req *httpmodel.Request, t *Tuning, tr *Trace) *Result {
	initial := rs.initial
	if t != nil {
		initial = t.initial
	}
	tx := &transaction{rs: rs, req: req, vars: make(map[string]string, len(initial)), tuning: t, trace: tr}
	for name, value := range initial {
		tx.vars[name] = value
	}
	tx.runPhase(phaseRequestHeaders)
	// The body is read between the two phases. A rule of phase 1 may have
	// chosen another reader than the Content-Type did; the body is then
	// read again with that one. The request passed in stays as it is.
	if tx.bodyFormat != "" && tx.bodyFormat != req.Status.BodyFormat && len(req.Received.Body) > 0 {
		tx.req = req.WithBodyFormat(tx.bodyFormat)
		tx.valueCache = nil // the values were those of the old reading
	}
	tx.runPhase(phaseRequestBody)
	res := &Result{Request: tx.req}
	// The response's phases run after the request's, whatever the request's
	// score: nothing is blocked (B3, choice 1 of
	// docs/engine/development-plan-response-rules.md). The TX variables of
	// the request are kept as they were after phase 2, as the response
	// rules add to some of the request's category scores.
	if req.Response != nil {
		res.Inbound = maps.Clone(tx.vars)
		tx.runPhase(phaseResponseHeaders)
		tx.runPhase(phaseResponseBody)
	}
	res.Matches, res.Variables = tx.matches, tx.vars
	return res
}

// runPhase runs the rules of one phase in load order. After a rule with
// skipAfter matches, everything up to the named marker is skipped.
func (tx *transaction) runPhase(phase int) {
	tx.phase = phase
	skipTo, skipBy := "", 0
	for _, it := range tx.rs.phases[phase] {
		if it.rule == nil {
			if it.marker == skipTo {
				skipTo = ""
			}
			continue
		}
		if skipTo != "" || tx.isRemoved(it.rule) {
			if tx.trace != nil {
				tx.traceNotRun(it.rule, skipTo != "", skipBy)
			}
			continue
		}
		if tx.runChain(it.rule) && it.rule.skipAfter != "" {
			skipTo, skipBy = it.rule.skipAfter, it.rule.id
		}
	}
}

// runChain runs a rule and, while each one matches, the rules chained to
// it. It reports whether the whole chain matched. A tried-out chain is
// run with everything it changes put back afterwards: its matches stay,
// marked, and it reports no match, so its skipAfter is not followed.
func (tx *transaction) runChain(first *rule) bool {
	if !tx.isTried(first) {
		return tx.runRules(first)
	}
	start, matchedVar, matchedVarName := len(tx.matches), tx.matchedVar, tx.matchedVarName
	tx.trying = true
	tx.runRules(first)
	tx.trying = false
	for key, sv := range tx.saved {
		if sv.had {
			tx.vars[key] = sv.value
		} else {
			delete(tx.vars, key)
		}
	}
	clear(tx.saved)
	tx.matchedVar, tx.matchedVarName = matchedVar, matchedVarName
	for i := start; i < len(tx.matches); i++ {
		tx.matches[i].TryOut = true
	}
	return false
}

// isTried reports whether the chain is tried out for this request. Only a
// rule that logs is: one that does not, such as a paranoia level's gate,
// finds nothing to record and runs as usual.
func (tx *transaction) isTried(first *rule) bool {
	tried := tx.rs.tried
	if tx.tuning != nil {
		tried = tx.tuning.tried
	}
	return tried != nil && first.log && tried[first.index]
}

// remember keeps the value of a TX variable before a tried-out chain
// changes it for the first time.
func (tx *transaction) remember(key string) {
	if !tx.trying {
		return
	}
	if _, ok := tx.saved[key]; ok {
		return
	}
	if tx.saved == nil {
		tx.saved = map[string]savedVar{}
	}
	value, had := tx.vars[key]
	tx.saved[key] = savedVar{value: value, had: had}
}

// runRules runs a chain's rules for runChain.
func (tx *transaction) runRules(first *rule) bool {
	tx.matchedVars = tx.matchedVars[:0]
	var rt *RuleTrace
	before := 0
	if tx.trace != nil {
		if rt = tx.traceStart(first); rt != nil {
			before = tx.sideScore()
		}
	}
	for r := first; r != nil; r = r.next {
		if !tx.runRule(r, first, rt) {
			if rt != nil {
				rt.Outcome = TraceNoMatch
			}
			return false
		}
	}
	if rt != nil {
		rt.Outcome, rt.Score = TraceMatched, tx.sideScore()-before
	}
	return true
}

// runRule tests one rule against all of its values and reports whether any
// of them matched. rt, when not nil, is the chain's trace.
func (tx *transaction) runRule(r, first *rule, rt *RuleTrace) bool {
	var lt *LinkTrace
	if rt != nil {
		lt = tx.traceLink(rt, r)
	}
	if r.always {
		if lt != nil {
			lt.Matched = true
		}
		tx.onMatch(r, first, nil)
		return true
	}

	var expand func(string) string
	if r.opArg.macro {
		expand = func(string) string { return r.opArg.expand(tx) }
	}

	matched := false
	// unchanged says the value is the variable's own, not one a
	// transformation made: only those share a scan, as every rule that
	// reads the variable reads the same one.
	test := func(name, value string, unchanged bool) {
		var res operator.Result
		if unchanged && tx.rs.words != nil && !tx.rs.noShared && len(value) >= sharedScanMin {
			res = tx.rs.words.Match(r.wordID, r.op, value, expand, tx.scanOf(value))
		} else {
			res = r.op.Match(value, expand)
		}
		if lt != nil {
			lt.add(name, value, res.Matched)
		}
		if !res.Matched {
			return
		}
		matched = true
		tx.matchedVar, tx.matchedVarName = value, name
		tx.matchedExcerpt = ""
		if name == "RESPONSE_BODY" {
			needle := r.literal
			if len(res.Captures) > 0 {
				needle = res.Captures[0]
			}
			tx.matchedExcerpt = excerpt(value, needle)
		}
		tx.matchedVars = append(tx.matchedVars, namedValue{name: name, value: value})
		tx.onMatch(r, first, res.Captures)
	}

	for _, v := range tx.collect(r, first) {
		value := v.value
		if r.multiMatch && len(r.transforms) > 0 {
			// Test the value as received, then again after every
			// transformation that changed it.
			test(v.name, value, true)
			for _, t := range r.transforms {
				if next := t.Apply(value); next != value {
					value = next
					test(v.name, value, false)
				}
			}
			continue
		}
		for _, t := range r.transforms {
			value = t.Apply(value)
		}
		test(v.name, value, sameString(value, v.value))
	}
	if lt != nil {
		lt.Matched = matched
	}
	return matched
}

// onMatch does what a rule asks for when one value matched: store the
// captures, run the setvar actions and, on the last rule of a chain, record
// the match.
func (tx *transaction) onMatch(r, first *rule, captures []string) {
	if r.capture && captures != nil {
		for i := 0; i < 10; i++ {
			key := strconv.Itoa(i)
			tx.remember(key)
			if i < len(captures) {
				tx.vars[key] = captures[i]
			} else {
				delete(tx.vars, key)
			}
		}
	}

	for _, sv := range r.setvars {
		tx.setvar(sv)
	}
	// A tried-out rule's ctl actions change nothing for the rules after it.
	if !tx.trying {
		tx.removedTargets = append(tx.removedTargets, r.removals...)
		tx.removedRules = append(tx.removedRules, r.ruleRemovals...)
		if tx.trace != nil {
			for range r.ruleRemovals {
				tx.removedBy = append(tx.removedBy, first.id)
			}
		}
		if r.bodyFormat != "" {
			tx.bodyFormat = r.bodyFormat
		}
	}

	if r.next != nil || !first.log {
		return
	}
	m := Match{
		RuleID:           first.id,
		Phase:            first.phase,
		Message:          first.msg.expand(tx),
		Severity:         first.severity,
		Tags:             first.tags,
		Action:           first.action,
		Data:             first.logdata.expand(tx),
		MessageSensitive: first.msgSensitive,
		DataSensitive:    first.logdataSensitive,
	}
	if !r.always {
		m.VarName, m.Value = tx.matchedVarName, tx.matchedVar
		if m.VarName == "RESPONSE_BODY" {
			m.Excerpt = tx.matchedExcerpt
		}
	}
	tx.matches = append(tx.matches, m)
}

// isRemoved reports whether the application's exceptions switch the rule
// off, or a ctl action that ran earlier in this request took it out.
func (tx *transaction) isRemoved(r *rule) bool {
	if tx.tuning != nil && tx.tuning.off != nil && tx.tuning.off[r.index] {
		return true
	}
	for _, rr := range tx.removedRules {
		if rr.removes(r) {
			return true
		}
	}
	return false
}

func (tx *transaction) setvar(sv setvar) {
	key := sv.key
	if sv.keyParts.macro {
		key = strings.ToLower(sv.keyParts.expand(tx))
	}
	tx.remember(key)
	if sv.unset {
		delete(tx.vars, key)
		return
	}
	value := sv.value.expand(tx)
	if sv.relative {
		// The sign is part of the text, so "+5" and "-5" read as numbers.
		n := operator.ParseInt(tx.vars[key]) + operator.ParseInt(value)
		if n < 0 {
			n = 0 // counters never go below zero
		}
		value = strconv.FormatInt(n, 10)
	}
	tx.vars[key] = value
}

// ExcerptBytes is the most a Match.Excerpt holds: the record's limit for a
// matched value.
const ExcerptBytes = 200

// excerpt returns the part of value that is needle, with as many bytes
// around it as fit in ExcerptBytes, not cutting a character in two; ""
// when needle is empty or not in value.
func excerpt(value, needle string) string {
	i := strings.Index(value, needle)
	if needle == "" || i < 0 {
		return ""
	}
	if len(needle) >= ExcerptBytes {
		return cutUTF8(needle, ExcerptBytes)
	}
	around := (ExcerptBytes - len(needle)) / 2
	start, end := max(0, i-around), min(len(value), i+len(needle)+around)
	for start < i && !utf8.RuneStart(value[start]) {
		start++
	}
	return cutUTF8(value[start:], end-start)
}

// scanKey identifies a value by where its bytes are and its length.
type scanKey struct {
	data *byte
	n    int
}

// scanOf returns the shared scan of a large value, made on its first use
// in the transaction.
func (tx *transaction) scanOf(value string) *operator.Scan {
	key := scanKey{unsafe.StringData(value), len(value)}
	if sc, ok := tx.scans[key]; ok {
		return sc
	}
	if tx.scans == nil {
		tx.scans = map[scanKey]*operator.Scan{}
	}
	sc := tx.rs.words.Scan(value)
	tx.scans[key] = sc
	return sc
}

// sameString reports whether a and b are the same string in memory, not
// only equal: a transformation that changed nothing gives back its input.
func sameString(a, b string) bool {
	return len(a) == len(b) && unsafe.StringData(a) == unsafe.StringData(b)
}
