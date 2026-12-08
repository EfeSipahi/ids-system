// Package engine loads SecLang rules and runs them against requests.
//
// It has two halves, kept apart on purpose (M21):
//
//   - RuleSet: the rules, read, checked and compiled once by Load. After
//     Load returns it is never changed, so any number of requests can use it
//     at the same time.
//   - transaction: the working state of one request: its TX variables,
//     scores and matches. Evaluate creates a new one for every request and
//     nothing else can reach it.
//
// The engine only detects. A rule's deny action is recorded on the match;
// no request is blocked (M09, M15).
package engine

import (
	"path/filepath"
	"regexp"
	"strconv"

	"github.com/EfeSipahi/ids-system/internal/engine/operator"
	"github.com/EfeSipahi/ids-system/internal/engine/transform"
	"github.com/EfeSipahi/ids-system/internal/seclang"
)

// The phases, run in this order. The response phases run only for a
// request that has a response (B3 of
// docs/engine/development-plan-response-rules.md). Phase 5, logging, is not
// run: CRS's file 980 uses it only to write ModSecurity's log line.
const (
	phaseRequestHeaders  = 1
	phaseRequestBody     = 2
	phaseResponseHeaders = 3
	phaseResponseBody    = 4
	phaseLogging         = 5
)

// RuleSet is the prepared, read-only set of rules.
type RuleSet struct {
	// phases[p] is what runs in phase p, in load order: the rules of that
	// phase and every marker.
	phases [phaseResponseBody + 1][]item

	statuses  []RuleStatus
	signature string

	// notes name skips of the configuration that change nothing (Skips).
	notes []string

	// tried[i] is true when the chain with index i is tried out for every
	// request (Config.TryOut); nil when no rule is.
	tried []bool

	// initial holds the TX variables every request starts with. They are
	// the settings of the configuration, such as the paranoia level.
	initial map[string]string
	level   int

	// ignoredUpdates are the rule ids of SecRuleUpdateTargetById lines
	// whose rule is not active, one entry per line.
	ignoredUpdates []int

	// byID holds the first rule of every active chain, and chains counts
	// them. A rule's index is its place among them; a Tuning's tables are
	// indexed by it.
	byID   map[int]*rule
	chains int

	// opTexts holds each rule's operator as written, its argument cut,
	// for a trace. It is kept apart from the rules, which stay small.
	opTexts map[*rule]string

	// words finds the words of every rule's test in one pass over a large
	// value (docs/engine/development-plan-faster-matching.md); nil when no
	// rule has words. noShared turns it off, so tests can run every rule
	// both ways.
	words    *operator.WordIndex
	noShared bool
	// goRegexp is Config.GoRegexp: @rx runs on Go's regexp alone.
	goRegexp bool
}

// sharedScanMin is the shortest value that gets one shared scan of all
// rules' words (J2 of docs/engine/development-plan-faster-matching.md).
// A shorter one is tested rule by rule, as before.
const sharedScanMin = 4096

// item is one step of a phase: a rule to run, or a marker to jump to.
type item struct {
	rule   *rule
	marker string
}

// rule is one compiled SecRule or SecAction. For a chain, next points to
// the following rule of the chain.
type rule struct {
	id    int
	pos   seclang.Position
	phase int
	// index is the place of a chain's first rule among the first rules of
	// all active chains, from 0. It is not set on chained rules.
	index int

	// always is true for a SecAction: there is nothing to test.
	always   bool
	targets  []target
	excludes []target
	op       operator.Operator
	opArg    template // the operator argument, when it contains a macro
	// wordID is the operator's number in RuleSet.words, or -1.
	wordID int
	// literal is the text a @contains, @containsWord, @beginsWith,
	// @endsWith or @streq looks for, when it has no macro and is not
	// negated: where it matched, as a capture says it for @rx and @pm.
	literal string

	transforms []transform.Transformation
	multiMatch bool
	capture    bool
	setvars    []setvar
	removals   []targetRemoval
	// ruleRemovals are the ctl:ruleRemoveById and ctl:ruleRemoveByTag
	// actions: rules that do not run for the rest of the request.
	ruleRemovals []ruleRemoval
	// bodyFormat is set by ctl:requestBodyProcessor: the body reader to
	// use, as httpmodel names it ("form", "json", ...).
	bodyFormat string

	next *rule

	// The fields below are only used on the first rule of a chain.
	log       bool
	action    string // "pass" or "deny"
	skipAfter string
	msg       template
	logdata   template
	// msgSensitive and logdataSensitive say whether the expanded text can
	// contain content of the request (M11).
	msgSensitive     bool
	logdataSensitive bool
	severity         string
	tags             []string
}

// setvar is one compiled setvar action on a TX variable.
type setvar struct {
	key string // lower case
	// keyParts is set when the name contains a macro, as in
	// tx.rfi_parameter_%{MATCHED_VAR_NAME}. The name is then built for
	// each match and key is not used.
	keyParts template
	unset    bool
	relative bool // the value starts with + or -: add it to the current number
	value    template
}

// ruleRemoval is a compiled ctl:ruleRemoveById or ctl:ruleRemoveByTag
// action. It names rules by id, from first to last, or by a tag pattern.
type ruleRemoval struct {
	first, last int
	tag         *regexp.Regexp
}

// removes reports whether the removal applies to a rule.
func (rr ruleRemoval) removes(r *rule) bool {
	if rr.tag == nil {
		return r.id >= rr.first && r.id <= rr.last
	}
	for _, tag := range r.tags {
		if rr.tag.MatchString(tag) {
			return true
		}
	}
	return false
}

// targetRemoval is a compiled ctl:ruleRemoveTargetByTag=TAG;VARIABLE action.
// When its rule matches, every rule with a tag that fits stops looking at
// the variable for the rest of the request.
type targetRemoval struct {
	tag    *regexp.Regexp
	target target
}

// RuleStatus says what the engine does with one rule of the loaded files.
type RuleStatus struct {
	ID    int
	Pos   seclang.Position
	Phase int

	// ParanoiaLevel is the CRS level the rule belongs to, read from its
	// tag "paranoia-level/N". It is 0 for a rule without that tag, such as
	// a setup or scoring rule. A rule runs when the configured level is at
	// least its own; the CRS files decide that with their own gate rules.
	ParanoiaLevel int

	// Msg is the rule's msg text as written, with any macro such as
	// %{MATCHED_VAR} left unexpanded. It is "" for a rule without one.
	Msg string

	// Active is true when the rule runs. Otherwise Reason is the reason
	// given in the configuration for leaving it out.
	Active bool
	Reason string

	// Own is true for a rule of the own-rules file (own.go).
	// Applications are the applications it is for, from its
	// application/ tags, "none" standing for requests of no application;
	// nil is every request.
	Own          bool
	Applications []string

	// Tags are the tags of the rule as written, such as "attack-sqli".
	Tags []string

	// By says what left the rule out when a policy exception names its
	// file or a tag (Q4 of docs/engine/development-plan-config-format.md):
	// "group 933" or "tag platform-windows". It is "" when the rule is
	// active or was left out by its own id.
	By string

	// TryOut is true when the configuration tries the rule out for every
	// request (Config.TryOut), and TryOutReason says why.
	TryOut       bool
	TryOutReason string

	// RE2Refused is true when RE2 did not take the expression of the rule
	// or of a rule chained to it, so that Go's regexp runs it (choice 2 of
	// docs/engine/development-plan-re2.md). None of CRS's is refused; the
	// reason is among the rule set's Notes.
	RE2Refused bool
}

// FileNumber returns the number of a CRS rule file, such as 942 for
// .../REQUEST-942-APPLICATION-ATTACK-SQLI.conf or 951 for
// .../RESPONSE-951-DATA-LEAKAGES-SQL.conf, or 0 for a file that is not one,
// such as the setup file or an own-rules file.
func FileNumber(path string) int {
	m := crsFile.FindStringSubmatch(filepath.Base(path))
	if m == nil {
		return 0
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

var crsFile = regexp.MustCompile(`^(?:REQUEST|RESPONSE)-([0-9]{3})-.*\.conf$`)

// Protected reports whether a CRS file number is one no group or tag
// exception touches: 901 sets CRS up, 949 adds up the score and 959 the
// outbound score.
func Protected(file int) bool {
	return file == 901 || file == 949 || file == 959
}

// LoggingReason is why a rule of phase 5 in a CRS file is left out.
const LoggingReason = "phase 5, logging only: ModSecurity's log line of both scores, which records carry anyway"

// IsResponseFile reports whether a CRS file number is one of the response
// files, 950 and up.
func IsResponseFile(file int) bool {
	return file >= 950
}

// scoped reports whether a rule of the file at path is one a group or a tag
// may name: a CRS rule outside files 901, 949 and 959.
func scoped(path string) bool {
	n := FileNumber(path)
	return n != 0 && !Protected(n)
}

// Statuses returns one entry for every rule with an id in the loaded files,
// in load order. No rule is left out of this list.
func (rs *RuleSet) Statuses() []RuleStatus {
	return append([]RuleStatus(nil), rs.statuses...)
}

// Notes returns what the configuration's Skips change nothing about, such
// as a variable a rule never looks at.
func (rs *RuleSet) Notes() []string {
	return append([]string(nil), rs.notes...)
}

// Signature returns the text of SecComponentSignature, such as
// "OWASP_CRS/4.30.0", or "" if the files have none.
func (rs *RuleSet) Signature() string {
	return rs.signature
}

// RegexpEngine names what runs the @rx expressions: "RE2", or "Go's
// regexp" when the configuration switches RE2 off (Config.GoRegexp).
func (rs *RuleSet) RegexpEngine() string {
	if rs.goRegexp {
		return "Go's regexp"
	}
	return "RE2"
}

// ParanoiaLevel returns the CRS paranoia level the rules run at.
func (rs *RuleSet) ParanoiaLevel() int {
	return rs.level
}

// IgnoredTargetUpdates returns the rule ids named by SecRuleUpdateTargetById
// lines that changed nothing, because the rule is not loaded or is
// excluded. Each id is listed once, in the order first seen.
func (rs *RuleSet) IgnoredTargetUpdates() []int {
	var ids []int
	seen := map[int]bool{}
	for _, id := range rs.ignoredUpdates {
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	return ids
}
