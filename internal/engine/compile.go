package engine

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/EfeSipahi/ids-system/internal/engine/operator"
	"github.com/EfeSipahi/ids-system/internal/engine/transform"
	"github.com/EfeSipahi/ids-system/internal/seclang"
)

// Load reads the rule files of cfg and prepares them for use.
//
// Load fails unless every rule that is not excluded can be run completely.
// The error lists every problem with its file and line, so an unsupported
// operator, transformation, action or variable is found here and never
// while a request is being checked (M15).
func Load(cfg Config) (*RuleSet, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	c := newCompiler(cfg.Level())
	c.ops = operator.Options{GoRegexp: cfg.GoRegexp}
	c.rs.goRegexp = cfg.GoRegexp
	for _, ex := range cfg.Exclude {
		c.excluded[ex.ID] = ex.Reason
	}
	c.scoped, c.usedScoped = cfg.ExcludeScopes, make([]bool, len(cfg.ExcludeScopes))

	ownLoaded := false
	for _, file := range cfg.Files {
		if cfg.OwnRules != "" && !ownLoaded && isScoringFile(file) {
			if err := c.addOwnFile(cfg); err != nil {
				return nil, err
			}
			ownLoaded = true
		}
		directives, err := seclang.ParseFile(file)
		if err != nil {
			return nil, err
		}
		c.addFile(directives)
	}
	if cfg.OwnRules != "" && !ownLoaded {
		return nil, fmt.Errorf("own_rules %s: own rules add to CRS's score, so they load right before its REQUEST-949 file, but none of the files is one", cfg.OwnRules)
	}

	for marker, pos := range c.skipSites {
		if !c.markers[marker] {
			c.errorf(pos, "skipAfter names marker %s, which is in none of the loaded files", marker)
		}
	}
	for _, ex := range cfg.Exclude {
		if !c.usedExcl[ex.ID] {
			c.errs = append(c.errs, fmt.Errorf("excluded rule %d is in none of the loaded files", ex.ID))
		}
	}
	if cfg.Signature != "" && c.rs.signature != cfg.Signature {
		found := c.rs.signature
		if found == "" {
			found = "no SecComponentSignature"
		}
		c.errs = append(c.errs, fmt.Errorf("the rule set should be %s, but its files declare %s", cfg.Signature, found))
	}
	for i, ex := range cfg.ExcludeScopes {
		if !c.usedScoped[i] {
			c.errs = append(c.errs, fmt.Errorf("%s leaves out no rule: no CRS rule outside files 901, 949 and 959 is in it", ex.what()))
		}
	}
	c.addSkips(cfg)
	c.addTagSkips(cfg)
	c.addSettings(cfg)
	c.addTryOut(cfg)
	if len(c.errs) > 0 {
		return nil, errors.Join(c.errs...)
	}

	c.markSensitiveTexts()
	c.indexWords()
	c.rs.byID, c.rs.chains = c.byID, len(c.rules)
	return c.rs, nil
}

// indexWords puts the words of every rule's test, of chained rules too, in
// one index, so that a large value is read once for all of them (J1 of
// docs/engine/development-plan-faster-matching.md).
func (c *compiler) indexWords() {
	b := operator.NewWordIndexBuilder()
	for _, first := range c.rules {
		for r := first; r != nil; r = r.next {
			if r.op != nil {
				r.wordID = b.Add(r.op)
			}
		}
	}
	c.rs.words = b.Build()
}

// addSkips applies the configuration's Skips: each named variable joins
// the rule's own exclusion list, as SecRuleUpdateTargetById would add it.
// Skipping a variable the rule never looks at is a note, as it is for an
// application (NewTuning).
func (c *compiler) addSkips(cfg Config) {
	ids := make([]int, 0, len(cfg.Skips))
	for id := range cfg.Skips {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		r, ok := c.byID[id]
		if !ok {
			if _, off := c.excluded[id]; off {
				c.errs = append(c.errs, fmt.Errorf("rule %d is excluded, so it has no variables to skip", id))
			} else {
				c.errs = append(c.errs, fmt.Errorf("rule %d, which should skip variables, is in none of the loaded files or not active", id))
			}
			continue
		}
		for _, s := range cfg.Skips[id] {
			tg, err := skipTarget(s)
			if err != nil {
				c.errs = append(c.errs, fmt.Errorf("rule %d, variable %q: %v", id, s, err))
				continue
			}
			if !slices.ContainsFunc(r.targets, func(own target) bool { return own.col == tg.col }) {
				c.rs.notes = append(c.rs.notes, fmt.Sprintf("rule %d does not look at %s, so skipping %s changes nothing", id, tg.name, s))
			}
			r.excludes = append(r.excludes, tg)
		}
	}
}

// addTagSkips applies the configuration's TagSkips to every active CRS
// rule with the tag, outside files 901, 949 and 959.
func (c *compiler) addTagSkips(cfg Config) {
	tags := make([]string, 0, len(cfg.TagSkips))
	for tag := range cfg.TagSkips {
		tags = append(tags, tag)
	}
	slices.Sort(tags)
	for _, tag := range tags {
		var rules []*rule
		for _, r := range c.rules {
			if scoped(r.pos.File) && slices.Contains(r.tags, tag) {
				rules = append(rules, r)
			}
		}
		if len(rules) == 0 {
			c.errs = append(c.errs, fmt.Errorf("tag %s, which should skip variables, is on no active CRS rule outside files 901, 949 and 959", tag))
			continue
		}
		for _, s := range cfg.TagSkips[tag] {
			tg, err := skipTarget(s)
			if err != nil {
				c.errs = append(c.errs, fmt.Errorf("tag %s, variable %q: %v", tag, s, err))
				continue
			}
			looked := false
			for _, r := range rules {
				looked = looked || slices.ContainsFunc(r.targets, func(own target) bool { return own.col == tg.col })
				r.excludes = append(r.excludes, tg)
			}
			if !looked {
				c.rs.notes = append(c.rs.notes, fmt.Sprintf("no rule with the tag %s looks at %s, so skipping %s changes nothing", tag, tg.name, s))
			}
		}
	}
}

// addTryOut marks the configuration's tried rules (TryOut, TryOutScopes)
// in the rule set and in their statuses.
func (c *compiler) addTryOut(cfg Config) {
	if len(cfg.TryOut) == 0 && len(cfg.TryOutScopes) == 0 {
		return
	}
	c.rs.tried = make([]bool, len(c.rules))
	reasons := map[int]string{}
	ids := make([]int, 0, len(cfg.TryOut))
	for id := range cfg.TryOut {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		r, ok := c.byID[id]
		switch {
		case !ok && c.excluded[id] != "":
			c.errs = append(c.errs, fmt.Errorf("rule %d is excluded, so it cannot be tried out", id))
		case !ok:
			c.errs = append(c.errs, fmt.Errorf("rule %d, which should be tried out, is in none of the loaded files or not active", id))
		default:
			c.rs.tried[r.index] = true
			reasons[id] = cfg.TryOut[id]
		}
	}
	for _, sc := range cfg.TryOutScopes {
		found := false
		for _, r := range c.rules {
			if scoped(r.pos.File) && (sc.File == FileNumber(r.pos.File) || sc.Tag != "" && slices.Contains(r.tags, sc.Tag)) {
				found = true
				if !c.rs.tried[r.index] {
					c.rs.tried[r.index] = true
					reasons[r.id] = sc.Reason
				}
			}
		}
		if !found {
			c.errs = append(c.errs, fmt.Errorf("%s tries out no rule: no active CRS rule outside files 901, 949 and 959 is in it", sc.what()))
		}
	}
	for i, st := range c.rs.statuses {
		if reason, ok := reasons[st.ID]; ok && st.Active {
			c.rs.statuses[i].TryOut, c.rs.statuses[i].TryOutReason = true, reason
		}
	}
}

// addSettings makes the configuration's Settings the starting values of
// every request, with the checks NewTuning makes for an application's.
func (c *compiler) addSettings(cfg Config) {
	names := make([]string, 0, len(cfg.Settings))
	for name := range cfg.Settings {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if err := c.rs.checkSetting(name); err != nil {
			c.errs = append(c.errs, err)
			continue
		}
		c.rs.initial[name] = cfg.Settings[name]
	}
}

// markSensitiveTexts works out which rules have a msg or logdata that can
// carry request content, so the output layer can hide it (M11).
//
// A TX variable is tainted when some setvar fills it from the matched value,
// from a capture, or from another tainted variable. The loop repeats until
// no new variable is found, because taint can pass through several setvars.
func (c *compiler) markSensitiveTexts() {
	tainted := map[string]bool{}
	for changed := true; changed; {
		changed = false
		for _, first := range c.rules {
			for r := first; r != nil; r = r.next {
				for _, sv := range r.setvars {
					if !sv.unset && !tainted[sv.key] && sv.value.usesRequestContent(tainted) {
						tainted[sv.key] = true
						changed = true
					}
				}
			}
		}
	}
	for _, first := range c.rules {
		first.msgSensitive = first.msg.usesRequestContent(tainted)
		first.logdataSensitive = first.logdata.usesRequestContent(tainted)
	}
}

func newCompiler(level int) *compiler {
	return &compiler{
		rs: &RuleSet{
			level: level,
			// What CRS's own setup rule 900000 does: it sets the blocking
			// level, and rule 901 derives the detection level from it.
			initial: map[string]string{"blocking_paranoia_level": strconv.Itoa(level)},
			opTexts: map[*rule]string{},
		},
		byID:      map[int]*rule{},
		excluded:  map[int]string{},
		ids:       map[int]seclang.Position{},
		markers:   map[string]bool{},
		defaults:  map[int]defaults{},
		usedExcl:  map[int]bool{},
		skipSites: map[string]seclang.Position{},
	}
}

// compiler holds what is needed while the files are turned into a RuleSet.
type compiler struct {
	rs    *RuleSet
	errs  []error
	rules []*rule // the first rule of every active chain
	byID  map[int]*rule

	excluded map[int]string // rule id -> reason, from the configuration
	usedExcl map[int]bool
	// scoped are the configuration's exclusions of files and tags;
	// usedScoped[i] is true once scoped[i] left a rule out.
	scoped     []Scope
	usedScoped []bool
	ids        map[int]seclang.Position
	markers    map[string]bool
	skipSites  map[string]seclang.Position // marker -> a rule that jumps to it
	defaults   map[int]defaults            // phase -> SecDefaultAction in force

	own bool // the own-rules file is being added

	ops operator.Options // how the operators are prepared
}

// defaults is what a SecDefaultAction gives to the rules of its phase.
type defaults struct {
	log        bool
	action     string
	transforms []string
}

func (c *compiler) errorf(pos seclang.Position, format string, args ...any) {
	c.errs = append(c.errs, &seclang.Error{Pos: pos, Msg: fmt.Sprintf(format, args...)})
}

func (c *compiler) addFile(directives []seclang.Directive) {
	for i := 0; i < len(directives); i++ {
		d := directives[i]
		switch d.Kind {
		case seclang.KindComponentSignature:
			c.rs.signature = d.Text

		case seclang.KindMarker:
			c.markers[d.Text] = true
			for p := range c.rs.phases {
				c.rs.phases[p] = append(c.rs.phases[p], item{marker: d.Text})
			}

		case seclang.KindDefaultAction:
			c.addDefaults(d)

		case seclang.KindUpdateTargetByID:
			c.updateTargets(d)

		case seclang.KindRule, seclang.KindAction:
			// A chain is the starter and the chained rules after it.
			end := i + 1
			for end < len(directives) && directives[end].Chained {
				end++
			}
			c.addRule(directives[i:end])
			i = end - 1
		}
	}
}

// updateTargets applies a SecRuleUpdateTargetById: its variables are added
// to the variable list of a rule that was loaded before it. CRS uses this
// to stop rules from looking at cookies known to be harmless.
//
// An update for a rule that is not active is not an error, because the CRS
// file of updates names rules of many files. It is recorded so the startup
// report can show it.
func (c *compiler) updateTargets(d seclang.Directive) {
	r, ok := c.byID[d.TargetID]
	if !ok {
		c.rs.ignoredUpdates = append(c.rs.ignoredUpdates, d.TargetID)
		return
	}
	for _, v := range d.Variables {
		t, err := compileTarget(v)
		switch {
		case err != nil:
			c.errorf(d.Pos, "SecRuleUpdateTargetById %d: %v", d.TargetID, err)
		case v.Exclude:
			r.excludes = append(r.excludes, t)
		default:
			r.targets = append(r.targets, t)
		}
	}
}

func (c *compiler) addDefaults(d seclang.Directive) {
	def := defaults{action: "pass"}
	phase := 0
	for _, a := range d.Actions {
		switch strings.ToLower(a.Name) {
		case "phase":
			phase, _ = strconv.Atoi(a.Value)
		case "log":
			def.log = true
		case "nolog":
			def.log = false
		case "pass", "deny":
			def.action = strings.ToLower(a.Name)
		case "t":
			def.transforms = append(def.transforms, a.Value)
		case "auditlog", "noauditlog", "status":
			// These concern audit logging and blocking, which the
			// engine does not do.
		default:
			c.errorf(d.Pos, "SecDefaultAction: action %s is not supported", a.Name)
		}
	}
	if phase < 1 || phase > 5 {
		c.errorf(d.Pos, "SecDefaultAction needs a phase from 1 to 5")
		return
	}
	c.defaults[phase] = def
}

// addRule compiles one rule or chain, or records it as excluded.
func (c *compiler) addRule(chain []seclang.Directive) {
	first := chain[0]
	if prev, dup := c.ids[first.ID]; dup {
		c.errorf(first.Pos, "rule id %d is already used at %s", first.ID, prev)
		return
	}
	c.ids[first.ID] = first.Pos

	status := RuleStatus{ID: first.ID, Pos: first.Pos, Phase: phaseOf(first), ParanoiaLevel: levelOf(first), Msg: msgOf(first)}
	if c.own {
		status.Own, status.Applications = true, applicationsOf(first)
	}
	status.Tags = first.ActionValues("tag")
	if status.Phase == phaseLogging && FileNumber(first.Pos.File) != 0 {
		// CRS's file 980 uses phase 5 only to write ModSecurity's log line
		// with both scores, which every record carries anyway (B1 of
		// docs/engine/development-plan-response-rules.md).
		status.Reason = LoggingReason
		c.rs.statuses = append(c.rs.statuses, status)
		return
	}
	if reason, ok := c.excluded[first.ID]; ok {
		c.usedExcl[first.ID] = true
		status.Reason = reason
		c.rs.statuses = append(c.rs.statuses, status)
		return
	}
	if !c.own && scoped(first.Pos.File) {
		for i, ex := range c.scoped {
			if ex.File == FileNumber(first.Pos.File) || ex.Tag != "" && slices.Contains(status.Tags, ex.Tag) {
				c.usedScoped[i] = true
				status.Reason, status.By = ex.Reason, ex.what()
				c.rs.statuses = append(c.rs.statuses, status)
				return
			}
		}
	}

	before := len(c.errs)
	var head, tail *rule
	for i, d := range chain {
		r := c.compileOne(d, first, i > 0)
		if err := operator.RE2Refused(r.op); err != nil {
			status.RE2Refused = true
			c.rs.notes = append(c.rs.notes, fmt.Sprintf("rule %d: RE2 does not take its expression (%v), so Go's regexp runs it", first.ID, err))
		}
		if head == nil {
			head = r
		} else {
			tail.next = r
		}
		tail = r
	}
	if len(c.errs) > before {
		return
	}

	status.Active = true
	c.rs.statuses = append(c.rs.statuses, status)
	c.rs.phases[head.phase] = append(c.rs.phases[head.phase], item{rule: head})
	head.index = len(c.rules)
	c.rules = append(c.rules, head)
	c.byID[head.id] = head
	if head.skipAfter != "" {
		c.skipSites[head.skipAfter] = head.pos
	}
}

// phaseOf returns the phase a rule names. ModSecurity's default is 2.
// levelOf returns N of the tag "paranoia-level/N", or 0 without such a tag.
func levelOf(d seclang.Directive) int {
	for _, tag := range d.ActionValues("tag") {
		if level, ok := strings.CutPrefix(tag, "paranoia-level/"); ok {
			n, _ := strconv.Atoi(level)
			return n
		}
	}
	return 0
}

// msgOf returns the text of the rule's msg action, or "" without one.
func msgOf(d seclang.Directive) string {
	if values := d.ActionValues("msg"); len(values) > 0 {
		return values[len(values)-1]
	}
	return ""
}

func phaseOf(d seclang.Directive) int {
	if values := d.ActionValues("phase"); len(values) > 0 {
		n, _ := strconv.Atoi(values[len(values)-1])
		return n
	}
	return phaseRequestBody
}

// compileOne compiles one directive of a chain. Problems are added to
// c.errs with the position of the directive and the id of the chain.
func (c *compiler) compileOne(d, first seclang.Directive, chained bool) *rule {
	fail := func(format string, args ...any) {
		c.errorf(d.Pos, "rule %d: %s", first.ID, fmt.Sprintf(format, args...))
	}
	r := &rule{id: first.ID, pos: d.Pos, phase: phaseOf(first), wordID: -1}
	if r.phase < phaseRequestHeaders || r.phase > phaseResponseBody {
		if !chained {
			fail("phase %d is not supported; phases 1 to 4 are", r.phase)
		}
		r.phase = phaseRequestBody
	}
	def := c.defaults[r.phase]

	if d.Kind == seclang.KindAction {
		r.always = true
	} else {
		c.compileTargets(d, r, fail)

		op, err := operator.NewWith(d.Operator.Name, d.Operator.Argument, d.Operator.Negated, filepath.Dir(d.Pos.File), c.ops)
		if err != nil {
			fail("%v", err)
		}
		r.op = op
		c.rs.opTexts[r] = operatorText(d.Operator.Name, d.Operator.Argument, d.Operator.Negated)
		if r.opArg, err = parseTemplate(d.Operator.Argument); err != nil {
			fail("operator argument: %v", err)
		}
		switch strings.ToLower(d.Operator.Name) {
		case "contains", "containsword", "beginswith", "endswith", "streq":
			if !d.Operator.Negated && !r.opArg.macro {
				r.literal = d.Operator.Argument
			}
		}
	}

	transforms := append([]string(nil), def.transforms...)
	r.log, r.action = def.log, def.action
	for _, a := range d.Actions {
		name := strings.ToLower(a.Name)
		if chained && !allowedInChain[name] {
			fail("action %s is not supported on a chained rule", a.Name)
			continue
		}
		switch name {
		case "id", "phase", "chain", "ver", "status", "auditlog", "noauditlog":
			// id, phase and chain are already handled. The others
			// concern audit logging and blocking.
		case "t":
			transforms = append(transforms, a.Value)
		case "multimatch":
			r.multiMatch = true
		case "capture":
			r.capture = true
		case "setvar":
			sv, err := parseSetvar(a.Value)
			if err != nil {
				fail("setvar:%s: %v", a.Value, err)
			}
			r.setvars = append(r.setvars, sv)
		case "log", "nolog":
			r.log = name == "log"
		case "pass", "deny":
			r.action = name
		case "block":
			// block means "do what SecDefaultAction says".
			r.action = def.action
		case "ctl":
			if err := parseCtl(a.Value, r); err != nil {
				fail("ctl:%s: %v", a.Value, err)
			}
		case "skipafter":
			r.skipAfter = a.Value
		case "msg":
			var err error
			if r.msg, err = parseTemplate(a.Value); err != nil {
				fail("msg: %v", err)
			}
		case "logdata":
			var err error
			if r.logdata, err = parseTemplate(a.Value); err != nil {
				fail("logdata: %v", err)
			}
		case "severity":
			r.severity = a.Value
		case "tag":
			r.tags = append(r.tags, a.Value)
		default:
			fail("action %s is not supported", a.Name)
		}
	}

	var err error
	if r.transforms, err = transform.Resolve(transforms); err != nil {
		fail("%v", err)
	}
	return r
}

// allowedInChain are the actions a chained rule may carry. Everything that
// describes or steers the rule as a whole belongs on the first rule.
var allowedInChain = map[string]bool{
	"t": true, "setvar": true, "capture": true, "multimatch": true, "chain": true, "ctl": true,
}

func (c *compiler) compileTargets(d seclang.Directive, r *rule, fail func(string, ...any)) {
	for _, v := range d.Variables {
		t, err := compileTarget(v)
		switch {
		case err != nil:
			fail("%v", err)
		case v.Exclude && v.Count:
			fail("variable %s: ! and & cannot be combined", v)
		case v.Exclude:
			r.excludes = append(r.excludes, t)
		default:
			r.targets = append(r.targets, t)
		}
	}
}

// parseCtl compiles a ctl action and adds it to the rule. The supported
// forms:
//
//	ctl:ruleRemoveTargetByTag=TAG;VARIABLE  rules with a fitting tag stop
//	                                        looking at the variable
//	ctl:ruleRemoveById=ID or =FIRST-LAST    these rules do not run
//	ctl:ruleRemoveByTag=TAG                 rules with a fitting tag do not run
//	ctl:requestBodyProcessor=JSON           read the body with this reader:
//	                                        URLENCODED, MULTIPART, JSON or XML
//
// TAG is a regular expression matched against each tag of a rule, as in
// ModSecurity. Every form lasts until the end of the request.
//
// Three more forms are accepted and change nothing, because they describe
// what this engine does anyway:
//
//	ctl:ruleEngine=DetectionOnly        it never blocks
//	ctl:auditEngine=...                 it keeps no audit log
//	ctl:forceRequestBodyVariable=On     it gives REQUEST_BODY a value for
//	                                    every body without a reader
//
// Any other ctl is an error.
func parseCtl(s string, r *rule) error {
	name, value, _ := strings.Cut(s, "=")
	switch strings.ToLower(name) {
	case "ruleremovetargetbytag":
		tag, variable, ok := strings.Cut(value, ";")
		if !ok || tag == "" || variable == "" {
			return errors.New("expected TAG;VARIABLE")
		}
		tagRe, err := regexp.Compile(tag)
		if err != nil {
			return err
		}
		collection, selector, _ := strings.Cut(variable, ":")
		t, err := compileTarget(seclang.Variable{Collection: strings.ToUpper(collection), Selector: selector})
		if err != nil {
			return err
		}
		r.removals = append(r.removals, targetRemoval{tag: tagRe, target: t})
	case "ruleremovebyid":
		firstText, lastText, isRange := strings.Cut(value, "-")
		first, err := strconv.Atoi(firstText)
		last := first
		if err == nil && isRange {
			last, err = strconv.Atoi(lastText)
		}
		if err != nil || first <= 0 || last < first {
			return fmt.Errorf("%q is not a rule id or a range of ids", value)
		}
		r.ruleRemovals = append(r.ruleRemovals, ruleRemoval{first: first, last: last})
	case "ruleremovebytag":
		if value == "" {
			return errors.New("no tag is given")
		}
		tagRe, err := regexp.Compile(value)
		if err != nil {
			return err
		}
		r.ruleRemovals = append(r.ruleRemovals, ruleRemoval{tag: tagRe})
	case "requestbodyprocessor":
		format, ok := bodyFormats[strings.ToUpper(value)]
		if !ok {
			return fmt.Errorf("body processor %q is not supported", value)
		}
		r.bodyFormat = format
	case "ruleengine":
		if !strings.EqualFold(value, "DetectionOnly") {
			return errors.New("only ctl:ruleEngine=DetectionOnly is supported; this engine never blocks")
		}
	case "auditengine":
	case "forcerequestbodyvariable":
		if !strings.EqualFold(value, "On") {
			return errors.New("only ctl:forceRequestBodyVariable=On is supported")
		}
	default:
		return fmt.Errorf("ctl:%s is not supported", name)
	}
	return nil
}

// parseSetvar compiles the value of a setvar action:
//
//	tx.name=value    set
//	tx.name=+value   add to the current number
//	tx.name=-value   subtract from it
//	tx.name          set to 1
//	!tx.name         remove
func parseSetvar(s string) (setvar, error) {
	var sv setvar
	name, value, hasValue := strings.Cut(s, "=")
	if strings.HasPrefix(name, "!") {
		if hasValue {
			return sv, errors.New("! and = cannot be combined")
		}
		sv.unset = true
		name = name[1:]
	}
	if !hasValue {
		value = "1"
	}

	col, key, ok := strings.Cut(name, ".")
	if !ok || !strings.EqualFold(col, "tx") || key == "" {
		return sv, errors.New("only tx.name variables are supported")
	}
	var err error
	if strings.Contains(key, "%{") {
		if sv.keyParts, err = parseTemplate(key); err != nil {
			return sv, err
		}
	}
	sv.key = strings.ToLower(key)
	sv.relative = strings.HasPrefix(value, "+") || strings.HasPrefix(value, "-")

	sv.value, err = parseTemplate(value)
	return sv, err
}
