package dashboard

// The preview of pending changes (W8 of
// docs/dashboard/development-plan-dashboard-control.md). Records keep what each rule
// matched and what it added to the score, not whole requests (R4). So a
// change that takes detection away, a rule off or skipping a place, a
// lower level, a rule file left out, can be worked out exactly from the
// records: their findings without the ones it removes, their score added
// up again. A change that adds detection can't: the requests themselves
// would be needed. The preview says which is which.

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/EfeSipahi/ids-system/internal/config"
	"github.com/EfeSipahi/ids-system/internal/engine"
	"github.com/EfeSipahi/ids-system/internal/profile"
	"github.com/EfeSipahi/ids-system/internal/record"
	"github.com/EfeSipahi/ids-system/internal/result"
	"github.com/EfeSipahi/ids-system/internal/upgrade"
)

// preview is what an object's pending changes would do to the records
// kept.
type preview struct {
	Object  string `json:"object"`
	Reach   string `json:"reach"`
	Changes int    `json:"changes"`
	// Error says why the changes can't be applied as they are, such as a
	// file changed by hand since they were added.
	Error string `json:"error,omitempty"`
	// Records are those of the reach, every one kept, and Alerts those of
	// them that are alerts under the settings now; Since is the oldest.
	Records int       `json:"records"`
	Alerts  int       `json:"alerts"`
	Since   time.Time `json:"since,omitzero"`
	// AlertsRemoved would no longer be alerts, RecordsRemoved would no
	// longer be recorded at all, and AlertsAdded would become alerts.
	AlertsRemoved  int `json:"alerts_removed"`
	RecordsRemoved int `json:"records_removed"`
	AlertsAdded    int `json:"alerts_added"`
	// The alerts removed by their mark: RealAttacks is the warning (W8).
	RealAttacks    int `json:"real_attacks"`
	FalsePositives int `json:"false_positives"`
	NotReviewed    int `json:"not_reviewed"`
	// ByAssistant counts the alerts removed by the verdict of the
	// assistant's marks that no person confirmed (MA4): shown apart, never
	// in the counts above.
	ByAssistant map[string]int `json:"by_assistant,omitempty"`
	// ByRule counts the alerts removed by the rule whose findings went.
	ByRule []item `json:"by_rule"`
	// Examples are alerts removed, those marked real attack first, then
	// the newest.
	Examples []row `json:"examples"`
	// Untested names what the records can't tell.
	Untested []string `json:"untested"`
	// Upgrade is the report of a pending change of the rule set's version
	// (Q6 of docs/engine/development-plan-config-format.md).
	Upgrade *upgrade.Report `json:"upgrade,omitempty"`
	// AlertsOut is what the changes do to the alerts sent out
	// (alerts_out_api.go).
	AlertsOut *alertsPreview `json:"alerts_out,omitempty"`
	// OnlyAlerts is true when the changes are all of the alerts sent
	// out: the records are not worked on.
	OnlyAlerts bool `json:"only_alerts,omitempty"`
	// AlertsRemovedByML counts the alerts removed that the ML layer made
	// alerts, and AlertsAddedByML those it would make (preview_ml.go).
	AlertsRemovedByML int `json:"alerts_removed_by_ml,omitempty"`
	AlertsAddedByML   int `json:"alerts_added_by_ml,omitempty"`
	// MLThreshold is the threshold preview of an application's new ML
	// threshold.
	MLThreshold *mlThresholdPreview `json:"ml_threshold,omitempty"`

	// mlChange is the application's ML threshold before and after, which
	// the threshold preview needs.
	mlChange *mlThresholdChange
}

// maxExamples is how many removed alerts the preview lists.
const maxExamples = 10

// tuning is what decides whether a rule runs for one application.
type tuning struct {
	level int
	mode  string
	off   map[int]bool
	skips map[int][]string
	// tried are the rules tried out (Q5 of
	// docs/engine/development-plan-config-format.md): they find, and
	// count for nothing.
	tried map[int]bool
	// paths are the exceptions for some paths only (Q4).
	paths    []pathTuning
	settings string // its CRS settings, as text
	// ml are its settings of the ML layer.
	ml mlTuning
}

// pathTuning is an application's exception for some paths only.
type pathTuning struct {
	key   string // what it names and its paths, with the change
	fits  func(path string) bool
	off   map[int]bool
	skips map[int][]string
	tried map[int]bool
}

// state is what decides whether a rule runs, for every application.
type state struct {
	files    map[string]bool // the rule files loaded, by name
	excluded map[int]bool
	// skips and tried are the policy's, for every application: a rule's
	// or a tag's skipped places, and the rules tried out (format 1).
	skips map[int][]string
	tried map[int]bool
	// version is the rule set's version (format 1), and gone the rules of
	// the records' run that another version of it no longer has.
	version string
	gone    map[int]bool
	level   int
	apps    map[string]*tuning // by name; "none" for no application
	hosts   map[string]string  // the hosts and paths of each application, as text
	require bool
	limit   int
	// own are the own rules of the configuration, by id, with the
	// applications each is for (nil: every request), and ownText their
	// text without those; ownErr says why they can't be read.
	own     map[int][]string
	ownText map[int]string
	ownErr  error
	// ml is the ML layer, nil without one; mlErr says why it can't be
	// opened.
	ml    *mlState
	mlErr error
}

// needsRules reports whether the preview needs a configuration's rules
// loaded: to find the rules of a group or a tag (Q4).
func needsRules(p *config.Product) bool {
	if len(p.ExcludeScopes) > 0 || len(p.TryOutScopes) > 0 || len(p.TagSkips) > 0 {
		return true
	}
	for _, a := range p.Applications {
		if a.Loaded != nil && slices.ContainsFunc(a.Loaded.Exceptions, func(ex profile.Exception) bool { return ex.Group != 0 || ex.Tag != "" }) {
			return true
		}
	}
	return false
}

// newState works out a configuration's state. rules are its rules loaded,
// needed when needsRules says so and nil otherwise; with them, groups and
// tags are their rules.
func newState(p *config.Product, rules *engine.RuleSet) *state {
	st := &state{files: map[string]bool{}, excluded: map[int]bool{}, skips: map[int][]string{}, tried: map[int]bool{}, gone: map[int]bool{}, level: p.Level(), apps: map[string]*tuning{}, hosts: map[string]string{}, require: p.RequireProfile}
	if p.RuleSet != nil {
		st.version = p.RuleSet.Version
	}
	for id, vars := range p.Skips {
		st.skips[id] = vars
	}
	for id := range p.TryOut {
		st.tried[id] = true
	}
	var apps *profile.Set
	if rules != nil {
		for _, rs := range rules.Statuses() {
			if !rs.Active {
				st.excluded[rs.ID] = true
			}
			if rs.TryOut {
				st.tried[rs.ID] = true
			}
			for tag, vars := range p.TagSkips {
				if slices.Contains(rs.Tags, tag) && engine.FileNumber(rs.Pos.File) != 0 && !engine.Protected(engine.FileNumber(rs.Pos.File)) {
					st.skips[rs.ID] = append(st.skips[rs.ID], vars...)
				}
			}
		}
		apps, _ = profile.NewSet(rules, p.Applications, p.RequireProfile)
	}
	for _, f := range p.Files {
		st.files[filepath.Base(f)] = true
	}
	if p.OwnRules != "" {
		st.files[filepath.Base(p.OwnRules)] = true
		st.own, st.ownText = map[int][]string{}, map[int]string{}
		rules, err := engine.ReadOwnRules(p.Config)
		st.ownErr = err
		for _, r := range rules {
			st.own[r.ID] = r.Applications
			st.ownText[r.ID] = withoutScope(r.Text)
		}
	}
	for _, ex := range p.Exclude {
		st.excluded[ex.ID] = true
	}
	if p.RequestBodyLimit != nil {
		st.limit = *p.RequestBodyLimit
	}
	st.ml, st.mlErr = newMLState(p)
	st.apps[profile.NoApplication] = &tuning{level: st.level}
	for _, a := range p.Applications {
		t := &tuning{level: a.Loaded.ParanoiaLevel, mode: a.Loaded.Mode, off: map[int]bool{}, skips: map[int][]string{}, tried: map[int]bool{}, ml: newMLTuning(a.Loaded)}
		if t.level == 0 {
			t.level = st.level
		}
		// The exceptions, with the rules of each group and tag when the
		// rules are loaded; without, each names one rule.
		var list []profile.ExceptionStatus
		if set := apps; set != nil && set.ByName(a.Name) != nil {
			list = set.ByName(a.Name).Exceptions
		} else {
			for _, ex := range a.Loaded.Exceptions {
				list = append(list, profile.ExceptionStatus{Exception: ex})
			}
		}
		var settings []string
		for _, ex := range list {
			if ex.Setting != "" && ex.Value != nil {
				settings = append(settings, ex.Setting+"="+*ex.Value)
				continue
			}
			ids := ex.RuleIDs
			if ex.Rule != 0 {
				ids = []int{ex.Rule}
			}
			off, skips, tried := t.off, t.skips, t.tried
			if len(ex.Paths) > 0 {
				fits, err := profile.PathsMatcher(ex.Paths)
				if err != nil {
					continue
				}
				pt := pathTuning{key: result.ExceptionText(ex.Exception), fits: fits, off: map[int]bool{}, skips: map[int][]string{}, tried: map[int]bool{}}
				t.paths = append(t.paths, pt)
				off, skips, tried = pt.off, pt.skips, pt.tried
			}
			for _, id := range ids {
				switch {
				case ex.Off:
					off[id] = true
				case ex.TryOut:
					tried[id] = true
				default:
					skips[id] = append(skips[id], ex.Skip...)
				}
			}
		}
		sort.Strings(settings)
		t.settings = strings.Join(settings, "\n")
		st.apps[a.Name] = t
		st.hosts[a.Name] = strings.Join(a.Hosts, ",") + " " + strings.Join(a.Paths, ",")
	}
	return st
}

// runs reports whether rule runs for an application. An own rule runs
// while the own-rules file has it, for the applications it names.
func (st *state) runs(rule record.Rule, app string) bool {
	t := st.apps[app]
	switch {
	case t == nil, !st.files[rule.File], st.excluded[rule.ID], st.gone[rule.ID], t.off[rule.ID]:
		return false
	}
	if rule.Own {
		apps, ok := st.own[rule.ID]
		if !ok || apps != nil && !slices.Contains(apps, app) {
			return false
		}
	}
	return rule.ParanoiaLevel == 0 || rule.ParanoiaLevel <= t.level
}

// finds reports whether a finding of rule is still found in an
// application's request on path: its rule runs there and does not skip
// the place, for every path or for this one. counts says whether it also
// counts for the score: it is not tried out.
func (st *state) finds(rule record.Rule, app, path, location string) (finds, counts bool) {
	t := st.apps[app]
	if !st.runs(rule, app) {
		return false, false
	}
	counts = !st.tried[rule.ID] && !t.tried[rule.ID]
	skipped := func(targets []string) bool {
		return location != "" && slices.ContainsFunc(targets, func(target string) bool { return skipMatches(target, location) })
	}
	if skipped(st.skips[rule.ID]) || skipped(t.skips[rule.ID]) {
		return false, false
	}
	for _, pt := range t.paths {
		if !pt.fits(path) {
			continue
		}
		if pt.off[rule.ID] || skipped(pt.skips[rule.ID]) {
			return false, false
		}
		counts = counts && !pt.tried[rule.ID]
	}
	return true, counts
}

// skipMatches reports whether a skipped variable, as an exception writes
// it ("ARGS:pwd", "ARGS", "ARGS:/^json\./"), covers the place a finding
// names ("ARGS:pwd"). A chained rule's place may be named through
// MATCHED_VARS.
func skipMatches(target, location string) bool {
	location = strings.TrimPrefix(location, "MATCHED_VARS:")
	tcol, tkey, hasKey := strings.Cut(target, ":")
	lcol, lkey, _ := strings.Cut(location, ":")
	if !strings.EqualFold(tcol, lcol) {
		return false
	}
	if !hasKey {
		return true
	}
	if len(tkey) >= 2 && strings.HasPrefix(tkey, "/") && strings.HasSuffix(tkey, "/") {
		re, err := regexp.Compile("(?i)" + tkey[1:len(tkey)-1])
		return err == nil && re.MatchString(lkey)
	}
	return strings.EqualFold(tkey, lkey)
}

// previewChanges works out what the changes from before to after would do
// to the records of the reach: an application's records, or every record.
// beforeRules and afterRules are their rules loaded, when needsRules says
// they are needed, or nil.
func (s *store) previewChanges(object string, before, after *config.Product, beforeRules, afterRules *engine.RuleSet) preview {
	p := preview{Object: object, Reach: reach(object), ByRule: []item{}, Examples: []row{}, Untested: []string{}}
	old, now := newState(before, beforeRules), newState(after, afterRules)
	// Another version of the rule set: its report, and the rules it no
	// longer has stop finding.
	if old.version != "" && now.version != "" && old.version != now.version {
		r, err := upgrade.Make(before, now.version)
		if err != nil {
			p.Error = "the upgrade report can't be made: " + err.Error()
			return p
		}
		p.Upgrade = r
		for _, g := range r.GoneRules {
			now.gone[g.ID] = true
		}
		p.Untested = append(p.Untested, fmt.Sprintf("%s %s has %d new and %d changed rules: what they would find can't be told from the records; try request files with Analyse files.", r.Name, r.To, len(r.NewRules), len(r.ChangedRules)))
	}
	for _, st := range []*state{old, now} {
		if st.ownErr != nil && p.Error == "" {
			p.Error = "the own rules can't be read: " + st.ownErr.Error()
		}
		if st.mlErr != nil && p.Error == "" {
			p.Error = "the ML layer can't be opened: " + st.mlErr.Error()
		}
	}
	app := objectApp(object)
	if o, n := old.apps[app], now.apps[app]; object != objectGlobal && o != nil && n != nil && old.ml != nil && now.ml != nil && old.ml.model == now.ml.model {
		if from, to := old.mlThreshold(app), now.mlThreshold(app); from != to {
			p.mlChange = &mlThresholdChange{app: app, model: now.ml.model, from: from, to: to}
		}
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	run, ok := s.latestRun()
	rules := map[int]record.Rule{}
	if ok {
		for _, r := range s.rules[run.Run] {
			rules[r.ID] = r
		}
	}
	p.Untested = append(p.Untested, nonNil(untested(old, now, rules))...)
	p.Untested = append(p.Untested, mlUntested(old, now)...)

	byRule := map[int]int{}
	type removed struct {
		e       *entry
		verdict string
	}
	var gone []removed
	for _, e := range s.entries {
		name := appKey(e.app)
		if object != objectGlobal && !sameApp(e.app, app) {
			continue
		}
		if old.apps[name] == nil {
			// A record of an application the configuration no longer
			// has: the changes don't concern it.
			continue
		}
		p.Records++
		if p.Since.IsZero() || e.time.Before(p.Since) {
			p.Since = e.time
		}
		// Each finding counts under a state when its rule runs there and
		// does not skip its place. A record made before a rule was
		// switched off still has the rule's findings, so switching it
		// back on can be worked out too.
		// A finding of a rule tried out when the record was made is not
		// in its score: it is added where it counts.
		oldScore, newScore, oldLeft, newLeft := e.score, e.score, 0, 0
		// The outbound score the same way, from the response rules'
		// findings (B6 of docs/engine/development-plan-response-rules.md).
		oldOut, newOut := e.outbound, e.outbound
		var lost []int
		for _, f := range e.findings {
			r, known := rules[f.rule]
			if !known {
				if groupOf(f.rule).counts {
					oldLeft++
					newLeft++
				}
				continue
			}
			// found: the finding is still made (tried or not), so it keeps
			// the record; in: it counts for the score.
			foundOld, inOld := old.finds(r, name, e.path, f.location)
			foundNew, inNew := now.finds(r, name, e.path, f.location)
			before, after := &oldScore, &newScore
			if f.response {
				before, after = &oldOut, &newOut
			}
			switch {
			case f.tried && inOld:
				*before += f.weight
			case !f.tried && !inOld:
				*before -= f.weight
			}
			switch {
			case f.tried && inNew:
				*after += f.weight
			case !f.tried && !inNew:
				*after -= f.weight
			}
			if foundOld && groupOf(f.rule).counts {
				oldLeft++
			}
			if foundNew && groupOf(f.rule).counts {
				newLeft++
			}
			if inOld && !inNew && !slices.Contains(lost, f.rule) {
				lost = append(lost, f.rule)
			}
		}
		// The record's alert decision under the settings of now and of
		// after, so that a record of an older run, made with other
		// settings, counts only for what these changes do.
		outAlert := func(score int) bool { return e.outThreshold > 0 && score >= e.outThreshold }
		wasAlert := e.threshold > 0 && oldScore >= e.threshold || outAlert(oldOut) || e.profiled && old.apps[name].mode == profile.ModeAlert
		alert := e.threshold > 0 && newScore >= e.threshold || outAlert(newOut) || e.profiled && now.apps[name] != nil && now.apps[name].mode == profile.ModeAlert
		// The ML layer's part (preview_ml.go). What a record can't tell
		// under one of the settings counts as unchanged.
		mlOld, mlOldAlert, okOld := old.mlFinds(e, name)
		mlNew, mlNewAlert, okNew := now.mlFinds(e, name)
		switch {
		case okOld && !okNew:
			mlNew, mlNewAlert = mlOld, mlOldAlert
		case okNew && !okOld:
			mlOld, mlOldAlert = mlNew, mlNewAlert
		}
		// An alert that only the ML layer makes or made.
		if !wasAlert && !alert {
			switch {
			case mlOldAlert && !mlNewAlert:
				p.AlertsRemovedByML++
			case mlNewAlert && !mlOldAlert:
				p.AlertsAddedByML++
			}
		}
		wasAlert, alert = wasAlert || mlOldAlert, alert || mlNewAlert
		if wasAlert {
			p.Alerts++
		}
		switch {
		case wasAlert && !alert:
			p.AlertsRemoved++
			v := s.marks.verdict(e.id)
			switch v {
			case verdictRealAttack:
				p.RealAttacks++
			case verdictFalsePositive:
				p.FalsePositives++
			case verdictNotReviewed:
				p.NotReviewed++
			}
			if a := s.marks.assistantVerdict(e.id); a != "" {
				if p.ByAssistant == nil {
					p.ByAssistant = map[string]int{}
				}
				p.ByAssistant[a]++
			}
			for _, id := range lost {
				if groupOf(id).counts {
					byRule[id]++
				}
			}
			gone = append(gone, removed{e, v})
		case !wasAlert && alert:
			p.AlertsAdded++
		}
		// A record is kept for a rule's finding, the profile's, an
		// incomplete analysis or the ML layer's finding (ML4).
		keptOld := oldLeft > 0 || e.profiled || e.incomplete || mlOld
		keptNew := newLeft > 0 || e.profiled || e.incomplete || mlNew
		if keptOld && !keptNew {
			p.RecordsRemoved++
		}
	}
	p.ByRule = topInts(byRule)
	for i := range p.ByRule {
		if r, ok := rules[atoi(p.ByRule[i].Key)]; ok {
			p.ByRule[i].Msg = r.Msg
		}
	}
	sort.SliceStable(gone, func(i, j int) bool {
		ri, rj := gone[i].verdict == verdictRealAttack, gone[j].verdict == verdictRealAttack
		if ri != rj {
			return ri
		}
		return gone[i].e.time.After(gone[j].e.time)
	})
	for _, g := range gone[:min(len(gone), maxExamples)] {
		e := g.e
		p.Examples = append(p.Examples, row{
			ID: e.id, Time: e.time, Alert: e.alert, Score: e.score, IP: e.ip, Method: e.method, Host: e.host,
			Path: e.path, Rules: nonNil(e.rules), Groups: nonNil(e.groups), Locations: nonNil(e.locations),
			Application: e.app, Verdict: g.verdict, AssistantVerdict: s.marks.assistantVerdict(e.id),
		})
	}
	return p
}

func atoi(s string) int {
	var n int
	fmt.Sscanf(s, "%d", &n)
	return n
}

// appTag is an own rule's tag that names an application (N5).
var appTag = regexp.MustCompile(`tag:'?` + regexp.QuoteMeta(engine.ApplicationTag) + `[^',"]*'?,?`)

// withoutScope is an own rule's text without the tags that say which
// requests it is for, its spaces and line breaks made one space: two
// rules with the same text so are the same but for whom they are for,
// which the preview can work out.
func withoutScope(text string) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(appTag.ReplaceAllString(text, ""), "\\\n", " ")), " ")
}

// untested names what the changes do that the records can't tell.
func untested(old, now *state, rules map[int]record.Rule) []string {
	var out, own []string
	// Own rules: a new one, or one whose conditions, message or severity
	// change, finds what the records can't show.
	var ownNew, ownChanged []int
	for id, text := range now.ownText {
		before, ok := old.ownText[id]
		switch {
		case !ok:
			ownNew = append(ownNew, id)
		case before != text:
			ownChanged = append(ownChanged, id)
		}
	}
	slices.Sort(ownNew)
	slices.Sort(ownChanged)
	for _, id := range ownNew {
		own = append(own, fmt.Sprintf("Own rule %d is new: the records keep only what rules found, so what it would find can't be told from them. Try it in the Test tab, with the pending changes, or on request files with Analyse files.", id))
	}
	for _, id := range ownChanged {
		own = append(own, fmt.Sprintf("Own rule %d changes: what it would find as it is written now can't be told from the records; they count its old findings above as they are. Try it in the Test tab, with the pending changes.", id))
	}
	more := map[string]int{} // rules that would run where they did not, by application
	for name, t := range now.apps {
		if old.apps[name] == nil {
			continue
		}
		for _, r := range rules {
			if now.runs(r, name) && !old.runs(r, name) {
				more[name]++
			}
		}
		for id, targets := range old.apps[name].skips {
			for _, target := range targets {
				if !slices.Contains(t.skips[id], target) && now.runs(rules[id], name) {
					more[name]++
				}
			}
		}
		// An exception for some paths taken back: on those paths more
		// runs than the records show.
		for _, pt := range old.apps[name].paths {
			if !slices.ContainsFunc(t.paths, func(n pathTuning) bool { return n.key == pt.key }) && (len(pt.off) > 0 || len(pt.skips) > 0) {
				more[name]++
			}
		}
	}
	// A higher level is said even when the start record lists none of the
	// rules it adds.
	raised := map[string][2]int{}
	for name, t := range now.apps {
		if o := old.apps[name]; o != nil && t.level > o.level {
			raised[name] = [2]int{o.level, t.level}
			if more[name] == 0 {
				more[name] = -1
			}
		}
	}
	names := make([]string, 0, len(more))
	for n := range more {
		names = append(names, n)
	}
	sort.Strings(names)
	const tell = "The records keep only what the rules found, so what more rules would find can't be told from them; try request files with Analyse files."
	for _, n := range names {
		who := "requests of no application"
		if n != profile.NoApplication {
			who = n
		}
		count := "more rules"
		if more[n] > 0 {
			count = fmt.Sprintf("%d more %s", more[n], plural(more[n], "rule", "rules"))
		}
		if r, ok := raised[n]; ok {
			out = append(out, fmt.Sprintf("The paranoia level for %s goes from %d to %d, so %s would run. %s", who, r[0], r[1], count, tell))
		} else {
			out = append(out, fmt.Sprintf("%s would look at more for %s: a rule or a place back on. Records made before it was switched off are counted above; records made while it was off can't show what it would have found. Try request files with Analyse files.", capitalise(count), who))
		}
	}
	for name := range now.apps {
		if name == profile.NoApplication {
			continue
		}
		if old.apps[name] == nil {
			out = append(out, fmt.Sprintf("%s is a new application: its requests are recorded as no application until it runs, so the records can't tell what its profile will find.", name))
		} else if old.apps[name].settings != now.apps[name].settings {
			out = append(out, fmt.Sprintf("The CRS settings of %s change; the records can't tell what the rules would find with them. Try request files with Analyse files.", name))
		}
		if old.apps[name] != nil && old.hosts[name] != now.hosts[name] {
			out = append(out, fmt.Sprintf("The hosts or paths of %s change, and with them which requests are its own; the records can't tell which requests would move.", name))
		}
	}
	for name := range old.apps {
		if now.apps[name] == nil {
			out = append(out, fmt.Sprintf("Without the application %s, its requests would run as requests of no application, at the default level and without a profile; the records can't tell what that finds.", name))
		}
	}
	if old.limit != now.limit {
		out = append(out, "A new body limit changes how much of each body is read; the records can't tell what a longer or shorter part would show.")
	}
	if now.require && !old.require {
		out = append(out, "Requests of no application would get a no_profile finding, so each of them would be recorded.")
	}
	sort.Strings(out[min(len(out), len(names)):])
	return append(out, own...)
}

func capitalise(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
