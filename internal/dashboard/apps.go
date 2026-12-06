package dashboard

// Applications and rules, each with a page of its own (decisions W1–W6 of
// docs/dashboard/development-plan-dashboard-control.md). An application's page shows
// what concerns that application only; a rule's page shows where the rule
// runs, for every application.

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/EfeSipahi/ids-system/internal/config"
	"github.com/EfeSipahi/ids-system/internal/profile"
	"github.com/EfeSipahi/ids-system/internal/record"
	"github.com/EfeSipahi/ids-system/internal/result"
	"github.com/EfeSipahi/ids-system/internal/seclang"
)

// appRow is one application of the Applications list, with what its
// records hold in the period.
type appRow struct {
	result.AppStartup
	// Running is false for an application that only old records have:
	// the newest run's configuration does not have it any more.
	Running        bool      `json:"running"`
	Records        int       `json:"records"`
	Alerts         int       `json:"alerts"`
	NotReviewed    int       `json:"not_reviewed"`
	FalsePositives int       `json:"false_positives"`
	LastAlert      time.Time `json:"last_alert,omitzero"`
}

// appsPage is the Applications list.
type appsPage struct {
	Range timeRange `json:"range"`
	Run   string    `json:"run,omitempty"`
	// DefaultLevel is the level of the requests of no application, and of
	// applications without their own.
	DefaultLevel   int      `json:"default_level"`
	RequireProfile bool     `json:"require_profile"`
	Applications   []appRow `json:"applications"`
	// None is the requests of no application.
	None appRow `json:"none"`
}

// appKey is the application a record counts for on the Applications list:
// its name, or "none" for a request of no application and for a record of a
// run without applications.
func appKey(app string) string {
	if app == "" {
		return profile.NoApplication
	}
	return app
}

// applications lists the applications of the newest run, then those that
// only older records have, with the counts of the period.
func (s *store) applications(r timeRange) appsPage {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p := appsPage{Range: r, Applications: []appRow{}, None: appRow{AppStartup: result.AppStartup{Name: profile.NoApplication, Hosts: []string{}, Exceptions: []profile.ExceptionStatus{}}, Running: true}}
	rows := map[string]*appRow{profile.NoApplication: &p.None}
	st, ok := s.latestRun()
	if ok {
		p.Run, p.DefaultLevel, p.RequireProfile = st.Run, st.Engine.ParanoiaLevel, st.RequireProfile
		p.None.ParanoiaLevel = st.Engine.ParanoiaLevel
		for _, a := range st.Applications {
			p.Applications = append(p.Applications, appRow{AppStartup: a, Running: true})
		}
	}
	for i := range p.Applications {
		rows[p.Applications[i].Name] = &p.Applications[i]
	}
	var gone []appRow
	row := func(name string) *appRow {
		if r := rows[name]; r != nil {
			return r
		}
		gone = append(gone, appRow{AppStartup: result.AppStartup{Name: name, Hosts: []string{}, Exceptions: []profile.ExceptionStatus{}}})
		return nil
	}
	for _, e := range s.entries {
		name := appKey(e.app)
		if rows[name] == nil && !slices.ContainsFunc(gone, func(g appRow) bool { return g.Name == name }) {
			row(name)
		}
	}
	for i := range gone {
		rows[gone[i].Name] = &gone[i]
	}
	for _, e := range s.entries {
		if !r.contains(e.time) {
			continue
		}
		a := rows[appKey(e.app)]
		a.Records++
		if e.alert {
			a.Alerts++
			if s.marks.verdict(e.id) == verdictNotReviewed {
				a.NotReviewed++
			}
			if e.time.After(a.LastAlert) {
				a.LastAlert = e.time
			}
		}
	}
	s.marks.each(func(l markLine) {
		if l.Verdict == verdictFalsePositive && r.contains(l.Alert.Time) {
			if a := rows[appKey(l.Alert.Application)]; a != nil {
				a.FalsePositives++
			}
		}
	})
	slices.SortFunc(gone, func(a, b appRow) int { return strings.Compare(a.Name, b.Name) })
	p.Applications = append(p.Applications, gone...)
	return p
}

// appPage is one application's settings as the newest run has them, and
// the paths its records went to.
type appPage struct {
	Range       timeRange `json:"range"`
	Application appRow    `json:"application"`
	Run         string    `json:"run,omitempty"`
	RunTime     time.Time `json:"run_time,omitzero"`
	// DefaultLevel is the level of the configuration, which an
	// application without its own level runs at.
	DefaultLevel int `json:"default_level"`
	// Paths are the paths of its records in the period, most first.
	Paths []item `json:"top_paths"`
}

var errNoApp = errors.New("no such application")

// application returns one application's page. An application that only
// old records have is found too, with Running false.
func (s *store) application(name string, r timeRange) (appPage, error) {
	list := s.applications(r)
	var found *appRow
	for i := range list.Applications {
		if list.Applications[i].Name == name {
			found = &list.Applications[i]
		}
	}
	if found == nil {
		return appPage{}, errNoApp
	}
	p := appPage{Range: r, Application: *found, Run: list.Run, DefaultLevel: list.DefaultLevel}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if st, ok := s.latestRun(); ok {
		p.RunTime = st.Time
	}
	paths := map[string]int{}
	for _, e := range s.entries {
		if r.contains(e.time) && sameApp(e.app, name) {
			paths[e.method+" "+e.path]++
		}
	}
	p.Paths = top(paths)
	return p, nil
}

// ruleStatus is a rule's status for one application, or for the requests
// of no application.
type ruleStatus struct {
	Application string `json:"application"`
	// Running is false for an application that only old records have.
	Running bool `json:"running"`
	Level   int  `json:"level"`
	// Status is "runs", "above" (its level is above the application's),
	// "off" (the application's exception), "tried" (tried out: it finds,
	// and is not counted), "not_for" (an own rule for other
	// applications), or "excluded" (for every application).
	Status   string   `json:"status"`
	Skips    []string `json:"skips,omitempty"`
	Reason   string   `json:"reason,omitempty"`
	NoEffect string   `json:"no_effect,omitempty"`
	// By names the group or tag of the exception, when it is not the
	// rule's own; OnPaths are the exceptions for some paths only.
	By      string     `json:"by,omitempty"`
	OnPaths []pathNote `json:"on_paths,omitempty"`
	Fired   int        `json:"fired"`
	// FalsePositives counts its records marked false positive.
	FalsePositives int `json:"false_positives"`
}

// rulePage is one rule: what it is, where it runs, and what it found.
type rulePage struct {
	Range timeRange   `json:"range"`
	Rule  record.Rule `json:"rule"`
	Group string      `json:"group"`
	Run   string      `json:"run"`
	Time  time.Time   `json:"time"`
	CRS   string      `json:"crs"`
	// DefaultLevel is the configuration's level.
	DefaultLevel int `json:"default_level"`
	// Text is the rule as written in its file, with the rules chained to
	// it; TextError says why it is missing.
	Text      string `json:"text,omitempty"`
	TextError string `json:"text_error,omitempty"`
	// Severity is an own rule's severity, read from its text: it sets the
	// rule's score (N6 of docs/engine/development-plan-own-rules.md).
	Severity string `json:"severity,omitempty"`
	// Statuses are its status for each application, then for the
	// requests of no application.
	Statuses []ruleStatus `json:"statuses"`
	// Fired counts the records where it found something; Tried those of
	// them where it was tried out, so it added nothing to the score.
	Fired          int      `json:"fired"`
	Tried          int      `json:"tried"`
	Alerts         int      `json:"alerts"`
	FalsePositives int      `json:"false_positives"`
	Series         []bucket `json:"series"`
	BucketSecs     int      `json:"bucket_seconds"`
	Locations      []item   `json:"top_locations"`
	Paths          []item   `json:"top_paths"`
	IPs            []item   `json:"top_ips"`
	// TestFile is the file of CRS's tests for the rule in the test tab's
	// folder, and Tests how many it has.
	TestFile string `json:"test_file,omitempty"`
}

var errNoRule = errors.New("no such rule")

// forApp reports whether rule is for the application app ("none" for
// requests of no application): every rule is, but an own rule that names
// other applications only (N5 of docs/engine/development-plan-own-rules.md).
func forApp(rule record.Rule, app string) bool {
	return !rule.Own || rule.Applications == nil || slices.Contains(rule.Applications, app)
}

// statusFor is a rule's status for the application app at level, with the
// application's exception.
func statusFor(rule record.Rule, app string, level int, exceptions []profile.ExceptionStatus) ruleStatus {
	st := ruleStatus{Application: app, Level: level, Status: "runs"}
	ex, onPaths := exceptionsOf(exceptions, rule.ID)
	st.OnPaths = onPaths
	switch {
	case !rule.Active:
		st.Status, st.Reason = "excluded", rule.Reason
	case !forApp(rule, app):
		st.Status = "not_for"
	case ex != nil && ex.Off:
		st.Status, st.Reason = "off", ex.Reason
	case rule.ParanoiaLevel > level:
		st.Status = "above"
	case ex != nil && ex.TryOut:
		st.Status, st.Reason = "tried", ex.Reason
	case rule.TryOut:
		st.Status, st.Reason, st.By = "tried", rule.TryOutReason, "every application"
	}
	if ex != nil {
		if len(ex.Skip) > 0 {
			st.Skips, st.Reason = ex.Skip, ex.Reason
		}
		st.NoEffect = ex.NoEffect
		if ex.Rule != rule.ID {
			st.By = profile.Target(ex.Exception)
		}
	}
	return st
}

// pathNote is an exception of a rule for some paths only.
type pathNote struct {
	// Change is "off", "tried out" or "skips ARGS:q".
	Change string   `json:"change"`
	Paths  []string `json:"paths"`
	Reason string   `json:"reason"`
	// By names the group or tag, when it is not the rule's own exception.
	By string `json:"by,omitempty"`
}

// exceptionsOf returns what an application's exceptions do to rule id
// (Q4, Q5 of docs/engine/development-plan-config-format.md): the exception
// for every path, the rule's own first, then one of its group or a tag;
// and those for some paths only.
func exceptionsOf(list []profile.ExceptionStatus, id int) (*profile.ExceptionStatus, []pathNote) {
	var whole *profile.ExceptionStatus
	var onPaths []pathNote
	for i := range list {
		ex := &list[i]
		if !ex.Covers(id) {
			continue
		}
		if len(ex.Paths) == 0 {
			if whole == nil || ex.Rule == id {
				whole = ex
			}
			continue
		}
		n := pathNote{Paths: ex.Paths, Reason: ex.Reason}
		switch {
		case ex.Off:
			n.Change = "off"
		case ex.TryOut:
			n.Change = "tried out"
		default:
			n.Change = "skips " + strings.Join(ex.Skip, ", ")
		}
		if ex.Rule != id {
			n.By = profile.Target(ex.Exception)
		}
		onPaths = append(onPaths, n)
	}
	return whole, onPaths
}

// rule returns the page of one rule of the newest run.
func (s *store) rule(id int, r timeRange) (rulePage, error) {
	apps := s.applications(r)
	s.mu.RLock()
	defer s.mu.RUnlock()
	st, ok := s.latestRun()
	if !ok {
		return rulePage{}, errNoRule
	}
	i := slices.IndexFunc(s.rules[st.Run], func(x record.Rule) bool { return x.ID == id })
	if i < 0 {
		return rulePage{}, errNoRule
	}
	rule := s.rules[st.Run][i]
	p := rulePage{Range: r, Rule: rule, Group: ruleGroup(rule), Run: st.Run, Time: st.Time, CRS: st.Engine.CRS, DefaultLevel: st.Engine.ParanoiaLevel, Statuses: []ruleStatus{}}

	byApp := map[string]*ruleStatus{}
	for _, a := range apps.Applications {
		level := a.ParanoiaLevel
		if !a.Running {
			level = st.Engine.ParanoiaLevel
		}
		rs := statusFor(rule, a.Name, level, a.Exceptions)
		rs.Running = a.Running
		p.Statuses = append(p.Statuses, rs)
	}
	none := statusFor(rule, profile.NoApplication, st.Engine.ParanoiaLevel, nil)
	none.Running = true
	p.Statuses = append(p.Statuses, none)
	for i := range p.Statuses {
		byApp[p.Statuses[i].Application] = &p.Statuses[i]
	}

	var times []time.Time
	locations, paths, ips := map[string]int{}, map[string]int{}, map[string]int{}
	for _, e := range s.entries {
		if !r.contains(e.time) || !slices.Contains(e.rules, id) && !slices.Contains(e.tried, id) {
			continue
		}
		times = append(times, e.time)
		p.Fired++
		if slices.Contains(e.tried, id) {
			p.Tried++
		}
		if e.alert {
			p.Alerts++
		}
		if a := byApp[appKey(e.app)]; a != nil {
			a.Fired++
		}
		paths[e.method+" "+e.path]++
		if e.ip != "" {
			ips[e.ip]++
		}
		for _, l := range e.ruleLocations(id) {
			locations[l]++
		}
	}
	s.marks.each(func(l markLine) {
		if l.Verdict == verdictFalsePositive && r.contains(l.Alert.Time) && slices.Contains(l.Alert.Rules, id) {
			p.FalsePositives++
			if a := byApp[appKey(l.Alert.Application)]; a != nil {
				a.FalsePositives++
			}
		}
	})
	tl := newTimeline(r, s.earliest())
	for _, t := range times {
		if b := tl.slot(t); b != nil {
			b.Records++
		}
	}
	for _, e := range s.entries {
		if r.contains(e.time) && e.alert && slices.Contains(e.rules, id) {
			if b := tl.slot(e.time); b != nil {
				b.Alerts++
			}
		}
	}
	p.Series, p.BucketSecs = tl.series, int(tl.width/time.Second)
	p.Locations, p.Paths, p.IPs = top(locations), top(paths), top(ips)
	return p, nil
}

// ruleLocations returns the places rule id matched in the record, each
// once.
func (e *entry) ruleLocations(id int) []string {
	var out []string
	for _, f := range e.findings {
		if f.rule == id && f.location != "" && !slices.Contains(out, f.location) {
			out = append(out, f.location)
		}
	}
	return out
}

// maxRuleLines is the most lines of a rule's text that are shown.
const maxRuleLines = 120

// chainAction finds the chain action in a SecRule's actions.
var chainAction = regexp.MustCompile(`(?:^|[",\s])chain(?:[",\s]|$)`)

// ruleText reads the text of the rule at line of the rule file named file
// from the first of configs that loads such a file: the rule with its
// continuation lines, and the rules chained to it. configs are product
// configuration files; only their "files" and "own_rules" are read.
func ruleText(configs []string, file string, line int) (string, error) {
	if line < 1 {
		return "", errors.New("the start record gives no line for this rule")
	}
	for _, c := range configs {
		path, err := ruleFile(c, file)
		if err != nil || path == "" {
			continue
		}
		return readRule(path, line)
	}
	if len(configs) == 0 {
		return "", errors.New("the dashboard knows no configuration of the IDS; name it as ids_config in the dashboard's configuration file")
	}
	return "", fmt.Errorf("no configuration the dashboard knows loads %s", file)
}

// ruleFile returns the path of the rule file named file that the
// configuration at config loads, its own-rules file among them, or "" when
// it loads none of that name. The configuration is read as the IDS reads
// it, so a format-1 policy or machine file finds its rule set's files.
// A configuration that does not load, such as one whose profile is broken,
// is read for its files as written (format 0).
func ruleFile(path, file string) (string, error) {
	var files []string
	if p, err := config.Load(path); err == nil {
		files = p.Files
		if p.OwnRules != "" {
			files = append(files, p.OwnRules)
		}
	} else {
		data, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		var c struct {
			Files    []string `json:"files"`
			OwnRules string   `json:"own_rules"`
		}
		if err := json.Unmarshal(data, &c); err != nil {
			return "", err
		}
		files = c.Files
		if c.OwnRules != "" {
			files = append(files, c.OwnRules)
		}
		for i, f := range files {
			if !filepath.IsAbs(f) {
				files[i] = filepath.Join(filepath.Dir(path), f)
			}
		}
	}
	for _, f := range files {
		if filepath.Base(f) == file {
			return f, nil
		}
	}
	return "", nil
}

// readRule reads the rule that starts at line of the file at path.
func readRule(path string, line int) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	var out []string
	n := 0
	statement := ""
	chained := false
	for sc.Scan() {
		n++
		if n < line {
			continue
		}
		text := sc.Text()
		trimmed := strings.TrimSpace(text)
		if statement == "" && n > line && (trimmed == "" || strings.HasPrefix(trimmed, "#")) {
			// Between a rule and the rule chained to it.
			if !chained {
				break
			}
			continue
		}
		if statement == "" && n > line && !chained {
			break
		}
		out = append(out, text)
		statement += strings.TrimSuffix(trimmed, `\`) + " "
		if strings.HasSuffix(trimmed, `\`) {
			if len(out) >= maxRuleLines {
				break
			}
			continue
		}
		// The statement ends here; a chain action means the next rule
		// belongs to it.
		chained = chainAction.MatchString(actionsOf(statement))
		statement = ""
		if !chained || len(out) >= maxRuleLines {
			break
		}
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	if len(out) == 0 {
		return "", fmt.Errorf("%s has no line %d", filepath.Base(path), line)
	}
	return strings.Join(out, "\n"), nil
}

// actionsOf returns the last quoted part of a SecRule statement, which is
// its actions; a statement without quotes gives "".
func actionsOf(statement string) string {
	end := strings.LastIndex(statement, `"`)
	if end < 0 {
		return ""
	}
	start := strings.LastIndex(statement[:end], `"`)
	if start < 0 {
		return ""
	}
	return statement[start+1 : end]
}

// textSeverity returns the severity of the first rule of text, upper
// case, or "" when it has none or can't be read.
func textSeverity(text string) string {
	directives, err := seclang.Parse("rule", strings.NewReader(text))
	if err != nil || len(directives) == 0 {
		return ""
	}
	v := directives[0].ActionValues("severity")
	if len(v) == 0 {
		return ""
	}
	return strings.ToUpper(v[len(v)-1])
}
