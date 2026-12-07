// Package upgrade says what moving a policy to another version of its rule
// set would change, before it is used (Q6 of
// docs/engine/development-plan-config-format.md): the rules that are new,
// gone or changed, the rules the engine can't run, the exceptions that
// point at rules that are gone or changed, and the settings no rule reads
// any more. It changes nothing; ids-config upgrade prints the report, and
// the dashboard shows it in the preview of a change of the version.
package upgrade

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/EfeSipahi/ids-system/internal/config"
	"github.com/EfeSipahi/ids-system/internal/engine"
	"github.com/EfeSipahi/ids-system/internal/profile"
	"github.com/EfeSipahi/ids-system/internal/seclang"
)

// Report is what a policy would meet with another version of its rule set.
type Report struct {
	Name string `json:"name"`
	From string `json:"from"`
	To   string `json:"to"`

	FilesAdded   []string `json:"files_added"`
	FilesRemoved []string `json:"files_removed"`

	// The rules of the rule set's files, by id: in To only, in From only,
	// and in both but written differently (ver, the release, aside).
	NewRules     []Rule `json:"new_rules"`
	GoneRules    []Rule `json:"gone_rules"`
	ChangedRules []Rule `json:"changed_rules"`

	// CannotRun are what the engine refuses in To's rules, each as the
	// engine says it, with the policy's rules off that To still has left
	// out.
	CannotRun []string `json:"cannot_run"`

	// Exceptions are the policy's and the applications' exceptions that
	// point at rules that are gone or changed, or whose group or tag
	// covers other rules; Settings the settings no rule of To reads.
	Exceptions []Finding `json:"exceptions"`
	Settings   []Finding `json:"settings"`

	// Loads is true when the policy, as it is, loads with To and its
	// applications with it; Error says why not.
	Loads bool   `json:"loads"`
	Error string `json:"error,omitempty"`
}

// Rule is a rule of the report.
type Rule struct {
	ID    int    `json:"id"`
	File  string `json:"file"`
	Level int    `json:"paranoia_level,omitempty"`
	Msg   string `json:"msg,omitempty"`
}

// Finding is an exception or setting that needs a look.
type Finding struct {
	// Where is "the policy" or the application's name.
	Where   string `json:"where"`
	What    string `json:"what"`
	Problem string `json:"problem"`
}

// Changes reports whether the report has anything to look at besides the
// rules that are new.
func (r *Report) Changes() bool {
	return len(r.GoneRules)+len(r.ChangedRules)+len(r.CannotRun)+len(r.Exceptions)+len(r.Settings) > 0 || !r.Loads
}

// Make compares the policy's rule set with version to of it.
func Make(cur *config.Product, to string) (*Report, error) {
	if cur.RuleSet == nil {
		return nil, errors.New("only a policy of format 1 names its rule set by version; convert it first (ids-config convert)")
	}
	r := &Report{Name: cur.RuleSet.Name, From: cur.RuleSet.Version, To: to,
		FilesAdded: []string{}, FilesRemoved: []string{}, NewRules: []Rule{}, GoneRules: []Rule{}, ChangedRules: []Rule{},
		CannotRun: []string{}, Exceptions: []Finding{}, Settings: []Finding{}}
	if to == cur.RuleSet.Version {
		return nil, fmt.Errorf("the policy already uses %s %s", cur.RuleSet.Name, to)
	}
	next, err := cur.WithVersion(to)
	if err != nil {
		return nil, err
	}
	old, err := readRules(cur.Files, cur.RuleSetDir)
	if err != nil {
		return nil, err
	}
	now, err := readRules(next.Files, next.RuleSetDir)
	if err != nil {
		return nil, err
	}

	oldFiles, newFiles := names(cur.Files), names(next.Files)
	for _, f := range newFiles {
		if !slices.Contains(oldFiles, f) {
			r.FilesAdded = append(r.FilesAdded, f)
		}
	}
	for _, f := range oldFiles {
		if !slices.Contains(newFiles, f) {
			r.FilesRemoved = append(r.FilesRemoved, f)
		}
	}
	for _, id := range sortedIDs(now) {
		c := now[id]
		switch o, ok := old[id]; {
		case !ok:
			r.NewRules = append(r.NewRules, c.rule)
		case o.text != c.text:
			r.ChangedRules = append(r.ChangedRules, c.rule)
		}
	}
	for _, id := range sortedIDs(old) {
		if _, ok := now[id]; !ok {
			r.GoneRules = append(r.GoneRules, old[id].rule)
		}
	}

	// The rules the engine can't run: To loaded with the policy's rules off
	// that it still has, and none of its other exceptions.
	bare := next.Config
	bare.Exclude = slices.DeleteFunc(slices.Clone(bare.Exclude), func(e engine.Exclusion) bool { _, ok := now[e.ID]; return !ok })
	bare.Skips, bare.TagSkips, bare.ExcludeScopes, bare.TryOut, bare.TryOutScopes, bare.Settings = nil, nil, nil, nil, nil, nil
	if _, err := engine.Load(bare); err != nil {
		r.CannotRun = errorLines(err)
	}

	// The policy as it is, with its applications.
	if rules, err := engine.Load(next.Config); err != nil {
		r.Error = err.Error()
	} else if _, err := profile.NewSet(rules, next.Applications, next.RequireProfile); err != nil {
		r.Error = err.Error()
	} else {
		r.Loads = true
	}

	check := func(where string, list []profile.Exception) {
		for _, ex := range list {
			if ex.Setting != "" {
				if !reads(next.Files, ex.Setting) {
					r.Settings = append(r.Settings, Finding{Where: where, What: "setting " + ex.Setting, Problem: fmt.Sprintf("no rule of %s %s reads it", r.Name, to)})
				}
				continue
			}
			if p := exceptionProblem(ex, old, now, r.From, to); p != "" {
				r.Exceptions = append(r.Exceptions, Finding{Where: where, What: profile.Target(ex), Problem: p})
			}
		}
	}
	check("the policy", cur.Exceptions)
	for _, a := range cur.Applications {
		if a.Loaded != nil {
			check(a.Name, a.Loaded.Exceptions)
		}
	}
	return r, nil
}

// exceptionProblem says what an exception of a rule, group or tag meets
// in the other version, or "".
func exceptionProblem(ex profile.Exception, old, now map[int]chain, from, to string) string {
	switch {
	case ex.Rule != 0:
		o, inOld := old[ex.Rule]
		n, inNow := now[ex.Rule]
		switch {
		case !inNow && inOld:
			return fmt.Sprintf("gone in %s: the exception changes nothing there", to)
		case inNow && inOld && o.text != n.text:
			return fmt.Sprintf("changed in %s: check that the exception still fits it", to)
		}
		return ""
	}
	count := func(m map[int]chain) int {
		n := 0
		for _, c := range m {
			if c.scoped && (ex.Group != 0 && c.group == ex.Group || ex.Tag != "" && slices.Contains(c.tags, ex.Tag)) {
				n++
			}
		}
		return n
	}
	before, after := count(old), count(now)
	switch {
	case after == 0:
		return fmt.Sprintf("covers no rule in %s (%d in %s)", to, before, from)
	case before != after:
		return fmt.Sprintf("covers %d rules in %s, %d in %s", after, to, before, from)
	}
	return ""
}

// chain is one rule of the files, with the rules chained to it.
type chain struct {
	rule  Rule
	group int
	// scoped is true for a rule a group or tag may name (outside files
	// 901, 949 and 959).
	scoped bool
	tags   []string
	// text is the chain as parsed, without its position and its ver
	// action, which every release changes.
	text string
}

// readRules reads the rules of the rule set's own files, those in folder.
func readRules(files []string, folder string) (map[int]chain, error) {
	out := map[int]chain{}
	for _, f := range files {
		if !strings.HasPrefix(f, folder+string(filepath.Separator)) {
			continue // a setup file of the policy, the same in both
		}
		directives, err := seclang.ParseFile(f)
		if err != nil {
			return nil, err
		}
		last := 0
		for _, d := range directives {
			if d.Kind != seclang.KindRule && d.Kind != seclang.KindAction {
				continue
			}
			if d.Chained {
				if c, ok := out[last]; ok {
					c.text += "\n" + directiveText(d)
					out[last] = c
				}
				continue
			}
			if d.ID == 0 {
				continue
			}
			last = d.ID
			c := chain{rule: Rule{ID: d.ID, File: filepath.Base(f)}, group: engine.FileNumber(f), text: directiveText(d)}
			c.scoped = c.group != 0 && !engine.Protected(c.group)
			for _, a := range d.Actions {
				switch strings.ToLower(a.Name) {
				case "msg":
					c.rule.Msg = a.Value
				case "tag":
					c.tags = append(c.tags, a.Value)
					if n, ok := strings.CutPrefix(a.Value, "paranoia-level/"); ok {
						c.rule.Level, _ = strconv.Atoi(n)
					}
				}
			}
			out[d.ID] = c
		}
	}
	return out, nil
}

// directiveText writes a directive as parsed, without its position and its
// ver action.
func directiveText(d seclang.Directive) string {
	d.Pos = seclang.Position{}
	d.Actions = slices.DeleteFunc(slices.Clone(d.Actions), func(a seclang.Action) bool { return strings.EqualFold(a.Name, "ver") })
	return fmt.Sprintf("%#v", d)
}

// reads reports whether any of the files mentions the TX variable name, as
// tx.name or TX:name: a rule or a setup line reads or sets it.
func reads(files []string, name string) bool {
	name = strings.ToLower(name)
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		text := strings.ToLower(string(data))
		if strings.Contains(text, "tx."+name) || strings.Contains(text, "tx:"+name) {
			return true
		}
	}
	return false
}

func names(files []string) []string {
	var out []string
	for _, f := range files {
		out = append(out, filepath.Base(f))
	}
	return out
}

func sortedIDs(m map[int]chain) []int {
	ids := make([]int, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

// errorLines lists the errors joined in err, one by one.
func errorLines(err error) []string {
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		var out []string
		for _, e := range j.Unwrap() {
			out = append(out, errorLines(e)...)
		}
		return out
	}
	return []string{err.Error()}
}
