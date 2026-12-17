package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/EfeSipahi/ids-system/internal/jsonedit"
)

// Conversion is a file of format 0 written as format 1 (Q3, choice 7 of
// docs/engine/development-plan-config-format.md): the policy, which takes
// the old file's place, and the machine file beside it, when the old file
// had settings of the machine.
type Conversion struct {
	Policy []byte
	// Machine is nil when the old file had no records, no live section and
	// its rule set in the default folder: the policy alone is enough.
	Machine     []byte
	MachinePath string
	// Moves say, one line each, what went where.
	Moves []string
}

var ruleSetFolder = regexp.MustCompile(`^coreruleset-([0-9]+\.[0-9]+\.[0-9]+(-[a-z0-9.]+)?)$`)

// Convert writes the format 0 configuration raw, the file at path, as
// format 1. Its "files" must be a rule set as format 1 loads it:
// crs-setup.conf.example of a coreruleset-<version> folder, setup files,
// then every rules/REQUEST-*.conf of that folder in name order. "exclude"
// becomes exceptions with "off"; "records" and "live" go to the machine
// file <name>.machine.json. Before it returns, Convert reads the result
// back and checks that it loads the same files, exclusions and settings as
// the old file; only the fingerprint differs, since the policy's bytes do.
// A rule set by version also loads CRS's response files, which a format 0
// file could not; they run only on a request with a response, so the
// check leaves them out, and the moves say so.
func Convert(path string, raw []byte) (*Conversion, error) {
	if IsMachine(raw) {
		return nil, fmt.Errorf("%s is already a machine file of format 1", path)
	}
	old, err := Parse(path, raw, os.ReadFile)
	if err != nil {
		return nil, err
	}
	if old.Format != 0 {
		return nil, fmt.Errorf("%s is already of format %d", path, old.Format)
	}
	doc, err := jsonedit.Parse(raw)
	if err != nil {
		return nil, err
	}
	var written []string
	if err := doc.Get("files").Decode(&written); err != nil {
		return nil, fmt.Errorf("%s: files: %w", path, err)
	}
	dir := filepath.Dir(path)
	ref, ruleSets, err := ruleSetOf(dir, old.Files, written)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	c := &Conversion{}
	policy := &jsonedit.Value{Kind: jsonedit.Object}
	policy.Set("format", jsonedit.Must(1))
	machine := &jsonedit.Value{Kind: jsonedit.Object}
	machine.Set("format", jsonedit.Must(1))
	machine.Set("policy", jsonedit.Must(filepath.Base(path)))
	defaultSets, _ := filepath.Abs(filepath.Join(dir, ".."))
	needMachine := ruleSets != defaultSets
	if needMachine {
		dirAbs, _ := filepath.Abs(dir)
		rel, err := filepath.Rel(dirAbs, ruleSets)
		if err != nil {
			rel = ruleSets
		}
		machine.Set("rule_sets", jsonedit.Must(rel))
	}
	for i, key := range doc.Keys {
		val := doc.Vals[i]
		switch key {
		case "files":
			policy.Set("rule_set", jsonedit.Must(ref))
			c.Moves = append(c.Moves, fmt.Sprintf("files (%d) became rule_set: %s %s", len(written), ref.Name, ref.Version),
				"the rule set by version also loads CRS's response files (950 and up), which run only on a request that has a response")
		case "exclude":
			list := &jsonedit.Value{Kind: jsonedit.Array, Items: []*jsonedit.Value{}}
			for _, ex := range old.Exclude {
				e := &jsonedit.Value{Kind: jsonedit.Object}
				e.Set("rule", jsonedit.Must(ex.ID))
				e.Set("off", jsonedit.Must(true))
				e.Set("reason", jsonedit.Must(ex.Reason))
				list.Items = append(list.Items, e)
			}
			policy.Set("exceptions", list)
			c.Moves = append(c.Moves, fmt.Sprintf("exclude (%d) became exceptions with \"off\": true", len(old.Exclude)))
		case "records", "live":
			machine.Set(key, val)
			needMachine = true
		default:
			policy.Set(key, val)
		}
	}
	c.Policy = policy.Marshal()
	if needMachine {
		c.Machine = machine.Marshal()
		c.MachinePath = MachinePathFor(path)
		for _, key := range []string{"records", "live", "rule_sets"} {
			if machine.Get(key) != nil {
				c.Moves = append(c.Moves, fmt.Sprintf("%s went to the machine file %s", key, c.MachinePath))
			}
		}
	}
	if err := c.check(path, old); err != nil {
		return nil, fmt.Errorf("%s: the converted file would not load the same configuration, so nothing is written: %w", path, err)
	}
	return c, nil
}

// MachinePathFor is the machine file of the policy at path:
// <name>.machine.json beside it (choice 3).
func MachinePathFor(path string) string {
	return strings.TrimSuffix(path, filepath.Ext(path)) + ".machine.json"
}

// ruleSetOf finds the rule set in a format 0 file list. files are the
// loaded paths, written the paths as the file writes them. It returns the
// rule set and the folder that holds its coreruleset-<version> folder.
func ruleSetOf(dir string, files, written []string) (*RuleSetRef, string, error) {
	abs := make([]string, len(files))
	for i, f := range files {
		a, err := filepath.Abs(f)
		if err != nil {
			return nil, "", err
		}
		abs[i] = a
	}
	if len(abs) == 0 || filepath.Base(abs[0]) != "crs-setup.conf.example" {
		return nil, "", errors.New("files does not start with CRS's crs-setup.conf.example, so it is not a rule set format 1 can name; convert it by hand")
	}
	folder := filepath.Dir(abs[0])
	m := ruleSetFolder.FindStringSubmatch(filepath.Base(folder))
	if m == nil {
		return nil, "", fmt.Errorf("%s is not a folder named coreruleset-<version>, so its version is not known; convert it by hand", folder)
	}
	ref := &RuleSetRef{Name: CRSName, Version: m[1]}
	wantRules, _, err := ref.files(dir, filepath.Dir(folder))
	if err != nil {
		return nil, "", err
	}
	wantRules = slices.DeleteFunc(wantRules[1:], IsResponseFile)
	rulesDir := filepath.Join(folder, "rules") + string(filepath.Separator)
	i := 1
	for ; i < len(abs) && !strings.HasPrefix(abs[i], rulesDir); i++ {
		ref.Setup = append(ref.Setup, written[i])
	}
	if got := abs[i:]; !slices.Equal(got, wantRules) {
		missing, extra := difference(wantRules, got), difference(got, wantRules)
		switch {
		case len(missing) > 0:
			return nil, "", fmt.Errorf("files leaves out %s, but a rule set by version loads every REQUEST file; convert it by hand", names(missing))
		case len(extra) > 0:
			return nil, "", fmt.Errorf("files loads %s after the rules, which a rule set by version does not; convert it by hand", names(extra))
		default:
			return nil, "", errors.New("files loads the REQUEST files in another order than by name, which a rule set by version does not; convert it by hand")
		}
	}
	return ref, filepath.Dir(folder), nil
}

func difference(a, b []string) []string {
	var out []string
	for _, s := range a {
		if !slices.Contains(b, s) {
			out = append(out, s)
		}
	}
	return out
}

func names(paths []string) string {
	b := make([]string, len(paths))
	for i, p := range paths {
		b[i] = filepath.Base(p)
	}
	return strings.Join(b, ", ")
}

// check reads the conversion back and compares what it loads with old.
func (c *Conversion) check(path string, old *Product) error {
	read := func(name string) ([]byte, error) {
		switch filepath.Clean(name) {
		case filepath.Clean(path):
			return c.Policy, nil
		case filepath.Clean(c.MachinePath):
			if c.Machine != nil {
				return c.Machine, nil
			}
		}
		return os.ReadFile(name)
	}
	start, raw := path, c.Policy
	if c.Machine != nil {
		start, raw = c.MachinePath, c.Machine
	}
	got, err := Parse(start, raw, read)
	if err != nil {
		return err
	}
	return sameProduct(old, got)
}

// sameProduct compares what two configurations load, with paths made
// absolute.
func sameProduct(a, b *Product) error {
	type view struct {
		Files          []string
		Exclude        any
		Skips          any
		Scoped         any
		Level          int
		OwnRules       string
		BodyLimit      any
		Records, Live  any
		Applications   []string
		RequireProfile bool
		ML             any
	}
	absAll := func(paths []string) []string {
		out := make([]string, len(paths))
		for i, p := range paths {
			out[i] = absPath(p)
		}
		return out
	}
	see := func(p *Product) view {
		files := slices.DeleteFunc(slices.Clone(p.Files), IsResponseFile)
		v := view{Files: absAll(files), Level: p.Level(), BodyLimit: p.RequestBodyLimit, RequireProfile: p.RequireProfile}
		if len(p.Exclude) > 0 {
			v.Exclude = p.Exclude
		}
		if len(p.Skips) > 0 {
			v.Skips = p.Skips
		}
		if len(p.ExcludeScopes) > 0 || len(p.TagSkips) > 0 || len(p.Settings) > 0 || len(p.TryOut) > 0 || len(p.TryOutScopes) > 0 {
			v.Scoped = fmt.Sprint(p.ExcludeScopes, p.TagSkips, p.Settings, p.TryOut, p.TryOutScopes)
		}
		if p.OwnRules != "" {
			v.OwnRules = absPath(p.OwnRules)
		}
		if p.Records != nil {
			r := *p.Records
			r.Dir = absPath(r.Dir)
			v.Records = r
		}
		if p.Live != nil {
			l := *p.Live
			if l.Socket != "" && !strings.HasPrefix(l.Socket, "@") {
				l.Socket = absPath(l.Socket)
			}
			v.Live = l
		}
		for _, app := range p.Applications {
			v.Applications = append(v.Applications, fmt.Sprintf("%s %v %v %s", app.Name, app.Hosts, app.Paths, absPath(app.Profile)))
		}
		if p.ML != nil {
			v.ML = *p.ML
		}
		return v
	}
	va, vb := see(a), see(b)
	if !reflect.DeepEqual(va, vb) {
		return fmt.Errorf("before %+v, after %+v", va, vb)
	}
	return nil
}

func absPath(p string) string {
	if p == "" {
		return ""
	}
	a, err := filepath.Abs(p)
	if err != nil {
		return p
	}
	return a
}
