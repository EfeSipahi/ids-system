package upgrade

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/EfeSipahi/ids-system/internal/config"
)

// next is the made-up next version of the test: CRS 4.30.0 with a few
// changes, as a release could make them.
const next = "4.31.0-test"

// layout makes a folder with CRS 4.30.0 (a link to the repository's), the
// made-up next version, and a format-1 copy of configs/crs-first-engine.json
// as it was in format 0 (testdata/format0/README.md)
// with the exceptions given; it returns the policy's path.
func layout(t *testing.T, exceptions string) string {
	t.Helper()
	root := t.TempDir()
	crs, err := filepath.Abs("../../coreruleset-4.30.0")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(crs, filepath.Join(root, "coreruleset-4.30.0")); err != nil {
		t.Fatal(err)
	}
	makeNext(t, crs, filepath.Join(root, "coreruleset-"+next))

	configs := filepath.Join(root, "configs")
	os.Mkdir(configs, 0o700)
	path := filepath.Join(configs, "first.json")
	raw, err := os.ReadFile("../../testdata/format0/crs-first-engine.json")
	if err != nil {
		t.Fatal(err)
	}
	conv, err := config.Convert(path, raw)
	if err != nil {
		t.Fatal(err)
	}
	policy := strings.Replace(string(conv.Policy), `"exceptions": [`, `"exceptions": [`+exceptions, 1)
	if err := os.WriteFile(path, []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// makeNext copies CRS 4.30.0 to folder and changes it: every rule's ver
// names the new release; rule 942100 becomes 942990 (one gone, one new);
// rule 942200 gets another message (changed); file 944 goes; a new rule
// uses an operator the engine does not have; max_num_args is renamed, so no
// rule reads it.
func makeNext(t *testing.T, crs, folder string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(folder, "rules"), 0o700); err != nil {
		t.Fatal(err)
	}
	copyFile := func(from, to string, change func(string) string) {
		data, err := os.ReadFile(from)
		if err != nil {
			t.Fatal(err)
		}
		text := strings.ReplaceAll(string(data), "OWASP_CRS/4.30.0", "OWASP_CRS/"+next)
		text = regexp.MustCompile(`(?i)max_num_args`).ReplaceAllString(text, "max_args_count")
		if change != nil {
			text = change(text)
		}
		if err := os.WriteFile(to, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	copyFile(filepath.Join(crs, "crs-setup.conf.example"), filepath.Join(folder, "crs-setup.conf.example"), nil)
	entries, err := os.ReadDir(filepath.Join(crs, "rules"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, "REQUEST-944-") {
			continue
		}
		var change func(string) string
		if strings.HasPrefix(name, "REQUEST-942-") {
			change = func(text string) string {
				must := func(old, new string) {
					if !strings.Contains(text, old) {
						t.Fatalf("%s has no %q", name, old)
					}
					text = strings.Replace(text, old, new, 1)
				}
				must("id:942100,", "id:942990,")
				i := strings.Index(text, "id:942200,")
				j := strings.Index(text[i:], "msg:'") + i + len("msg:'")
				text = text[:j] + "Changed: " + text[j:]
				return text + "\nSecRule ARGS \"@gsbLookup x\" \"id:942999,phase:2,pass,log,msg:'New and not supported',tag:'attack-sqli',tag:'paranoia-level/1'\"\n"
			}
		}
		copyFile(filepath.Join(crs, "rules", name), filepath.Join(folder, "rules", name), change)
	}
}

func TestReport(t *testing.T) {
	path := layout(t, `
    {"rule": 942100, "off": true, "reason": "r"},
    {"rule": 942200, "skip": ["ARGS:q"], "reason": "r"},
    {"rule": 942260, "off": true, "reason": "unchanged"},
    {"group": 944, "off": true, "reason": "no Java"},
    {"tag": "attack-sqli", "try_out": true, "reason": "r"},
    {"setting": "max_num_args", "value": "500", "reason": "long forms"},`)
	cur, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if v := cur.RuleSetVersions(); !slices.Equal(v, []string{"4.30.0", next}) {
		t.Errorf("versions %q", v)
	}
	r, err := Make(cur, next)
	if err != nil {
		t.Fatal(err)
	}
	ids := func(rules []Rule) []int {
		var out []int
		for _, x := range rules {
			out = append(out, x.ID)
		}
		return out
	}
	if !slices.Equal(ids(r.NewRules), []int{942990, 942999}) {
		t.Errorf("new rules %v", ids(r.NewRules))
	}
	if gone := ids(r.GoneRules); !slices.Contains(gone, 942100) || !slices.Contains(gone, 944100) || slices.ContainsFunc(gone, func(id int) bool { return id/1000 != 944 && id != 942100 }) {
		t.Errorf("gone rules %v", gone)
	}
	// ver changed in every rule; only the rule with another message and
	// the one that reads the renamed setting count as changed.
	for _, c := range r.ChangedRules {
		if c.ID != 942200 && c.ID/1000 != 920 && c.ID/1000 != 901 {
			t.Errorf("changed rule %d", c.ID)
		}
	}
	if !slices.Contains(ids(r.ChangedRules), 942200) {
		t.Errorf("changed rules %v", ids(r.ChangedRules))
	}
	if !slices.Equal(r.FilesRemoved, []string{"REQUEST-944-APPLICATION-ATTACK-JAVA.conf"}) || len(r.FilesAdded) != 0 {
		t.Errorf("files added %q, removed %q", r.FilesAdded, r.FilesRemoved)
	}
	if len(r.CannotRun) != 1 || !strings.Contains(r.CannotRun[0], "942999") || !strings.Contains(r.CannotRun[0], "@gsbLookup is not supported") {
		t.Errorf("cannot run %q", r.CannotRun)
	}
	if r.Loads || r.Error == "" {
		t.Errorf("loads %v, error %q", r.Loads, r.Error)
	}
	var problems []string
	for _, f := range r.Exceptions {
		problems = append(problems, f.Where+", "+f.What+": "+f.Problem)
	}
	for _, want := range []string{
		"the policy, rule 942100: gone in " + next,
		"the policy, rule 942200: changed in " + next,
		"the policy, group 944: covers no rule in " + next + " (22 in 4.30.0)",
		"the policy, tag attack-sqli: covers 61 rules in " + next + ", 60 in 4.30.0",
	} {
		if !slices.ContainsFunc(problems, func(p string) bool { return strings.HasPrefix(p, want) }) {
			t.Errorf("no exception finding %q in %q", want, problems)
		}
	}
	if len(problems) != 4 {
		t.Errorf("exception findings %q", problems)
	}
	if len(r.Settings) != 1 || r.Settings[0].What != "setting max_num_args" {
		t.Errorf("settings %+v", r.Settings)
	}
	if !r.Changes() {
		t.Error("Changes is false")
	}

	if _, err := Make(cur, "4.30.0"); err == nil || !strings.Contains(err.Error(), "already uses") {
		t.Errorf("the same version: %v", err)
	}
	if _, err := Make(cur, "9.9.9"); err == nil || !strings.Contains(err.Error(), "9.9.9 is not on this machine") {
		t.Errorf("a missing version: %v", err)
	}
}
