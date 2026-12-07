package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/EfeSipahi/ids-system/internal/jsonedit"
)

const format0 = `{
  "files": [
    "../coreruleset-1.0.0/crs-setup.conf.example",
    "test-setup.conf",
    "../coreruleset-1.0.0/rules/REQUEST-901-INITIALIZATION.conf",
    "../coreruleset-1.0.0/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf",
    "../coreruleset-1.0.0/rules/REQUEST-949-BLOCKING-EVALUATION.conf"
  ],
  "exclude": [
    {"id": 942200, "reason": "initcol is not implemented"}
  ],
  "paranoia_level": 2,
  "request_body_limit": 1000,
  "records": {"dir": "../records", "keep_files": 3},
  "applications": [{"name": "shop", "hosts": ["shop.test"], "profile": "../profiles/shop.json"}],
  "live": {"socket": "copies.sock"}
}`

// keys returns an object's keys in their order.
func keys(t *testing.T, data []byte) []string {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(string(data)))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		t.Fatalf("not an object: %s", data)
	}
	var out []string
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, tok.(string))
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

func TestConvert(t *testing.T) {
	root, configs := layout(t)
	write(t, configs, "test-setup.conf", `SecAction "id:900005,phase:1,nolog,pass"`)
	os.Mkdir(filepath.Join(root, "profiles"), 0o700)
	write(t, filepath.Join(root, "profiles"), "shop.json", `{"endpoints": [{"method": "GET", "path": "/*"}]}`)
	path := write(t, configs, "ids.json", format0)
	old, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Convert(path, []byte(format0))
	if err != nil {
		t.Fatal(err)
	}
	// The policy keeps the old order, with rule_set and exceptions in the
	// places of files and exclude.
	if got, want := keys(t, c.Policy), []string{"format", "rule_set", "exceptions", "paranoia_level", "request_body_limit", "applications"}; !reflect.DeepEqual(got, want) {
		t.Errorf("policy keys %q, want %q", got, want)
	}
	var policy struct {
		RuleSet    RuleSetRef `json:"rule_set"`
		Exceptions []struct {
			Rule   int
			Off    bool
			Reason string
		}
	}
	json.Unmarshal(c.Policy, &policy)
	if !reflect.DeepEqual(policy.RuleSet, RuleSetRef{Name: "owasp-crs", Version: "1.0.0", Setup: []string{"test-setup.conf"}}) {
		t.Errorf("rule_set = %+v", policy.RuleSet)
	}
	if len(policy.Exceptions) != 1 || policy.Exceptions[0].Rule != 942200 || !policy.Exceptions[0].Off || policy.Exceptions[0].Reason != "initcol is not implemented" {
		t.Errorf("exceptions = %+v", policy.Exceptions)
	}
	if c.MachinePath != filepath.Join(configs, "ids.machine.json") {
		t.Errorf("machine path %q", c.MachinePath)
	}
	if got, want := keys(t, c.Machine), []string{"format", "policy", "records", "live"}; !reflect.DeepEqual(got, want) {
		t.Errorf("machine keys %q, want %q", got, want)
	}
	if len(c.Moves) != 5 || !strings.Contains(c.Moves[1], "response files") {
		t.Errorf("moves = %q", c.Moves)
	}
	// Written as the dashboard writes JSON, so its first change of a
	// file changes only what it changes.
	for _, data := range [][]byte{c.Policy, c.Machine} {
		if v, err := jsonedit.Parse(data); err != nil || string(v.Marshal()) != string(data) {
			t.Errorf("not as jsonedit writes it (%v):\n%q", err, data)
		}
	}

	// Written out, the pair loads what the old file loaded; only the
	// fingerprint differs.
	write(t, configs, "ids.json", string(c.Policy))
	write(t, configs, "ids.machine.json", string(c.Machine))
	got, err := Load(c.MachinePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := sameProduct(old, got); err != nil {
		t.Error(err)
	}
	fpOld, _ := old.Fingerprint(old.Level())
	fpNew, _ := got.Fingerprint(got.Level())
	if fpOld == fpNew || fpNew == "" {
		t.Errorf("fingerprints %s and %s", fpOld, fpNew)
	}
	if _, err := Convert(path, c.Policy); err == nil || !strings.Contains(err.Error(), "is already of format 1") {
		t.Errorf("converting again: %v", err)
	}
	if _, err := Convert(c.MachinePath, c.Machine); err == nil || !strings.Contains(err.Error(), "is already a machine file") {
		t.Errorf("converting the machine file: %v", err)
	}
}

// Without machine settings and with the rule set in its usual place, the
// policy alone is enough; elsewhere, the machine file names the folder.
func TestConvertMachine(t *testing.T) {
	_, configs := layout(t)
	plain := `{"files": ["../coreruleset-1.0.0/crs-setup.conf.example", "../coreruleset-1.0.0/rules/REQUEST-901-INITIALIZATION.conf", "../coreruleset-1.0.0/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf", "../coreruleset-1.0.0/rules/REQUEST-949-BLOCKING-EVALUATION.conf"]}`
	c, err := Convert(write(t, configs, "plain.json", plain), []byte(plain))
	if err != nil {
		t.Fatal(err)
	}
	if c.Machine != nil || c.MachinePath != "" || len(c.Moves) != 2 {
		t.Errorf("machine %s at %q, moves %q", c.Machine, c.MachinePath, c.Moves)
	}

	other := t.TempDir()
	ruleSet(t, other, "1.0.0", "OWASP_CRS/1.0.0")
	far := strings.ReplaceAll(plain, "../coreruleset-1.0.0", filepath.Join(other, "coreruleset-1.0.0"))
	c, err = Convert(write(t, configs, "far.json", far), []byte(far))
	if err != nil {
		t.Fatal(err)
	}
	var m Machine
	json.Unmarshal(c.Machine, &m)
	if rel, _ := filepath.Rel(configs, other); m.RuleSets != rel || m.Policy != "far.json" {
		t.Errorf("machine = %+v", m)
	}
}

func TestConvertRefuses(t *testing.T) {
	root, configs := layout(t)
	write(t, root, "own.conf", `SecAction "id:1,phase:1,nolog,pass"`)
	r := func(name string) string { return `"../coreruleset-1.0.0/rules/` + name + `"` }
	setup := `"../coreruleset-1.0.0/crs-setup.conf.example"`
	a, b, c := r("REQUEST-901-INITIALIZATION.conf"), r("REQUEST-942-APPLICATION-ATTACK-SQLI.conf"), r("REQUEST-949-BLOCKING-EVALUATION.conf")
	for files, want := range map[string]string{
		`["../own.conf", ` + a + `]`:                                                         "does not start with CRS's crs-setup.conf.example",
		setup + `, ` + a + `, ` + c:                                                          "files leaves out REQUEST-942-APPLICATION-ATTACK-SQLI.conf",
		setup + `, ` + a + `, ` + b + `, ` + c + `, "../own.conf"`:                           "files loads own.conf after the rules",
		setup + `, ` + a + `, ` + c + `, ` + b:                                               "in another order than by name",
		setup + `, ` + a + `, ` + b + `, ` + c + `, ` + r("RESPONSE-950-DATA-LEAKAGES.conf"): "files loads RESPONSE-950-DATA-LEAKAGES.conf after the rules",
	} {
		text := `{"files": [` + strings.TrimSuffix(strings.TrimPrefix(files, "["), "]") + `]}`
		path := write(t, configs, "t.json", text)
		if _, err := Convert(path, []byte(text)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v; want %q", files, err, want)
		}
	}

	// A folder whose name has no version.
	if err := os.Rename(filepath.Join(root, "coreruleset-1.0.0"), filepath.Join(root, "crs")); err != nil {
		t.Fatal(err)
	}
	text := `{"files": ["../crs/crs-setup.conf.example", "../crs/rules/REQUEST-901-INITIALIZATION.conf"]}`
	path := write(t, configs, "t.json", text)
	if _, err := Convert(path, []byte(text)); err == nil || !strings.Contains(err.Error(), "is not a folder named coreruleset-<version>") {
		t.Errorf("error = %v", err)
	}
}
