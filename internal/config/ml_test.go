package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const policyML = `{
  "format": 1,
  "rule_set": {"name": "owasp-crs", "version": "1.0.0"},
  "ml": {"model": {"name": "lorica", "version": "6"}, "mode": "alert", "max_chars": 4096, "try": {"name": "lorica", "version": "7"}}
}`

// The models folder: the machine file's models, else beside its
// rule_sets, else <policy folder>/../models (section 5, item 3 of
// docs/ml/build-plan-ml-layer.md).
func TestModelsFolder(t *testing.T) {
	_, configs := layout(t)
	write(t, configs, "p.json", policyML)
	p, err := Load(filepath.Join(configs, "p.json"))
	if err != nil {
		t.Fatal(err)
	}
	if p.ModelsDir != filepath.Join(configs, "..", "models") {
		t.Errorf("policy alone: %q", p.ModelsDir)
	}
	if p.ML == nil || p.ML.Model.String() != "lorica 6" || p.ML.Mode != "alert" || p.ML.MaxChars != 4096 || p.ML.Try.String() != "lorica 7" {
		t.Errorf("ml = %+v", p.ML)
	}
	p, err = Load(write(t, configs, "a.machine.json", `{"format": 1, "policy": "p.json", "models": "../my-models"}`))
	if err != nil {
		t.Fatal(err)
	}
	if p.ModelsDir != filepath.Join(configs, "..", "my-models") {
		t.Errorf("machine models: %q", p.ModelsDir)
	}
	sets := filepath.Join(t.TempDir(), "rule-sets")
	ruleSet(t, sets, "1.0.0", "OWASP_CRS/1.0.0")
	p, err = Load(write(t, configs, "b.machine.json", `{"format": 1, "policy": "p.json", "rule_sets": "`+sets+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	if p.ModelsDir != filepath.Join(filepath.Dir(sets), "models") {
		t.Errorf("beside rule_sets: %q", p.ModelsDir)
	}
}

func TestMLSectionErrors(t *testing.T) {
	_, configs := layout(t)
	for _, tc := range []struct {
		name, ml, want string
	}{
		{"no model", `{}`, "ml: model is missing"},
		{"mode", `{"model": {"name": "lorica", "version": "6"}, "mode": "block"}`, `ml: mode "block" is not one of off, monitor, alert`},
		{"budget", `{"model": {"name": "lorica", "version": "6"}, "max_chars": 5}`, "ml: max_chars 5 is not"},
		{"name", `{"model": {"name": "Lorica", "version": "6"}}`, `ml: model: model name "Lorica"`},
		{"try itself", `{"model": {"name": "lorica", "version": "6"}, "try": {"name": "lorica", "version": "6"}}`, "ml: try names the model itself"},
		{"unknown field", `{"model": {"name": "lorica", "version": "6"}, "treshold": 2}`, `unknown field "treshold"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := write(t, configs, "p.json", `{"format": 1, "rule_set": {"name": "owasp-crs", "version": "1.0.0"}, "ml": `+tc.ml+`}`)
			_, err := Load(path)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %v, want one containing %q", err, tc.want)
			}
		})
	}
}

// The fingerprint holds model.json of the model and the try model, so a
// new package with the same name is a change; without an ml section
// nothing is added.
func TestFingerprintOfModels(t *testing.T) {
	root, configs := layout(t)
	models := filepath.Join(root, "models")
	for _, v := range []string{"6", "7"} {
		if err := os.MkdirAll(filepath.Join(models, "lorica-"+v), 0o700); err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(models, "lorica-"+v), "model.json", `{"version": "`+v+`"}`)
	}
	path := write(t, configs, "p.json", policyML)
	fingerprint := func() (string, error) {
		t.Helper()
		p, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		return p.Fingerprint(p.Level())
	}
	first, err := fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(models, "lorica-6"), "model.json", `{"version": "6", "threshold": 2}`)
	second, _ := fingerprint()
	if second == first {
		t.Error("a changed model.json gives the same fingerprint")
	}
	write(t, filepath.Join(models, "lorica-7"), "model.json", `{"version": "7", "threshold": 2}`)
	if third, _ := fingerprint(); third == second {
		t.Error("a changed try model.json gives the same fingerprint")
	}
	os.Remove(filepath.Join(models, "lorica-7", "model.json"))
	if _, err := fingerprint(); err == nil || !strings.Contains(err.Error(), "model lorica 7") {
		t.Errorf("a missing try package: %v", err)
	}

	// Without ml, OpenML gives no layer and the models do not count.
	path = write(t, configs, "plain.json", `{"format": 1, "rule_set": {"name": "owasp-crs", "version": "1.0.0"}}`)
	p, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if l, err := p.OpenML(); l != nil || err != nil {
		t.Errorf("OpenML without ml: %v, %v", l, err)
	}
	before, _ := p.Fingerprint(1)
	os.RemoveAll(models)
	if after, err := p.Fingerprint(1); err != nil || after != before {
		t.Errorf("without ml the models changed the fingerprint: %s, %v", after, err)
	}
}

// OpenML opens the repository's package and refuses a missing one.
func TestOpenML(t *testing.T) {
	_, configs := layout(t)
	repoModels, err := filepath.Abs("../../models")
	if err != nil {
		t.Fatal(err)
	}
	write(t, configs, "p.json", `{"format": 1, "rule_set": {"name": "owasp-crs", "version": "1.0.0"}, "ml": {"model": {"name": "lorica", "version": "6"}}}`)
	p, err := Load(write(t, configs, "m.machine.json", `{"format": 1, "policy": "p.json", "models": "`+repoModels+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	l, err := p.OpenML()
	if err != nil {
		t.Fatal(err)
	}
	if l.Main.ID() != "lorica 6" || l.Mode != "monitor" || l.Try != nil {
		t.Errorf("layer %+v", l)
	}
	p, err = Load(write(t, configs, "n.machine.json", `{"format": 1, "policy": "p.json", "models": "`+t.TempDir()+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.OpenML(); err == nil || !strings.Contains(err.Error(), "model lorica 6 is not on this machine") {
		t.Errorf("a missing package: %v", err)
	}
}
