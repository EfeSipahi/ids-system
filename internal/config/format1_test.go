package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/EfeSipahi/ids-system/internal/engine"
	"github.com/EfeSipahi/ids-system/internal/profile"
)

// ruleSet makes a small rule set as CRS lays itself out, in
// root/coreruleset-<version>, whose files declare declared, and returns
// the folder.
func ruleSet(t *testing.T, root, version, declared string) string {
	t.Helper()
	folder := filepath.Join(root, "coreruleset-"+version)
	if err := os.MkdirAll(filepath.Join(folder, "rules"), 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, folder, "crs-setup.conf.example", `SecAction "id:900990,phase:1,nolog,pass,setvar:tx.crs_setup_version=1"`)
	write(t, filepath.Join(folder, "rules"), "REQUEST-901-INITIALIZATION.conf", `SecComponentSignature "`+declared+`"`+"\n"+`SecAction "id:901001,phase:1,nolog,pass"`)
	write(t, filepath.Join(folder, "rules"), "REQUEST-942-APPLICATION-ATTACK-SQLI.conf", `SecRule ARGS "@rx select" "id:942100,phase:2,log,pass"`+"\n"+`SecRule REQUEST_COOKIES "@rx unknown" "id:942200,phase:2,log,pass,initcol:ip=x"`)
	write(t, filepath.Join(folder, "rules"), "REQUEST-949-BLOCKING-EVALUATION.conf", `SecAction "id:949000,phase:2,nolog,pass"`)
	write(t, filepath.Join(folder, "rules"), "RESPONSE-950-DATA-LEAKAGES.conf", `SecRule RESPONSE_BODY "@rx x" "id:950100,phase:4,log,pass"`)
	write(t, filepath.Join(folder, "rules"), "README.md", "not a rule file")
	return folder
}

// layout is a folder with a rule set and configs/, as the repository is
// laid out; it returns the root and configs/.
func layout(t *testing.T) (root, configs string) {
	t.Helper()
	root = t.TempDir()
	ruleSet(t, root, "1.0.0", "OWASP_CRS/1.0.0")
	configs = filepath.Join(root, "configs")
	if err := os.Mkdir(configs, 0o700); err != nil {
		t.Fatal(err)
	}
	return root, configs
}

const policy1 = `{
  "format": 1,
  "rule_set": {"name": "owasp-crs", "version": "1.0.0"},
  "exceptions": [
    {"rule": 942200, "off": true, "reason": "initcol is not implemented"},
    {"rule": 942100, "skip": ["ARGS:q"], "reason": "the search box"}
  ],
  "paranoia_level": 2
}`

// A policy of format 1 loads its rule set by version: the setup file,
// then every REQUEST and RESPONSE file in name order, which puts the
// response files last (B2 of docs/engine/development-plan-response-rules.md);
// its exceptions become exclusions and skips.
func TestFormat1Policy(t *testing.T) {
	root, configs := layout(t)
	path := write(t, configs, "p.json", policy1)
	p, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	folder := filepath.Join(root, "coreruleset-1.0.0")
	want := []string{
		filepath.Join(folder, "crs-setup.conf.example"),
		filepath.Join(folder, "rules", "REQUEST-901-INITIALIZATION.conf"),
		filepath.Join(folder, "rules", "REQUEST-942-APPLICATION-ATTACK-SQLI.conf"),
		filepath.Join(folder, "rules", "REQUEST-949-BLOCKING-EVALUATION.conf"),
		filepath.Join(folder, "rules", "RESPONSE-950-DATA-LEAKAGES.conf"),
	}
	if !slices.Equal(p.Files, want) {
		t.Errorf("files = %q\nwant    %q", p.Files, want)
	}
	if p.Format != 1 || p.RuleSetDir != folder || p.Signature != "OWASP_CRS/1.0.0" || p.Level() != 2 || p.Path != path || p.MachinePath != "" {
		t.Errorf("format %d, folder %q, signature %q, level %d, path %q, machine %q", p.Format, p.RuleSetDir, p.Signature, p.Level(), p.Path, p.MachinePath)
	}
	if len(p.Exclude) != 1 || p.Exclude[0] != (engine.Exclusion{ID: 942200, Reason: "initcol is not implemented"}) {
		t.Errorf("exclude = %+v", p.Exclude)
	}
	if !slices.Equal(p.Skips[942100], []string{"ARGS:q"}) || len(p.Skips) != 1 {
		t.Errorf("skips = %v", p.Skips)
	}
	if p.Records != nil || p.Live != nil || p.MachineState() != "" {
		t.Errorf("a policy alone has no machine: records %v, live %v, state %q", p.Records, p.Live, p.MachineState())
	}
	rs, err := engine.Load(p.Config)
	if err != nil {
		t.Fatal(err)
	}
	if rs.Signature() != "OWASP_CRS/1.0.0" {
		t.Errorf("signature %q", rs.Signature())
	}

	// Setup files load right after crs-setup.conf.example (choice 6).
	write(t, configs, "test-setup.conf", `SecAction "id:900005,phase:1,nolog,pass"`)
	path = write(t, configs, "setup.json", `{"format": 1, "rule_set": {"name": "owasp-crs", "version": "1.0.0", "setup": ["test-setup.conf"]}}`)
	if p, err = Load(path); err != nil {
		t.Fatal(err)
	}
	if len(p.Files) != 6 || p.Files[1] != filepath.Join(configs, "test-setup.conf") {
		t.Errorf("files = %q", p.Files)
	}
}

// A machine file names its policy; its records and live settings start at
// its own folder; it is not part of the fingerprint (choice 4).
func TestMachineFile(t *testing.T) {
	_, configs := layout(t)
	write(t, configs, "p.json", policy1)
	alone, err := Load(filepath.Join(configs, "p.json"))
	if err != nil {
		t.Fatal(err)
	}
	machine := `{"format": 1, "policy": "p.json", "records": {"dir": "../records", "keep_files": 3}, "live": {"socket": "copies.sock"}}`
	path := write(t, configs, "p.machine.json", machine)
	p, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if p.MachinePath != path || p.Path != filepath.Join(configs, "p.json") {
		t.Errorf("machine %q, policy %q", p.MachinePath, p.Path)
	}
	if p.Records == nil || p.Records.Dir != filepath.Join(configs, "..", "records") || p.Records.KeepFiles != 3 {
		t.Errorf("records = %+v", p.Records)
	}
	if p.Live == nil || p.Live.Socket != filepath.Join(configs, "copies.sock") {
		t.Errorf("live = %+v", p.Live)
	}
	fpAlone, err := alone.Fingerprint(alone.Level())
	if err != nil {
		t.Fatal(err)
	}
	fp, err := p.Fingerprint(p.Level())
	if err != nil {
		t.Fatal(err)
	}
	if fp != fpAlone {
		t.Errorf("the machine file changed the fingerprint: %s, alone %s", fp, fpAlone)
	}
	state := p.MachineState()
	write(t, configs, "p.machine.json", strings.Replace(machine, `"keep_files": 3`, `"keep_files": 4`, 1))
	if p, err = Load(path); err != nil {
		t.Fatal(err)
	}
	if fp2, _ := p.Fingerprint(p.Level()); fp2 != fp || p.MachineState() == state || p.MachineState() == "" {
		t.Errorf("after a records change: fingerprint %s (was %s), state %q (was %q)", fp2, fp, p.MachineState(), state)
	}

	// The alerts section is for ids-alerts: checked here, its paths from
	// the machine's folder, and a change of it alone is no change for
	// ids-live.
	state = p.MachineState()
	alertsSection := `, "alerts": {"secrets": "s.json", "destinations": [{"name": "siem", "kind": "syslog", "address": "127.0.0.1:514", "transport": "udp", "ca_file": ""}]}}`
	withAlerts := strings.TrimSuffix(strings.Replace(machine, `"keep_files": 3`, `"keep_files": 4`, 1), "}") + alertsSection
	write(t, configs, "p.machine.json", withAlerts)
	if p, err = Load(path); err != nil {
		t.Fatal(err)
	}
	if p.Alerts == nil || p.Alerts.SecretsPath() != filepath.Join(configs, "s.json") || len(p.Alerts.Destinations) != 1 {
		t.Errorf("alerts = %+v", p.Alerts)
	}
	if p.MachineState() != state {
		t.Error("a change of the alerts section changed the machine state")
	}
	write(t, configs, "p.machine.json", strings.Replace(withAlerts, `"transport": "udp"`, `"transport": "udp", "only": {"types": ["alerts"]}`, 1))
	if _, err = Load(path); err == nil || !strings.Contains(err.Error(), `alerts: destination siem: only.types: "alerts" is alert, summary or health`) {
		t.Errorf("a bad alerts section: %v", err)
	}
	write(t, configs, "p.machine.json", strings.Replace(withAlerts, `"transport": "udp"`, `"transport": "udp", "colour": 1`, 1))
	if _, err = Load(path); err == nil || !strings.Contains(err.Error(), `unknown field "colour"`) {
		t.Errorf("an unknown field in alerts: %v", err)
	}

	// rule_sets names the folder of the rule sets, from the machine's
	// folder (choice 5).
	other := t.TempDir()
	ruleSet(t, other, "1.0.0", "OWASP_CRS/1.0.0")
	path = write(t, configs, "q.machine.json", `{"format": 1, "policy": "p.json", "rule_sets": "`+other+`"}`)
	if p, err = Load(path); err != nil {
		t.Fatal(err)
	}
	if p.RuleSetDir != filepath.Join(other, "coreruleset-1.0.0") {
		t.Errorf("folder %q", p.RuleSetDir)
	}
}

func TestFormat1Errors(t *testing.T) {
	root, configs := layout(t)
	ruleSet(t, root, "2.0.0", "OWASP_CRS/1.0.0")
	write(t, configs, "old.json", `{"files": ["../coreruleset-1.0.0/crs-setup.conf.example"]}`)
	write(t, configs, "good.json", `{"format": 1, "rule_set": {"name": "owasp-crs", "version": "1.0.0"}}`)
	rs := `"rule_set": {"name": "owasp-crs", "version": "1.0.0"}`
	for text, want := range map[string]string{
		`{"format": 1, "files": ["x.conf"], ` + rs + `}`:                   "files belongs to format 0",
		`{"format": 1, "exclude": [{"id": 1, "reason": "r"}], ` + rs + `}`: `exclude belongs to format 0; write each rule as an exception with "off": true`,
		`{"format": 1, "records": {"dir": "r"}, ` + rs + `}`:               "records belongs in the machine file",
		`{"format": 1, "live": {"socket": "s"}, ` + rs + `}`:               "live belongs in the machine file",
		`{"format": 1}`: `rule_set is missing`,
		`{"format": 1, "rule_set": {"name": "modsecurity", "version": "1.0.0"}}`:  `name "modsecurity" is not a rule set this IDS runs`,
		`{"format": 1, "rule_set": {"name": "owasp-crs", "version": "../1.0.0"}}`: `version "../1.0.0" is not a version such as 4.30.0`,
		`{"format": 1, "rule_set": {"name": "owasp-crs", "version": "3.0.0"}}`:    "owasp-crs 3.0.0 is not on this machine",
		`{"format": 2, ` + rs + `}`:                                                "format 2 is not one this program reads; it reads 0 to 1",
		`{"files": ["x.conf"], ` + rs + `}`:                                        "rule_set and exceptions belong to format 1",
		`{"format": 1, "exceptions": [{"rule": 942100, "off": true}], ` + rs + `}`: "exceptions[0]: reason is missing",
		`{"format": 1, "exceptions": [{"setting": "inbound_anomaly_score_threshold", "value": "1", "reason": "r"}], ` + rs + `}`:                              "the setting inbound_anomaly_score_threshold cannot be changed by an exception",
		`{"format": 1, "exceptions": [{"rule": 942100, "off": true, "paths": ["/a"], "reason": "r"}], ` + rs + `}`:                                            "paths is for an application's exceptions",
		`{"format": 1, "exceptions": [{"group": 942, "off": true, "reason": "r"}, {"group": 942, "off": true, "reason": "r"}], ` + rs + `}`:                   "group 942 is off twice",
		`{"format": 1, "exceptions": [{"group": 949, "off": true, "reason": "r"}], ` + rs + `}`:                                                               "group 949 cannot be excepted",
		`{"format": 1, "exceptions": [{"rule": 942100, "try_out": true, "reason": "r"}, {"rule": 942100, "try_out": true, "reason": "r"}], ` + rs + `}`:       "rule 942100 is tried out twice",
		`{"format": 1, "exceptions": [{"tag": "x", "try_out": true, "reason": "r"}, {"tag": "x", "try_out": true, "reason": "r"}], ` + rs + `}`:               "tag x is tried out twice",
		`{"format": 1, "exceptions": [{"rule": 942100, "skip": ["ARGS:a"], "reason": "r"}, {"rule": 942100, "skip": ["ARGS:b"], "reason": "r"}], ` + rs + `}`: "rule 942100 skips variables in two exceptions",
		`{"format": 1, "policy": "old.json"}`:                 "names a policy of format 0",
		`{"policy": "good.json"}`:                             `a machine file is of format 1; add "format": 1`,
		`{"format": 2, "policy": "good.json"}`:                "format 2 is not one this program reads",
		`{"format": 1, "policy": ""}`:                         "policy is empty",
		`{"format": 1, "policy": "missing.json"}`:             "missing.json",
		`{"format": 1, "policy": "good.json", "records": {}}`: "records",
		`{"format": 1, "policy": "good.json", "extra": 1}`:    `unknown field "extra"`,
	} {
		path := write(t, configs, "t.json", text)
		if _, err := Load(path); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v; want %q", text, err, want)
		}
	}

	// The folder coreruleset-2.0.0 holds files that declare 1.0.0: the
	// engine refuses them (Q2).
	p, err := Load(write(t, configs, "t.json", `{"format": 1, "rule_set": {"name": "owasp-crs", "version": "2.0.0"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Load(p.Config); err == nil || !strings.Contains(err.Error(), "the rule set should be OWASP_CRS/2.0.0, but its files declare OWASP_CRS/1.0.0") {
		t.Errorf("error = %v", err)
	}
}

// A profile may say "format": 1; a newer format is refused.
func TestProfileFormat(t *testing.T) {
	for text, want := range map[string]string{
		`{"format": 1, "endpoints": [{"method": "GET", "path": "/*"}]}`: "",
		`{"format": 2, "endpoints": [{"method": "GET", "path": "/*"}]}`: "format 2 is not one this program reads",
	} {
		_, err := profile.Parse("p.json", []byte(text))
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: error %v; want %q", text, err, want)
		}
	}
}
