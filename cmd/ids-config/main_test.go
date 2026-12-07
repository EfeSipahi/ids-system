package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// tree is a temporary copy of configs/crs-first-engine.json as it was in
// format 0 (testdata/format0/README.md) beside a link to the repository's
// CRS folder, so nothing of the repository changes.
func tree(t *testing.T) (configs string) {
	t.Helper()
	root := t.TempDir()
	crs, err := filepath.Abs("../../coreruleset-4.30.0")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(crs, filepath.Join(root, "coreruleset-4.30.0")); err != nil {
		t.Fatal(err)
	}
	configs = filepath.Join(root, "configs")
	if err := os.Mkdir(configs, 0o700); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile("../../testdata/format0/crs-first-engine.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configs, "first.json"), data, 0o640); err != nil {
		t.Fatal(err)
	}
	return configs
}

func runIt(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestConvertAndCheck(t *testing.T) {
	configs := tree(t)
	path := filepath.Join(configs, "first.json")
	old, _ := os.ReadFile(path)

	// -print writes nothing.
	code, out, errs := runIt("convert", "-print", path)
	if code != 0 || !strings.Contains(out, `"rule_set": {`) || !strings.Contains(out, "first.machine.json:") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errs)
	}
	if now, _ := os.ReadFile(path); !bytes.Equal(now, old) {
		t.Error("-print changed the file")
	}
	if _, err := os.Stat(filepath.Join(configs, "first.machine.json")); err == nil {
		t.Error("-print wrote the machine file")
	}

	code, out, errs = runIt("check", path)
	if code != 0 || !strings.Contains(out, "(format 0)") || !strings.Contains(out, "OWASP_CRS/4.30.0, from 19 files") {
		t.Fatalf("check before: exit %d\n%s\n%s", code, out, errs)
	}
	fpBefore := line(out, "Fingerprint:")

	code, out, errs = runIt("convert", path)
	if code != 0 || !strings.Contains(out, "files (19) became rule_set: owasp-crs 4.30.0") || !strings.Contains(out, "-config "+filepath.Join(configs, "first.machine.json")) {
		t.Fatalf("convert: exit %d\n%s\n%s", code, out, errs)
	}
	if kept, _ := os.ReadFile(path + ".format0"); !bytes.Equal(kept, old) {
		t.Error("the old file was not kept as it was")
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o640 {
		t.Errorf("the policy's mode: %v %v", info.Mode(), err)
	}

	code, out, errs = runIt("check", filepath.Join(configs, "first.machine.json"))
	if code != 0 || !strings.Contains(out, "Machine file:") || !strings.Contains(out, "Rule set:                owasp-crs 4.30.0") || !strings.Contains(out, "Exceptions:              4 for every request") {
		t.Fatalf("check after: exit %d\n%s\n%s", code, out, errs)
	}
	if fp := line(out, "Fingerprint:"); fp == fpBefore || fp == "" {
		t.Errorf("fingerprint %q, before %q", fp, fpBefore)
	}
	// The rule set by version also loads CRS's response files (B2 of
	// docs/engine/development-plan-response-rules.md): 155 rules more, and
	// 13 of file 980 left out; the request's rules are those of before.
	if before := line(mustCheck(t, path+".format0"), "Rules:"); !strings.Contains(before, "456 run at level 1, 4 left out") || !strings.Contains(line(out, "Rules:"), "611 run at level 1, 17 left out") {
		t.Errorf("the rules: before %q, after\n%s", before, out)
	}

	// A second conversion is refused, and nothing is overwritten.
	if code, _, errs = runIt("convert", path); code != 1 || !strings.Contains(errs, "is already of format 1") {
		t.Errorf("second convert: exit %d, %s", code, errs)
	}
}

// mustCheck runs check on a copy of path named .json, as check reads any
// name.
func mustCheck(t *testing.T, path string) string {
	t.Helper()
	code, out, errs := runIt("check", path)
	if code != 0 {
		t.Fatalf("check %s: exit %d\n%s", path, code, errs)
	}
	return out
}

func line(out, label string) string {
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, label) {
			return strings.TrimSpace(strings.TrimPrefix(l, label))
		}
	}
	return ""
}

func TestConvertKeepsWhatIsThere(t *testing.T) {
	configs := tree(t)
	path := filepath.Join(configs, "first.json")
	os.WriteFile(path+".format0", []byte("older"), 0o600)
	if code, _, errs := runIt("convert", path); code != 1 || !strings.Contains(errs, "first.json.format0 is already there") {
		t.Errorf("exit %d, %s", code, errs)
	}
	if data, _ := os.ReadFile(path + ".format0"); string(data) != "older" {
		t.Error("the file in the way was overwritten")
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"nothing"}, {"check"}, {"convert", "a", "b"}} {
		if code, _, errs := runIt(args...); code != 2 || errs == "" {
			t.Errorf("%q: exit %d, %q", args, code, errs)
		}
	}
	if code, _, errs := runIt("check", "missing.json"); code != 1 || !strings.Contains(errs, "missing.json") {
		t.Errorf("missing file: exit %d, %q", code, errs)
	}
}

// A policy's group, tag and setting exceptions are read and reported.
func TestCheckScopedExceptions(t *testing.T) {
	configs := tree(t)
	path := filepath.Join(configs, "first.json")
	if code, _, errs := runIt("convert", path); code != 0 {
		t.Fatal(errs)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	more := `"exceptions": [
    {"group": 933, "off": true, "reason": "no PHP here"},
    {"tag": "attack-sqli", "skip": ["ARGS:q"], "reason": "the search box"},
    {"setting": "max_num_args", "value": "500", "reason": "long forms"},
    {"rule": 942100, "try_out": true, "reason": "watch it first"},`
	text := strings.Replace(string(data), `"exceptions": [`, more, 1)
	if text == string(data) {
		t.Fatal("the converted policy has no exceptions to add to")
	}
	if err := os.WriteFile(path, []byte(text), 0o640); err != nil {
		t.Fatal(err)
	}
	code, out, errs := runIt("check", filepath.Join(configs, "first.machine.json"))
	if code != 0 || !strings.Contains(out, "Exceptions:              8 for every request") || !strings.Contains(out, "Off:                     group 933, ") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errs)
	}
	if n := line(out, "Tried out:"); n != "1 rules: their findings are recorded but not counted" {
		t.Errorf("tried out: %q", n)
	}
	if n := line(out, "Off:"); n == "group 933, 0 rules" {
		t.Errorf("group 933 left out no rule: %s", out)
	}

	bad := strings.Replace(text, `{"group": 933,`, `{"group": 998,`, 1)
	os.WriteFile(path, []byte(bad), 0o640)
	if code, _, errs := runIt("check", filepath.Join(configs, "first.machine.json")); code != 1 || !strings.Contains(errs, "group 998 leaves out no rule") {
		t.Errorf("exit %d, %s", code, errs)
	}
}

// upgrade compares the policy's rule set with another version on the
// machine: here a copy of 4.30.0 without file 944, as release 4.31.0-test.
func TestUpgrade(t *testing.T) {
	configs := tree(t)
	path := filepath.Join(configs, "first.json")
	if code, _, errs := runIt("upgrade", "-to", "4.31.0", path); code != 1 || !strings.Contains(errs, "convert it first") {
		t.Errorf("format 0: exit %d, %s", code, errs)
	}
	if code, _, errs := runIt("convert", path); code != 0 {
		t.Fatal(errs)
	}
	crs, _ := filepath.Abs("../../coreruleset-4.30.0")
	next := filepath.Join(filepath.Dir(configs), "coreruleset-4.31.0-test")
	os.MkdirAll(filepath.Join(next, "rules"), 0o700)
	copyFile := func(from, to string) {
		data, err := os.ReadFile(from)
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(to, []byte(strings.ReplaceAll(string(data), "OWASP_CRS/4.30.0", "OWASP_CRS/4.31.0-test")), 0o600)
	}
	copyFile(filepath.Join(crs, "crs-setup.conf.example"), filepath.Join(next, "crs-setup.conf.example"))
	entries, _ := os.ReadDir(filepath.Join(crs, "rules"))
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), "REQUEST-944-") {
			copyFile(filepath.Join(crs, "rules", e.Name()), filepath.Join(next, "rules", e.Name()))
		}
	}

	code, out, errs := runIt("upgrade", path)
	if code != 0 || !strings.Contains(out, "uses owasp-crs 4.30.0. Versions on this machine: 4.30.0, 4.31.0-test.") {
		t.Errorf("versions: exit %d\n%s\n%s", code, out, errs)
	}
	code, out, errs = runIt("upgrade", "-to", "4.31.0-test", path)
	for _, want := range []string{
		"from owasp-crs 4.30.0 to 4.31.0-test. Nothing is changed.",
		"The policy as it is loads with 4.31.0-test, with its applications.",
		"Files: none added, REQUEST-944-APPLICATION-ATTACK-JAVA.conf removed.",
		"Rules: 0 new, 22 gone, 0 changed",
	} {
		if code != 0 || !strings.Contains(out, want) {
			t.Errorf("exit %d, no %q in\n%s\n%s", code, want, out, errs)
		}
	}
	if code, _, errs := runIt("upgrade", "-to", "5.0.0", path); code != 1 || !strings.Contains(errs, "5.0.0 is not on this machine") {
		t.Errorf("a missing version: exit %d, %s", code, errs)
	}
}

// The installer and a person read the version of an installed program
// (choice 9 of docs/install/development-plan-install.md).
func TestVersion(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"version"}, &stdout, &stderr); code != 0 || !strings.HasPrefix(stdout.String(), "ids-config 0.") {
		t.Errorf("exit %d, %q, %q", code, stdout.String(), stderr.String())
	}
}

// The starter configuration that install.sh puts in /etc/ids/configs
// loads, with the rule sets and records where this test puts them (stage 3
// of docs/install/development-plan-install.md, choice 3).
func TestInstalledStarterConfiguration(t *testing.T) {
	dir := t.TempDir()
	ruleSets, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	policy, err := os.ReadFile("../../install/etc/ids/configs/ids.json")
	if err != nil {
		t.Fatal(err)
	}
	machine, err := os.ReadFile("../../install/etc/ids/configs/ids.machine.json")
	if err != nil {
		t.Fatal(err)
	}
	m := strings.NewReplacer(`"/usr/local/share/ids/rule-sets"`, `"`+ruleSets+`"`, `"/var/lib/ids/records"`, `"`+filepath.Join(dir, "records")+`"`).Replace(string(machine))
	if m == string(machine) {
		t.Fatal("the machine file names other places than the plan")
	}
	os.WriteFile(filepath.Join(dir, "ids.json"), policy, 0o600)
	os.WriteFile(filepath.Join(dir, "ids.machine.json"), []byte(m), 0o600)
	var stdout, stderr bytes.Buffer
	if code := run([]string{"check", filepath.Join(dir, "ids.machine.json")}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	for _, want := range []string{"owasp-crs 4.30.0", "611 run at level 1, 17 left out", "/run/ids-live/copies.sock"} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("no %q in\n%s", want, stdout.String())
		}
	}
}
