package dashboard

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/EfeSipahi/ids-system/internal/config"
	"github.com/EfeSipahi/ids-system/internal/engine"
	"github.com/EfeSipahi/ids-system/internal/profile"
	"github.com/EfeSipahi/ids-system/internal/record"
	"github.com/EfeSipahi/ids-system/internal/result"
)

// format1Copy is idsCopy converted to format 1 (ids-config convert): it
// returns the machine file's path and the policy's.
func format1Copy(t *testing.T) (machine, policy string) {
	t.Helper()
	policy = idsCopy(t)
	raw, err := os.ReadFile(policy)
	if err != nil {
		t.Fatal(err)
	}
	conv, err := config.Convert(policy, raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(policy, conv.Policy, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(conv.MachinePath, conv.Machine, 0o644); err != nil {
		t.Fatal(err)
	}
	return conv.MachinePath, policy
}

// The dashboard writes a format-1 configuration as format 1: what is the
// machine's into the machine file, the rest into the policy, and a rule off
// for every application as a policy exception
// (docs/engine/development-plan-config-format.md, stage 5).
func TestControlFormat1(t *testing.T) {
	machine, policy := format1Copy(t)
	origMachine := read(t, machine)
	c := newControl(machine, t.TempDir(), newClock().now)
	for _, ch := range []pendingChange{
		{Kind: kindDefaultLevel, Level: level(2)},
		{Kind: kindExclude, Rule: 920350, Reason: "addresses as hosts are normal here"},
		{Kind: kindException, Exception: &profile.Exception{Group: 933, Off: true}, Reason: "no PHP here"},
		{Kind: kindException, Exception: &profile.Exception{Tag: "attack-rce", TryOut: true}, Reason: "watched first"},
		{Kind: kindException, Exception: &profile.Exception{Setting: "max_num_args", Value: ptr("500")}, Reason: "long forms"},
		{Kind: kindAddApp, Name: "blog", Hosts: []string{"blog.example.com"}},
	} {
		if _, err := c.add(objectGlobal, ch); err != nil {
			t.Fatalf("%s: %v", ch.Kind, err)
		}
	}
	if _, err := c.apply(objectGlobal, "admin", "format 1"); err != nil {
		t.Fatal(err)
	}
	if read(t, machine) != origMachine {
		t.Errorf("the machine file changed:\n%s", read(t, machine))
	}
	p, err := config.Load(machine)
	if err != nil {
		t.Fatal(err)
	}
	if p.Level() != 2 || len(p.Applications) != 2 || p.Settings["max_num_args"] != "500" || len(p.ExcludeScopes) != 1 || len(p.TryOutScopes) != 1 {
		t.Errorf("policy: level %d, %d applications, settings %v, %v, %v", p.Level(), len(p.Applications), p.Settings, p.ExcludeScopes, p.TryOutScopes)
	}
	if !slices.ContainsFunc(p.Exclude, func(e engine.Exclusion) bool { return e.ID == 920350 }) {
		t.Errorf("exclude: %+v", p.Exclude)
	}
	text := read(t, policy)
	for _, want := range []string{`"group": 933,`, `"off": true,`, `"tag": "attack-rce",`, `"try_out": true,`, `"rule": 920350,`, `"profile": "../profiles/blog.json"`} {
		if !strings.Contains(text, want) {
			t.Errorf("the policy has no %s:\n%s", want, text)
		}
	}
	if strings.Contains(text, `"exclude"`) || strings.Contains(text, `"files"`) || strings.Contains(text, `"records"`) {
		t.Errorf("the policy has format 0 keys:\n%s", text)
	}

	// The records settings go into the machine file; the policy is not
	// touched.
	before := read(t, policy)
	if _, err := c.add(objectGlobal, pendingChange{Kind: kindRecords, Records: &recordSettings{MaxFileMB: 20, KeepFiles: 5}}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.apply(objectGlobal, "admin", "bigger files"); err != nil {
		t.Fatal(err)
	}
	if read(t, policy) != before || !strings.Contains(read(t, machine), `"max_file_mb": 20`) {
		t.Errorf("records:\npolicy %s\nmachine %s", read(t, policy), read(t, machine))
	}
	if p, _ := config.Load(machine); p.Records.MaxFileMB != 20 {
		t.Errorf("records: %+v", p.Records)
	}

	// Back again: the rule on, the group's exception taken back.
	for _, ch := range []pendingChange{
		{Kind: kindInclude, Rule: 920350},
		{Kind: kindExceptionRemove, Exception: &profile.Exception{Group: 933}},
	} {
		if _, err := c.add(objectGlobal, ch); err != nil {
			t.Fatalf("%s: %v", ch.Kind, err)
		}
	}
	if _, err := c.apply(objectGlobal, "admin", "back"); err != nil {
		t.Fatal(err)
	}
	if text := read(t, policy); strings.Contains(text, `"rule": 920350`) || strings.Contains(text, `"group": 933`) {
		t.Errorf("not taken back:\n%s", text)
	}

	// What format 1 refuses.
	for _, tc := range []struct {
		ch   pendingChange
		want string
	}{
		{pendingChange{Kind: kindFiles, Files: []string{"a.conf"}}, "names its rule set by version"},
		{pendingChange{Kind: kindException, Exception: &profile.Exception{Rule: 942100, Off: true, Paths: []string{"/a"}}, Reason: "r"}, "paths are for an application's exceptions"},
		{pendingChange{Kind: kindInclude, Rule: 942100}, "rule 942100 is not off for every application"},
		{pendingChange{Kind: kindExceptionRemove, Exception: &profile.Exception{Tag: "nothing"}}, "tag nothing has no exception to take back"},
		{pendingChange{Kind: kindException, Exception: &profile.Exception{Group: 998, Off: true}, Reason: "r"}, "group 998 leaves out no rule"},
	} {
		_, err := c.add(objectGlobal, tc.ch)
		if err == nil {
			_, err = c.apply(objectGlobal, "admin", "r")
			c.writePending(pendingFile{Objects: map[string][]pendingChange{}})
		}
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v; want %q", tc.ch.Kind, err, tc.want)
		}
	}

	// A rule's text is found through the machine file.
	if text, err := ruleText([]string{machine}, "REQUEST-942-APPLICATION-ATTACK-SQLI.conf", 46); err != nil || !strings.Contains(text, "id:942100,") {
		t.Errorf("rule 942100's text: %q, %v", text, err)
	}

	// Named alone, the policy has no records settings to change.
	alone := newControl(policy, t.TempDir(), newClock().now)
	if _, err := alone.add(objectGlobal, pendingChange{Kind: kindLive, Live: &liveSettings{Workers: 2, QueueCopies: 10, QueueMB: 1, MaxFrameMB: 1}}); err == nil {
		_, err = alone.apply(objectGlobal, "admin", "r")
		if err == nil || !strings.Contains(err.Error(), "names a policy of format 1") {
			t.Errorf("live without a machine file: %v", err)
		}
	}
	raw, err := alone.readRaw()
	if err != nil || raw.Format != 1 || raw.machine || raw.Records != nil || raw.RuleSet == nil {
		t.Errorf("readRaw of the policy alone: %+v, %v", raw, err)
	}
	if raw, err := c.readRaw(); err != nil || !raw.machine || raw.Records == nil || raw.Records.MaxFileMB != 20 {
		t.Errorf("readRaw through the machine file: %+v, %v", raw, err)
	}
}

// An application's exceptions of any scope go into its profile, one for
// each thing and set of paths; a format-0 configuration refuses other
// exceptions for every application than a rule off.
func TestControlExceptions(t *testing.T) {
	path := idsCopy(t)
	profilePath := filepath.Join(filepath.Dir(path), "..", "profiles", "csic-shop.json")
	c := newControl(path, t.TempDir(), newClock().now)
	const app = "app:csic-shop"
	for _, ch := range []pendingChange{
		{Kind: kindException, Exception: &profile.Exception{Tag: "attack-sqli", Skip: []string{"ARGS:q"}, Paths: []string{"/search"}}, Reason: "the search box"},
		{Kind: kindException, Exception: &profile.Exception{Group: 933, TryOut: true}, Reason: "watched first"},
		{Kind: kindException, Exception: &profile.Exception{Rule: 942100, Off: true, Paths: []string{"/api/*"}}, Reason: "the API takes SQL"},
		{Kind: kindRuleOff, Rule: 942100, Reason: "and off everywhere else"},
	} {
		ch, err := c.add(app, ch)
		if err != nil {
			t.Fatalf("%v: %v", ch.Exception, err)
		}
		if ch.Kind == kindException && !strings.HasSuffix(ch.What, " for csic-shop") {
			t.Errorf("what: %q", ch.What)
		}
	}
	if _, err := c.apply(app, "admin", "scopes"); err != nil {
		t.Fatal(err)
	}
	prof, err := profile.Load(profilePath)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, ex := range prof.Exceptions {
		got = append(got, exceptionName(ex))
	}
	for _, want := range []string{"tag attack-sqli on /search", "group 933", "rule 942100 on /api/*", "rule 942100"} {
		if !slices.Contains(got, want) {
			t.Errorf("exceptions %q have no %q", got, want)
		}
	}
	if !strings.Contains(read(t, profilePath), `"tag": "attack-sqli",
      "skip": [
        "ARGS:q"
      ],
      "paths": [
        "/search"
      ],
      "reason": "the search box"`) {
		t.Errorf("the exception's keys are not in order:\n%s", read(t, profilePath))
	}

	// rule_on takes back the rule's exception without paths only.
	if _, err := c.add(app, pendingChange{Kind: kindRuleOn, Rule: 942100}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.apply(app, "admin", "on"); err != nil {
		t.Fatal(err)
	}
	if prof, _ = profile.Load(profilePath); !slices.ContainsFunc(prof.Exceptions, func(ex profile.Exception) bool { return ex.Rule == 942100 && len(ex.Paths) == 1 }) ||
		slices.ContainsFunc(prof.Exceptions, func(ex profile.Exception) bool { return ex.Rule == 942100 && len(ex.Paths) == 0 }) {
		t.Errorf("exceptions after rule_on: %+v", prof.Exceptions)
	}

	for _, tc := range []struct {
		object string
		ch     pendingChange
		want   string
	}{
		{objectGlobal, pendingChange{Kind: kindException, Exception: &profile.Exception{Group: 933, Off: true}, Reason: "r"}, "format 0 has only rules off for every application"},
		{app, pendingChange{Kind: kindException, Exception: &profile.Exception{Group: 933, Off: true}}, "give a reason"},
		{app, pendingChange{Kind: kindException, Exception: &profile.Exception{Group: 933, Skip: []string{"ARGS"}}, Reason: "r"}, "a group is off or tried out"},
		{app, pendingChange{Kind: kindException}, "give the exception"},
		{app, pendingChange{Kind: kindExceptionRemove, Exception: &profile.Exception{}}, "name the rule, group, tag or setting"},
	} {
		_, err := c.add(tc.object, tc.ch)
		if err == nil {
			_, err = c.apply(tc.object, "admin", "r")
			c.writePending(pendingFile{Objects: map[string][]pendingChange{}})
		}
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s %s: %v; want %q", tc.object, tc.ch.Kind, err, tc.want)
		}
	}
}

// The preview works out groups, tags, paths and try-out from the records:
// a finding of a rule tried out is kept with what it would add, so ending
// the try-out shows the alerts it would make.
func TestPreviewOfScopedExceptions(t *testing.T) {
	s, dir := newTestStore(t)
	st := startRecord("run1", t0.Add(-time.Hour), "sha256:scoped")
	st.Rules = []record.Rule{
		{ID: 901100, File: "REQUEST-901-INITIALIZATION.conf", Line: 1, Phase: 1, Active: true},
		{ID: 933100, File: "REQUEST-933-APPLICATION-ATTACK-PHP.conf", Line: 1, Phase: 2, ParanoiaLevel: 1, Active: true},
		{ID: 942100, File: "REQUEST-942-APPLICATION-ATTACK-SQLI.conf", Line: 1, Phase: 2, ParanoiaLevel: 1, Active: true},
		{ID: 949110, File: "REQUEST-949-BLOCKING-EVALUATION.conf", Line: 1, Phase: 2, Active: true},
	}
	rec := func(id, path string, score int, f record.Finding) record.Request {
		r := appRecord(id, t0.Add(-10*time.Minute), "shop", 1, score, nil)
		r.HTTP.Path = path
		r.Findings = append([]record.Finding{f}, r.Findings...)
		return r
	}
	sql := record.Finding{RuleID: 942100, Severity: "CRITICAL", Location: "ARGS:q", Message: "sql", Action: "pass"}
	php := record.Finding{RuleID: 933100, Severity: "CRITICAL", Location: "ARGS:x", Message: "php", Action: "pass"}
	tried := sql
	tried.TryOut = true
	appendLines(t, filepath.Join(dir, record.CurrentFile), st,
		rec("r1", "/search", 5, sql), rec("r2", "/other", 0, tried), rec("r3", "/api/x", 5, php))
	refresh(t, s)

	conf := t.TempDir()
	write := func(name, text string) {
		if err := os.WriteFile(filepath.Join(conf, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("REQUEST-901-INITIALIZATION.conf", `SecAction "id:901100,phase:1,nolog,pass"`)
	write("REQUEST-933-APPLICATION-ATTACK-PHP.conf", `SecRule ARGS "@rx php" "id:933100,phase:2,log,pass,severity:'CRITICAL',tag:'attack-php',tag:'paranoia-level/1'"`)
	write("REQUEST-942-APPLICATION-ATTACK-SQLI.conf", `SecRule ARGS "@rx select" "id:942100,phase:2,log,pass,severity:'CRITICAL',tag:'attack-sqli',tag:'paranoia-level/1'"`)
	write("REQUEST-949-BLOCKING-EVALUATION.conf", `SecAction "id:949110,phase:2,nolog,pass"`)
	write("ids.json", `{"files": ["REQUEST-901-INITIALIZATION.conf", "REQUEST-933-APPLICATION-ATTACK-PHP.conf", "REQUEST-942-APPLICATION-ATTACK-SQLI.conf", "REQUEST-949-BLOCKING-EVALUATION.conf"],
		"applications": [{"name": "shop", "hosts": ["shop.example.com"], "profile": "shop.json"}]}`)
	product := func(exceptions string) (*config.Product, *engine.RuleSet) {
		t.Helper()
		write("shop.json", `{"endpoints": [{"methods": ["GET"], "path": "/*", "other_params": "allow"}], "exceptions": [`+exceptions+`]}`)
		p, err := config.Load(filepath.Join(conf, "ids.json"))
		if err != nil {
			t.Fatal(err)
		}
		c := &control{loadRules: engine.Load}
		rs, err := c.previewRules(p)
		if err != nil {
			t.Fatal(err)
		}
		return p, rs
	}
	const trying = `{"rule": 942100, "try_out": true, "paths": ["/other"], "reason": "r"}`
	before, beforeRules := product(trying)
	if beforeRules != nil {
		t.Error("rules loaded for a configuration without groups or tags")
	}
	// A record whose only finding is tried out is still recorded; one
	// whose finding goes is not.
	for _, tc := range []struct {
		name, exceptions        string
		removed, added, records int
	}{
		{"nothing", trying, 0, 0, 0},
		{"the try-out ends", ``, 0, 1, 0},
		{"group 933 off", trying + `, {"group": 933, "off": true, "reason": "r"}`, 1, 0, 1},
		{"942100 off on /search", trying + `, {"rule": 942100, "off": true, "paths": ["/search"], "reason": "r"}`, 1, 0, 1},
		{"942100 off on /api/*", trying + `, {"rule": 942100, "off": true, "paths": ["/api/*"], "reason": "r"}`, 0, 0, 0},
		{"tag attack-sqli tried out", `{"tag": "attack-sqli", "try_out": true, "reason": "r"}`, 1, 0, 0},
		{"942100 off", `{"rule": 942100, "off": true, "reason": "r"}`, 1, 0, 2},
	} {
		after, afterRules := product(tc.exceptions)
		p := s.previewChanges("app:shop", before, after, beforeRules, afterRules)
		if p.Error != "" || p.Alerts != 2 || p.AlertsRemoved != tc.removed || p.AlertsAdded != tc.added || p.RecordsRemoved != tc.records {
			t.Errorf("%s: %d alerts, %d removed, %d added, %d records removed (want %d, %d and %d); error %q", tc.name, p.Alerts, p.AlertsRemoved, p.AlertsAdded, p.RecordsRemoved, tc.removed, tc.added, tc.records, p.Error)
		}
	}

	// The lists show tried rules apart from those that counted.
	r, _ := parseRange("all", t0)
	l := s.list(filter{Range: r, Kind: "all", Rule: 942100, Sort: "time", Page: 1})
	if len(l.Rows) != 2 {
		t.Fatalf("rule 942100: %+v", l.Rows)
	}
	for _, row := range l.Rows {
		if row.ID == "r2" && (len(row.Rules) != 0 || !slices.Equal(row.Tried, []int{942100})) {
			t.Errorf("r2: rules %v, tried %v", row.Rules, row.Tried)
		}
	}
}

// The rules table and a rule's page show what a group, a tag, paths and
// try-out do to each rule.
func TestRulesShowScopedExceptions(t *testing.T) {
	s, dir := newTestStore(t)
	st := startRecord("run1", t0.Add(-time.Hour), "sha256:scoped")
	st.Applications = []result.AppStartup{{Name: "shop", Hosts: []string{"shop.example.com"}, Profile: "shop.json", Mode: profile.ModeMonitor, ParanoiaLevel: 1,
		Exceptions: []profile.ExceptionStatus{
			{Exception: profile.Exception{Group: 942, Off: true, Reason: "no SQL here"}, RuleIDs: []int{942100, 942101}},
			{Exception: profile.Exception{Rule: 930100, TryOut: true, Paths: []string{"/files/*"}, Reason: "watched on the files"}},
		}}}
	appendLines(t, filepath.Join(dir, record.CurrentFile), st)
	refresh(t, s)
	r, _ := parseRange("all", t0)
	p, err := s.rulesPage(r, "shop")
	if err != nil {
		t.Fatal(err)
	}
	rows := map[int]ruleRow{}
	for _, row := range p.Rules {
		rows[row.ID] = row
	}
	if row := rows[942100]; !row.Off || row.By != "group 942" || row.ExceptionReason != "no SQL here" {
		t.Errorf("942100: %+v", row)
	}
	if row := rows[930100]; row.Off || row.TriedOut || len(row.OnPaths) != 1 || row.OnPaths[0].Change != "tried out" || row.OnPaths[0].Paths[0] != "/files/*" {
		t.Errorf("930100: %+v", row)
	}
	page, err := s.rule(942100, r)
	if err != nil {
		t.Fatal(err)
	}
	if st := page.Statuses[0]; st.Application != "shop" || st.Status != "off" || st.By != "group 942" {
		t.Errorf("942100's status for shop: %+v", st)
	}
}

// nextVersion puts a made-up next version of CRS beside 4.30.0: the same
// files without file 944, as release 4.31.0-test.
func nextVersion(t *testing.T, root string) {
	t.Helper()
	makeVersion(t, root, "4.31.0-test", "")
}

// makeVersion makes the version, with a rule added to file 942.
func makeVersion(t *testing.T, root, version, rule string) {
	t.Helper()
	crs, _ := filepath.Abs("../../coreruleset-4.30.0")
	next := filepath.Join(root, "coreruleset-"+version)
	os.MkdirAll(filepath.Join(next, "rules"), 0o700)
	copyFile := func(from, to string) {
		data, err := os.ReadFile(from)
		if err != nil {
			t.Fatal(err)
		}
		text := strings.ReplaceAll(string(data), "OWASP_CRS/4.30.0", "OWASP_CRS/"+version)
		if strings.HasPrefix(filepath.Base(to), "REQUEST-942-") {
			text += "\n" + rule + "\n"
		}
		if err := os.WriteFile(to, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	copyFile(filepath.Join(crs, "crs-setup.conf.example"), filepath.Join(next, "crs-setup.conf.example"))
	entries, _ := os.ReadDir(filepath.Join(crs, "rules"))
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), "REQUEST-944-") {
			copyFile(filepath.Join(crs, "rules", e.Name()), filepath.Join(next, "rules", e.Name()))
		}
	}
}

// A change of the rule set's version has the upgrade report in its
// preview, and the rules the new version no longer has stop finding (Q6).
func TestRuleSetVersionChange(t *testing.T) {
	machine, policy := format1Copy(t)
	nextVersion(t, filepath.Dir(filepath.Dir(policy)))
	c := newControl(machine, t.TempDir(), newClock().now)
	ch, err := c.add(objectGlobal, pendingChange{Kind: kindRuleSet, RuleSet: "4.31.0-test"})
	if err != nil {
		t.Fatal(err)
	}
	if ch.What != "Rule set version 4.31.0-test for every application" {
		t.Errorf("what: %q", ch.What)
	}

	s, dir := newTestStore(t)
	st := startRecord("run1", t0.Add(-time.Hour), "sha256:v")
	st.Rules = append(st.Rules, record.Rule{ID: 944100, File: "REQUEST-944-APPLICATION-ATTACK-JAVA.conf", Line: 1, Phase: 2, ParanoiaLevel: 1, Active: true})
	java := record.Finding{RuleID: 944100, Severity: "CRITICAL", Location: "ARGS:x", Message: "java", Action: "pass"}
	sql := record.Finding{RuleID: 942100, Severity: "CRITICAL", Location: "ARGS:q", Message: "sql", Action: "pass"}
	r1, r2 := requestRecord("r1", "run1", t0.Add(-10*time.Minute), "203.0.113.9", 5), requestRecord("r2", "run1", t0.Add(-9*time.Minute), "203.0.113.9", 5)
	r1.Findings = append([]record.Finding{java}, r1.Findings...)
	r2.Findings = append([]record.Finding{sql}, r2.Findings...)
	appendLines(t, filepath.Join(dir, record.CurrentFile), st, r1, r2)
	refresh(t, s)

	before, err := config.Load(machine)
	if err != nil {
		t.Fatal(err)
	}
	list, _ := c.pending(objectGlobal)
	b, err := c.build(objectGlobal, list)
	if err != nil {
		t.Fatal(err)
	}
	p := s.previewChanges(objectGlobal, before, b.product, nil, nil)
	if p.Error != "" || p.Upgrade == nil || !p.Upgrade.Loads || len(p.Upgrade.GoneRules) != 22 || p.AlertsRemoved != 1 || p.Alerts != 2 {
		t.Errorf("preview: error %q, %d of %d alerts removed, report %+v", p.Error, p.AlertsRemoved, p.Alerts, p.Upgrade)
	}
	if len(p.Untested) == 0 || !strings.Contains(p.Untested[0], "owasp-crs 4.31.0-test has 0 new and 0 changed rules") {
		t.Errorf("untested %q", p.Untested)
	}

	if _, err := c.apply(objectGlobal, "admin", "the next release"); err != nil {
		t.Fatal(err)
	}
	if after, err := config.Load(machine); err != nil || after.RuleSet.Version != "4.31.0-test" {
		t.Errorf("after: %v, %v", after, err)
	}
	if _, err := c.add(objectGlobal, pendingChange{Kind: kindRuleSet, RuleSet: "latest"}); err == nil || !strings.Contains(err.Error(), "not a version") {
		t.Errorf("a version that is none: %v", err)
	}
	// A version whose rules don't load is added, so its report can be
	// seen, and not applied.
	makeVersion(t, filepath.Dir(filepath.Dir(policy)), "4.32.0-test", `SecRule ARGS "@gsbLookup x" "id:942999,phase:2,pass,log,msg:'not supported'"`)
	if _, err := c.add(objectGlobal, pendingChange{Kind: kindRuleSet, RuleSet: "4.32.0-test"}); err != nil {
		t.Fatalf("a version that does not load: %v", err)
	}
	list, _ = c.pending(objectGlobal)
	b, err = c.build(objectGlobal, list)
	if err != nil {
		t.Fatal(err)
	}
	before, _ = config.Load(machine)
	if p := s.previewChanges(objectGlobal, before, b.product, nil, nil); p.Upgrade == nil || p.Upgrade.Loads || len(p.Upgrade.CannotRun) != 1 {
		t.Errorf("the report of a version that does not load: %+v", p.Upgrade)
	}
	if _, err := c.apply(objectGlobal, "admin", "r"); err == nil || !strings.Contains(err.Error(), "@gsbLookup is not supported") {
		t.Errorf("applying a version that does not load: %v", err)
	}
	// The server's preview gives the report alone, also when the
	// preview needs the rules loaded (a group in the policy).
	d := newDashboard(t, "")
	d.srv.control = c
	if pv := d.srv.preview(objectGlobal); pv.Error != "" || pv.Upgrade == nil || pv.Upgrade.Loads {
		t.Errorf("the server's preview: error %q, report %+v", pv.Error, pv.Upgrade)
	}
	c.writePending(pendingFile{Objects: map[string][]pendingChange{}})
	if _, err := c.add(objectGlobal, pendingChange{Kind: kindException, Exception: &profile.Exception{Group: 933, Off: true}, Reason: "no PHP"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.apply(objectGlobal, "admin", "a group, so the preview loads the rules"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.add(objectGlobal, pendingChange{Kind: kindRuleSet, RuleSet: "4.32.0-test"}); err != nil {
		t.Fatal(err)
	}
	if pv := d.srv.preview(objectGlobal); pv.Error != "" || pv.Upgrade == nil || pv.Upgrade.Loads || len(pv.Upgrade.CannotRun) != 1 {
		t.Errorf("the server's preview with a group: error %q, report %+v", pv.Error, pv.Upgrade)
	}
	c.writePending(pendingFile{Objects: map[string][]pendingChange{}})

	f0 := newControl(idsCopy(t), t.TempDir(), newClock().now)
	if _, err := f0.add(objectGlobal, pendingChange{Kind: kindRuleSet, RuleSet: "4.31.0"}); err == nil {
		_, err = f0.apply(objectGlobal, "admin", "r")
		if err == nil || !strings.Contains(err.Error(), "only a policy of format 1") {
			t.Errorf("format 0: %v", err)
		}
	}
}
