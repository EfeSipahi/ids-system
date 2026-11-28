package engine

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/EfeSipahi/ids-system/internal/offline"
)

// Every outcome of a trace, with the values a rule tested after its
// transformations, the score a rule added, and the rule that skipped or
// took out another (X10).
func TestTraceOutcomes(t *testing.T) {
	rs := loadRules(t, `
SecRule ARGS "@rx ^admin" "id:10,phase:1,pass,log,msg:'a',t:lowercase,setvar:'tx.inbound_anomaly_score_pl1=+5'"
SecRule ARGS:x "@streq 1" "id:11,phase:1,pass,log,msg:'chain',chain"
    SecRule ARGS:y "@streq 2" "t:none"
SecRule ARGS:skip "@streq yes" "id:12,phase:1,pass,nolog,skipAfter:END"
SecRule ARGS "@rx ." "id:13,phase:1,pass,log,msg:'skipped'"
SecMarker END
SecRule ARGS:rm "@streq yes" "id:14,phase:1,pass,nolog,ctl:ruleRemoveById=15"
SecRule ARGS "@rx ." "id:15,phase:1,pass,log,msg:'removed'"
SecRule ARGS "@rx ." "id:16,phase:1,pass,log,msg:'off'"
SecAction "id:17,phase:2,pass,nolog,setvar:'tx.done=1'"
`)
	tuning, _, err := rs.NewTuning(TuningSpec{Off: []int{16}})
	if err != nil {
		t.Fatal(err)
	}
	req := get("/?q=ADMIN&x=1&y=3&skip=yes&rm=yes")
	tr := &Trace{}
	res := rs.EvaluateTraced(req, tuning, tr)
	if want := rs.EvaluateWith(req, tuning); !reflect.DeepEqual(res.Matches, want.Matches) || !reflect.DeepEqual(res.Variables, want.Variables) {
		t.Fatalf("a trace changed the result: %+v, want %+v", res.Matches, want.Matches)
	}

	byID := map[int]RuleTrace{}
	var order []int
	for _, r := range tr.Rules {
		byID[r.ID] = r
		order = append(order, r.ID)
	}
	if !reflect.DeepEqual(order, []int{10, 11, 12, 13, 14, 15, 16, 17}) {
		t.Fatalf("rules traced: %v", order)
	}
	r10 := byID[10]
	if r10.Outcome != TraceMatched || r10.Score != 5 || len(r10.Links) != 1 || r10.Links[0].Operator != "@rx ^admin" ||
		!reflect.DeepEqual(r10.Links[0].Transforms, []string{"lowercase"}) {
		t.Errorf("rule 10: %+v", r10)
	}
	var matchedValue string
	for _, v := range r10.Links[0].Values {
		if v.Matched {
			matchedValue = v.Variable + "=" + v.Value
		}
	}
	if matchedValue != "ARGS:q=admin" || len(r10.Links[0].Values) != 5 {
		t.Errorf("rule 10's values: %+v", r10.Links[0].Values)
	}
	r11 := byID[11]
	if r11.Outcome != TraceNoMatch || len(r11.Links) != 2 || !r11.Links[0].Matched || r11.Links[1].Matched ||
		len(r11.Links[1].Values) != 1 || r11.Links[1].Values[0] != (ValueTrace{Variable: "ARGS:y", Value: "3"}) {
		t.Errorf("rule 11, a chain whose second rule fails: %+v", r11)
	}
	for id, want := range map[int]RuleTrace{
		12: {ID: 12, Phase: 1, Outcome: TraceMatched},
		13: {ID: 13, Phase: 1, Outcome: TraceSkipped, By: 12},
		15: {ID: 15, Phase: 1, Outcome: TraceRemoved, By: 14},
		16: {ID: 16, Phase: 1, Outcome: TraceOff},
	} {
		got := byID[id]
		got.Links = nil
		if !reflect.DeepEqual(got, want) {
			t.Errorf("rule %d: %+v, want %+v", id, got, want)
		}
	}
	if r17 := byID[17]; r17.Outcome != TraceMatched || r17.Phase != 2 || len(r17.Links) != 1 || r17.Links[0].Operator != "" || !r17.Links[0].Matched {
		t.Errorf("rule 17, a SecAction: %+v", r17)
	}

	// Only limits the trace to some rules; the result stays the same.
	only := &Trace{Only: map[int]bool{11: true, 15: true}}
	if res := rs.EvaluateTraced(req, tuning, only); !reflect.DeepEqual(res.Matches, rs.EvaluateWith(req, tuning).Matches) {
		t.Errorf("a trace of some rules changed the result")
	}
	if len(only.Rules) != 2 || only.Rules[0].ID != 11 || only.Rules[1].ID != 15 || only.Rules[1].By != 14 {
		t.Errorf("a trace of rules 11 and 15: %+v", only.Rules)
	}
}

// Long values are cut, and a rule's values beyond the limit only counted.
func TestTraceLimits(t *testing.T) {
	rs := loadRules(t, `SecRule ARGS "@rx ^zzz" "id:20,phase:1,pass,log,msg:'never'"`)
	var q []string
	for i := 0; i < TraceValues+6; i++ {
		q = append(q, "a"+strings.Repeat("é", 200)+"="+strings.Repeat("é", 200))
	}
	tr := &Trace{}
	rs.EvaluateTraced(get("/?"+strings.Join(q, "&")), nil, tr)
	if len(tr.Rules) != 1 || len(tr.Rules[0].Links) != 1 {
		t.Fatalf("trace: %+v", tr.Rules)
	}
	lt := tr.Rules[0].Links[0]
	if len(lt.Values) != TraceValues || lt.More != 6 || lt.Matched || tr.Rules[0].Outcome != TraceNoMatch {
		t.Errorf("%d values listed, %d more, matched %v", len(lt.Values), lt.More, lt.Matched)
	}
	v := lt.Values[0]
	if !v.Cut || len(v.Value) > TraceValueBytes || !strings.HasPrefix(strings.Repeat("é", 200), v.Value) {
		t.Errorf("a long value: cut %v, %d bytes", v.Cut, len(v.Value))
	}
}

// With CRS, a trace changes no result of any CRS test, and every finding
// is a matched rule of the trace with its value. At level 1 a level 2 rule
// is skipped by its file's gate.
func TestTraceCRS(t *testing.T) {
	rs := loadConfigAt(t, crsTestConfig, 4)
	files, err := filepath.Glob("../../testdata/requests/crs/*.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("CRS tests: %v", err)
	}
	n := 0
	for _, file := range files {
		for _, ex := range loadExamples(t, "crs/"+filepath.Base(file)) {
			n++
			tr := &Trace{}
			got, want := rs.EvaluateTraced(ex.Request, nil, tr), rs.Evaluate(ex.Request)
			if !reflect.DeepEqual(got.Matches, want.Matches) || !reflect.DeepEqual(got.Variables, want.Variables) {
				t.Fatalf("%s: a trace changed the result", ex.Name)
			}
			matched := map[int]RuleTrace{}
			for _, r := range tr.Rules {
				if r.Outcome == TraceMatched {
					matched[r.ID] = r
				}
			}
			for _, m := range got.Matches {
				r, ok := matched[m.RuleID]
				if !ok {
					t.Fatalf("%s: rule %d has a finding but is not matched in the trace", ex.Name, m.RuleID)
				}
				if m.VarName == "" {
					continue
				}
				last := r.Links[len(r.Links)-1]
				found := false
				for _, v := range last.Values {
					if v.Matched && v.Variable == m.VarName && (v.Value == m.Value || (v.Cut && strings.HasPrefix(m.Value, v.Value))) {
						found = true
					}
				}
				if !found && last.More == 0 {
					t.Fatalf("%s: rule %d matched %s=%q, not in its trace %+v", ex.Name, m.RuleID, m.VarName, m.Value, last.Values)
				}
			}
		}
	}
	if n < 5000 {
		t.Errorf("only %d CRS tests", n)
	}

	// 942101 is a level 2 rule of phase 1: at level 1 the gate 942013 skips it.
	low := loadCRSAt(t, 1)
	tr := &Trace{Only: map[int]bool{942101: true}}
	ex := offline.Example{Request: get("/?id=1%27%20or%20%271%27%3D%271")}
	low.EvaluateTraced(ex.Request, nil, tr)
	if len(tr.Rules) != 1 || tr.Rules[0].Outcome != TraceSkipped || tr.Rules[0].By != 942013 {
		t.Errorf("rule 942101 at level 1: %+v", tr.Rules)
	}
}
