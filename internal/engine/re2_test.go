package engine

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/EfeSipahi/ids-system/internal/httpmodel"
)

// loadBothWays loads CRS's request and response files at level twice: with
// the @rx expressions on RE2, the default, and on Go's regexp alone
// (Config.GoRegexp, O6 of docs/engine/development-plan-re2.md).
func loadBothWays(t *testing.T, level int) (onRE2, onGo *RuleSet) {
	t.Helper()
	cfg, err := readConfig(crsTestConfig)
	if err != nil {
		t.Fatal(err)
	}
	responses, err := filepath.Glob("../../coreruleset-4.30.0/rules/RESPONSE-*.conf")
	if err != nil || len(responses) == 0 {
		t.Fatalf("response files: %v", err)
	}
	cfg.Files = append(cfg.Files, responses...)
	cfg.ParanoiaLevel = level
	if onRE2, err = Load(cfg); err != nil {
		t.Fatal(err)
	}
	cfg.GoRegexp = true
	if onGo, err = Load(cfg); err != nil {
		t.Fatal(err)
	}
	if onRE2.RegexpEngine() != "RE2" || onGo.RegexpEngine() != "Go's regexp" {
		t.Fatalf("engines %q and %q", onRE2.RegexpEngine(), onGo.RegexpEngine())
	}
	for _, st := range onRE2.Statuses() {
		if st.RE2Refused {
			t.Errorf("RE2 refused the expression of rule %d", st.ID)
		}
	}
	return onRE2, onGo
}

// O8 of docs/engine/development-plan-re2.md: with the expressions on RE2
// and on Go's regexp, every request gives the same matches, captures,
// excerpts and TX variables, at levels 1 and 4. The requests are CRS's
// tests and the response examples as they are; some made long with an
// ordinary page; and some with a byte that isn't UTF-8 in the body.
func TestRE2ChangesNothing(t *testing.T) {
	if testing.Short() {
		t.Skip("evaluates CRS's tests twice at two levels")
	}
	pad := strings.Repeat("<tr><td>a row of the shop's catalogue</td><td class=\"price\">12.50</td></tr>\n", 60)
	files, err := filepath.Glob("../../testdata/requests/crs/*.json")
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, "../../testdata/requests/responses.json")
	var reqs []*httpmodel.Request
	long, stray := 0, 0
	for i, f := range files {
		for k, ex := range loadExamplesAt(t, f) {
			rec := ex.Request.Received
			add := func(rec httpmodel.Received) {
				req := httpmodel.New(rec)
				if resp := ex.Request.Response; resp != nil {
					req.Response = httpmodel.NewResponse(resp.Received, httpmodel.ResponseOptions{})
				}
				reqs = append(reqs, req)
			}
			add(rec)
			if len(rec.Body) == 0 {
				continue
			}
			switch {
			case i%5 == 0 && k%2 == 0:
				rec.Body = append(append([]byte{}, rec.Body...), pad...)
				add(rec)
				long++
			case i%5 == 1 && k%2 == 0:
				body := append([]byte{}, rec.Body[:len(rec.Body)/2]...)
				body = append(append(body, 0xff), rec.Body[len(rec.Body)/2:]...)
				rec.Body = body
				add(rec)
				stray++
			}
		}
	}
	for _, level := range []int{1, 4} {
		onRE2, onGo := loadBothWays(t, level)
		matches := 0
		for _, req := range reqs {
			a := onRE2.Evaluate(req)
			b := onGo.Evaluate(req)
			if !reflect.DeepEqual(a.Matches, b.Matches) || !reflect.DeepEqual(a.Variables, b.Variables) {
				t.Fatalf("level %d, %s %.100s: on RE2 %v, on Go's regexp %v", level, req.Received.Method, req.Received.Target, a.MatchedIDs(), b.MatchedIDs())
			}
			matches += len(a.Matches)
		}
		t.Logf("level %d: %d requests (%d made long, %d with a stray byte), %d matches, the same both ways", level, len(reqs), long, stray, matches)
	}
}
