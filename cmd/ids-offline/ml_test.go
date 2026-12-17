package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// mlConfig writes a machine file and a policy: the repository's CRS
// policy with an ml section and one application, shop.test, whose profile
// has its own ML settings. It returns the machine file.
func mlConfig(t *testing.T, ml, shopML string) string {
	t.Helper()
	root, err := filepath.Abs("../../")
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(root, "configs", "crs-first-engine.json"))
	if err != nil {
		t.Fatal(err)
	}
	var policy map[string]any
	if err := json.Unmarshal(data, &policy); err != nil {
		t.Fatal(err)
	}
	var section any
	if err := json.Unmarshal([]byte(ml), &section); err != nil {
		t.Fatal(err)
	}
	policy["ml"] = section
	policy["applications"] = []any{map[string]any{"name": "shop", "hosts": []string{"shop.test"}, "profile": "shop.json"}}
	dir := t.TempDir()
	out, _ := json.Marshal(policy)
	write := func(name, text string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	write("policy.json", string(out))
	// The endpoints fit the requests, so the profile finds nothing.
	write("shop.json", `{"endpoints": [
		{"method": "GET", "path": "/search", "params": {"q": {}}},
		{"method": "GET", "path": "/editor", "params": {"doc": {}}},
		{"method": "GET", "path": "/products/{name}", "params": {"page": {"type": "integer"}}}
	], "ml": `+shopML+`}`)
	machine, _ := json.Marshal(map[string]any{"format": 1, "policy": "policy.json", "rule_sets": root, "models": filepath.Join(root, "models")})
	return write("ids.machine.json", string(machine))
}

// mlRequests: an attack in a parameter for shop.test and for another
// host, the same in a parameter that shop's exception skips, and a normal
// request.
func mlRequests(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "requests.json")
	text := `[
	{"name": "shop attack", "method": "GET", "uri": "/search?q=%3Cscript%3Ealert(document.cookie)%3C%2Fscript%3E", "version": "HTTP/1.1", "headers": [["Host", "shop.test"]]},
	{"name": "other attack", "method": "GET", "uri": "/search?q=%3Cscript%3Ealert(document.cookie)%3C%2Fscript%3E", "version": "HTTP/1.1", "headers": [["Host", "other.test"]]},
	{"name": "skipped", "method": "GET", "uri": "/editor?doc=%3Cscript%3Ealert(document.cookie)%3C%2Fscript%3E", "version": "HTTP/1.1", "headers": [["Host", "shop.test"]]},
	{"name": "normal", "method": "GET", "uri": "/products/shoes?page=2", "version": "HTTP/1.1", "headers": [["Host", "shop.test"], ["User-Agent", "Mozilla/5.0"]]}
]`
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const shopML = `{"mode": "alert", "exceptions": [{"location": "query", "name": "doc", "paths": ["/editor"], "reason": "an HTML editor"}]}`

type mlOutput struct {
	Startup struct {
		ML *struct {
			Model, Engine, Mode string
			Threshold           float64
			MaxChars            int `json:"max_chars"`
		} `json:"ml"`
		Applications []struct {
			Name string
			ML   *struct{ Mode string } `json:"ml"`
		} `json:"applications"`
	} `json:"startup"`
	Requests []struct {
		Name    string
		AlertBy []string `json:"alert_by"`
		FoundBy []string `json:"found_by"`
		ML      *struct {
			Mode     string
			Score    *float64
			Exceeded bool
			Field    struct{ Location, Name string }
			Grams    []any
			Excerpt  string
			Skipped  []struct{ Location, Name string }
		} `json:"ml"`
	} `json:"requests"`
}

func runML(t *testing.T, args ...string) mlOutput {
	t.Helper()
	code, out, errOut := runTool(t, args...)
	if code != 0 || errOut != "" {
		t.Fatalf("exit %d, stderr %q\n%s", code, errOut, out)
	}
	var got mlOutput
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	return got
}

// The ML layer in ids-offline's output: the policy's mode for requests of
// no application, the application's own mode and exceptions, found_by and
// alert_by; the explanation only with -show-values.
func TestMLInOutput(t *testing.T) {
	cfg := mlConfig(t, `{"model": {"name": "lorica", "version": "6"}}`, shopML)
	got := runML(t, "-config", cfg, "-requests", mlRequests(t), "-json")
	if m := got.Startup.ML; m == nil || m.Model != "lorica 6" || m.Engine != "ngram-logreg" || m.Mode != "monitor" || m.MaxChars != 262144 {
		t.Errorf("startup ml %+v", m)
	}
	if a := got.Startup.Applications; len(a) != 1 || a[0].ML == nil || a[0].ML.Mode != "alert" {
		t.Errorf("startup applications %+v", a)
	}
	if len(got.Requests) != 4 {
		t.Fatalf("%d requests", len(got.Requests))
	}
	shop, other, skipped, normal := got.Requests[0], got.Requests[1], got.Requests[2], got.Requests[3]
	// CRS finds the script too; the ML layer adds its own alert in alert
	// mode, and only finds in monitor.
	if !reflect.DeepEqual(shop.AlertBy, []string{"rules", "ml"}) || !reflect.DeepEqual(shop.FoundBy, []string{"rules", "ml"}) || shop.ML.Mode != "alert" || !shop.ML.Exceeded {
		t.Errorf("shop: alert by %v, found by %v, ml %+v", shop.AlertBy, shop.FoundBy, shop.ML)
	}
	if !reflect.DeepEqual(other.AlertBy, []string{"rules"}) || !reflect.DeepEqual(other.FoundBy, []string{"rules", "ml"}) || other.ML.Mode != "monitor" {
		t.Errorf("other: alert by %v, found by %v, ml %+v", other.AlertBy, other.FoundBy, other.ML)
	}
	if skipped.ML.Exceeded || len(skipped.ML.Skipped) != 1 || skipped.ML.Skipped[0].Name != "doc" || slices.Contains(skipped.FoundBy, "ml") {
		t.Errorf("skipped: found by %v, ml %+v", skipped.FoundBy, skipped.ML)
	}
	if normal.ML == nil || normal.ML.Score == nil || normal.ML.Exceeded || normal.FoundBy != nil || normal.AlertBy != nil {
		t.Errorf("normal: alert by %v, found by %v, ml %+v", normal.AlertBy, normal.FoundBy, normal.ML)
	}
	for _, r := range got.Requests {
		if r.ML.Grams != nil || r.ML.Excerpt != "" {
			t.Errorf("%s: the explanation is shown without -show-values: %+v", r.Name, r.ML)
		}
	}
	got = runML(t, "-config", cfg, "-requests", mlRequests(t), "-json", "-show-values")
	if r := got.Requests[0]; len(r.ML.Grams) == 0 || r.ML.Excerpt != "<script>alert(document.cookie)</script>" {
		t.Errorf("with -show-values: %+v", r.ML)
	}
}

func TestMLTextAndRecords(t *testing.T) {
	cfg := mlConfig(t, `{"model": {"name": "lorica", "version": "6"}, "mode": "off"}`, shopML)
	dir := t.TempDir()
	code, out, errOut := runTool(t, "-records", dir, "-config", cfg, "-requests", mlRequests(t))
	if code != 0 || errOut != "" {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	for _, want := range []string{
		"ML layer: model lorica 6 (ngram-logreg), threshold 1.2164, mode off by default, at most 262144 characters per request\n",
		"    ML: mode alert, the model's threshold, 1 exception\n",
		"ml lorica 6: score ",
		": ALERT (ml); field query q\n",
		"      skipped by an exception: query doc\n",
		"Records: 3 of 4 requests written",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in the output:\n%s", want, out)
		}
	}
	// Mode off for other.test: no ml line in its part.
	_, otherPart, _ := strings.Cut(out, "[2] other attack")
	otherPart, _, _ = strings.Cut(otherPart, "[3]")
	if strings.Contains(otherPart, "ml lorica") {
		t.Errorf("mode off printed an ML result:\n%s", otherPart)
	}
	data, err := os.ReadFile(filepath.Join(dir, "records.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var mlSections, requests int
	for line := range strings.Lines(string(data)) {
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatal(err)
		}
		switch rec["type"] {
		case "start":
			if m := rec["ml"].(map[string]any); m["mode"] != "off" || m["model"] != "lorica 6" {
				t.Errorf("start ml %v", m)
			}
		case "request":
			requests++
			if rec["ml"] != nil {
				mlSections++
			}
		}
	}
	// The three attacks have CRS findings; other.test's has no ML
	// section (mode off), and the normal request has no record.
	if requests != 3 || mlSections != 2 {
		t.Errorf("%d request records, %d with ml", requests, mlSections)
	}
}

func TestMLConfigErrors(t *testing.T) {
	cfg := mlConfig(t, `{"model": {"name": "lorica", "version": "9"}}`, `{}`)
	code, _, errOut := runTool(t, "-config", cfg)
	if code != 2 || !strings.Contains(errOut, "the ML layer cannot be opened") || !strings.Contains(errOut, "model lorica 9 is not on this machine") {
		t.Errorf("exit %d, stderr %q", code, errOut)
	}
	cfg = mlConfig(t, `{"model": {"name": "lorica", "version": "6"}}`, `{"mode": "loud"}`)
	code, _, errOut = runTool(t, "-config", cfg)
	if code != 2 || !strings.Contains(errOut, `ml: mode "loud" is not one of off, monitor, alert`) {
		t.Errorf("exit %d, stderr %q", code, errOut)
	}
}
