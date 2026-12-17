package ngramlr

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/EfeSipahi/ids-system/internal/httpmodel"
	"github.com/EfeSipahi/ids-system/internal/ml"
	"github.com/EfeSipahi/ids-system/internal/profile"
)

// models makes a models folder with the v6 package, and a "lorica 7"
// beside it when try is set: the same weights with a threshold of 3.
func models(t *testing.T, try bool) string {
	t.Helper()
	dir := filepath.Dir(copyPackage(t, v6Dir))
	if !try {
		return dir
	}
	seven := filepath.Join(dir, "lorica-7")
	if err := os.CopyFS(seven, os.DirFS(filepath.Join(dir, "lorica-6"))); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(seven, "model.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m["version"], m["threshold"] = "7", 3.0
	out, _ := json.MarshalIndent(m, "", "  ")
	if err := os.WriteFile(filepath.Join(seven, "model.json"), out, 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func app(t *testing.T, profileJSON string) *profile.App {
	t.Helper()
	p, err := profile.Parse("p.json", []byte(profileJSON))
	if err != nil {
		t.Fatal(err)
	}
	return &profile.App{Name: "shop", Profile: p}
}

func request(target string, headers ...string) *httpmodel.Request {
	return httpmodel.New(*get(target, headers...))
}

const attack = "/search?q=1%27%20or%20%271%27%3D%271"

func TestLayerModes(t *testing.T) {
	dir := models(t, false)
	l, err := ml.NewLayer(dir, &ml.Settings{Model: &ml.Ref{Name: "lorica", Version: "6"}})
	if err != nil {
		t.Fatal(err)
	}
	if l.Mode != profile.MLMonitor || l.MaxChars != ml.DefaultMaxChars {
		t.Fatalf("defaults: mode %q, max_chars %d", l.Mode, l.MaxChars)
	}
	threshold := l.Main.Manifest.Threshold

	// No application: the policy's mode and the model's threshold.
	o := l.Evaluate(request(attack), nil)
	if o == nil || o.Mode != profile.MLMonitor || o.Threshold != threshold || !o.Exceeded || !o.Found() || o.Alerts() {
		t.Fatalf("no application: %+v", o)
	}
	if o.Result.Field.Location != "query" || o.Result.Field.Name != "q" || o.Model != "lorica 6" {
		t.Errorf("field %+v, model %q", o.Result.Field, o.Model)
	}
	// An application without an ml section: the same.
	if o := l.Evaluate(request(attack), app(t, `{}`)); o == nil || o.Mode != profile.MLMonitor || o.Alerts() {
		t.Errorf("application without ml: %+v", o)
	}
	// Its own mode alert.
	if o := l.Evaluate(request(attack), app(t, `{"ml": {"mode": "alert"}}`)); !o.Alerts() {
		t.Errorf("mode alert: %+v", o)
	}
	// Off: no outcome at all.
	if o := l.Evaluate(request(attack), app(t, `{"ml": {"mode": "off"}}`)); o != nil {
		t.Errorf("mode off: %+v", o)
	}
	// Its own threshold, above the score.
	high := app(t, `{"ml": {"mode": "alert", "threshold": 50}}`)
	if o := l.Evaluate(request(attack), high); o.Exceeded || o.Found() || o.Threshold != 50 || !o.Result.Scored {
		t.Errorf("threshold 50: %+v", o)
	}
	// A side rule's hit is found without the score.
	if o := l.Evaluate(request("/.git/config"), high); !o.Found() || len(o.Result.Rules) != 1 || o.Exceeded {
		t.Errorf("path rule: %+v", o)
	}
	// A normal request.
	if o := l.Evaluate(request("/products/shoes?page=2", "User-Agent", "Mozilla/5.0"), nil); o.Found() {
		t.Errorf("normal request found: %+v", o)
	}
	var none *ml.Layer
	if none.Evaluate(request(attack), nil) != nil {
		t.Error("a nil layer gave an outcome")
	}
	var nothing *ml.Outcome
	if nothing.Found() || nothing.Alerts() {
		t.Error("a nil outcome found something")
	}
}

func TestLayerExceptions(t *testing.T) {
	l, err := ml.NewLayer(models(t, false), &ml.Settings{Model: &ml.Ref{Name: "lorica", Version: "6"}, Mode: profile.MLAlert})
	if err != nil {
		t.Fatal(err)
	}
	shop := app(t, `{"ml": {"exceptions": [{"location": "query", "name": "q", "paths": ["/search"], "reason": "a search box"}]}}`)
	o := l.Evaluate(request(attack), shop)
	if o.Exceeded || len(o.Result.Skipped) != 1 || o.Result.Skipped[0] != (ml.Field{Location: "query", Name: "q"}) {
		t.Errorf("skipped on /search: %+v", o)
	}
	if o.Mode != profile.MLAlert {
		t.Errorf("the policy's mode alert gave %q", o.Mode)
	}
	if o := l.Evaluate(request("/find?q=1%27%20or%20%271%27%3D%271"), shop); !o.Exceeded {
		t.Errorf("not skipped on /find: %+v", o)
	}
}

func TestLayerTryAndBudget(t *testing.T) {
	dir := models(t, true)
	l, err := ml.NewLayer(dir, &ml.Settings{Model: &ml.Ref{Name: "lorica", Version: "6"}, Try: &ml.Ref{Name: "lorica", Version: "7"}, MaxChars: 1024})
	if err != nil {
		t.Fatal(err)
	}
	o := l.Evaluate(request(attack), app(t, `{"ml": {"threshold": 20}}`))
	if o.Try == nil || o.Try.Model != "lorica 7" || o.Try.Threshold != 3 || !o.Try.Exceeded || o.Try.Result.Score != o.Result.Score {
		t.Fatalf("try: %+v", o.Try)
	}
	if o.Exceeded {
		t.Error("the application's threshold 20 was not used for the main model")
	}
	long := "/p?a=" + strings.Repeat("x", 2000)
	if o := l.Evaluate(request(long), nil); o.Result.Partly == "" {
		t.Errorf("a request over max_chars was read whole: %+v", o.Result)
	}
}

func TestLayerRefused(t *testing.T) {
	dir := models(t, false)
	six := &ml.Ref{Name: "lorica", Version: "6"}
	for _, tc := range []struct {
		name string
		s    ml.Settings
		want string
	}{
		{"no model", ml.Settings{}, "model is missing"},
		{"mode", ml.Settings{Model: six, Mode: "block"}, `mode "block" is not one of off, monitor, alert`},
		{"small budget", ml.Settings{Model: six, MaxChars: 10}, "max_chars 10 is not 1024 to 16777216"},
		{"try itself", ml.Settings{Model: six, Try: &ml.Ref{Name: "lorica", Version: "6"}}, "try names the model itself"},
		{"bad name", ml.Settings{Model: &ml.Ref{Name: "../x", Version: "6"}}, `model name "../x"`},
		{"missing", ml.Settings{Model: &ml.Ref{Name: "lorica", Version: "9"}}, "model lorica 9 is not on this machine"},
		{"missing try", ml.Settings{Model: six, Try: &ml.Ref{Name: "lorica", Version: "9"}}, "try: model lorica 9 is not on this machine"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ml.NewLayer(dir, &tc.s)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %v, want one containing %q", err, tc.want)
			}
		})
	}
	// A folder named lorica-7 that holds lorica 6.
	if err := os.CopyFS(filepath.Join(dir, "lorica-7"), os.DirFS(filepath.Join(dir, "lorica-6"))); err != nil {
		t.Fatal(err)
	}
	if _, err := ml.NewLayer(dir, &ml.Settings{Model: &ml.Ref{Name: "lorica", Version: "7"}}); err == nil || !strings.Contains(err.Error(), "holds model lorica 6, not lorica 7") {
		t.Errorf("wrong package in the folder: %v", err)
	}
}
