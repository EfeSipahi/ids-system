package ml_test

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/EfeSipahi/ids-system/internal/httpmodel"
	"github.com/EfeSipahi/ids-system/internal/ml"
)

// headerCount is an engine of another shape than ngram-logreg: its score is
// the request's number of headers, from no single field. The contract must
// carry it as it carries Lorica's model.
type headerCount struct{}

func (headerCount) Name() string { return "test-header-count" }

func (headerCount) Load(p *ml.Package) (ml.Model, error) {
	var s struct {
		Scale float64 `json:"scale"`
	}
	dec := json.NewDecoder(bytes.NewReader(p.Manifest.Settings))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return nil, err
	}
	return countModel{s.Scale}, nil
}

type countModel struct{ scale float64 }

func (m countModel) Score(rec *httpmodel.Received, _ ml.Options) ml.Result {
	return ml.Result{Scored: true, Score: m.scale * float64(len(rec.Headers))}
}

func init() { ml.Register(headerCount{}) }

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

type testRequest struct {
	headers int
	score   float64
}

// writePackage writes a package of the test engine into a new folder.
func writePackage(t *testing.T, name, version string, edit func(m map[string]any), reqs ...testRequest) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), name+"-"+version)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	enc := json.NewEncoder(gz)
	for i, r := range reqs {
		var hs [][2]string
		for k := range r.headers {
			hs = append(hs, [2]string{b64("X-H" + string(rune('a'+k))), b64("v")})
		}
		v := map[string]any{"k": "request", "id": "r" + string(rune('0'+i)), "method": "GET", "target": b64("/"),
			"headers": hs, "body": "", "score": r.score, "top": nil, "path": nil, "deser": nil}
		if err := enc.Encode(v); err != nil {
			t.Fatal(err)
		}
	}
	gz.Close()
	if err := os.WriteFile(filepath.Join(dir, "vectors.jsonl.gz"), buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(buf.Bytes())
	m := map[string]any{
		"name": name, "version": version, "engine": "test-header-count",
		"files":     map[string]any{"vectors.jsonl.gz": "sha256:" + hex.EncodeToString(sum[:])},
		"settings":  map[string]any{"scale": 0.5},
		"threshold": 1.0,
		"histogram": map[string]any{"from": 0, "to": 10, "width": 0.5},
	}
	if edit != nil {
		edit(m)
	}
	out, _ := json.Marshal(m)
	if err := os.WriteFile(filepath.Join(dir, "model.json"), out, 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestFakeEngineThroughTheContract(t *testing.T) {
	dir := writePackage(t, "count", "1", nil, testRequest{0, 0}, testRequest{3, 1.5}, testRequest{4, 2})
	p, err := ml.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if p.ID() != "count 1" || p.Manifest.Histogram.Bins() != 20 {
		t.Fatalf("ID %q, %d bins", p.ID(), p.Manifest.Histogram.Bins())
	}
	r := p.Model.Score(&httpmodel.Received{Headers: make([]httpmodel.Header, 6)}, ml.Options{})
	if !r.Scored || r.Score != 3 || r.Field != (ml.Field{}) {
		t.Fatalf("result %+v", r)
	}
	if g, e := r.Explain(); g != nil || e != "" {
		t.Fatalf("an engine without an explanation gave %v %q", g, e)
	}
	again, err := ml.Open(dir)
	if err != nil || again != p {
		t.Fatalf("a second open gave another package (%v)", err)
	}
	if _, err := ml.OpenRef(filepath.Dir(dir), "count", "1"); err != nil {
		t.Fatal(err)
	}
}

func TestRefused(t *testing.T) {
	ok := []testRequest{{2, 1}}
	cases := []struct {
		name string
		dir  func(t *testing.T) string
		want string
	}{
		{"wrong SHA-256", func(t *testing.T) string {
			return writePackage(t, "count", "1", func(m map[string]any) {
				m["files"] = map[string]any{"vectors.jsonl.gz": "sha256:" + strings.Repeat("0", 64)}
			}, ok...)
		}, "model.json gives"},
		{"unknown engine", func(t *testing.T) string {
			return writePackage(t, "count", "1", func(m map[string]any) { m["engine"] = "cnn" }, ok...)
		}, "needs the engine cnn"},
		{"unknown field in model.json", func(t *testing.T) string {
			return writePackage(t, "count", "1", func(m map[string]any) { m["temperature"] = 1 }, ok...)
		}, `unknown field "temperature"`},
		{"unknown setting", func(t *testing.T) string {
			return writePackage(t, "count", "1", func(m map[string]any) { m["settings"] = map[string]any{"scale": 1, "x": 2} }, ok...)
		}, `unknown field "x"`},
		{"failing vector", func(t *testing.T) string {
			return writePackage(t, "count", "1", nil, testRequest{2, 1}, testRequest{2, 1.25})
		}, "for 1 of 2 request vectors; the first: request vector r1: score 1.000000000; Lorica gives 1.250000000"},
		{"file outside the folder", func(t *testing.T) string {
			return writePackage(t, "count", "1", func(m map[string]any) {
				m["files"].(map[string]any)["../weights.f32"] = "sha256:" + strings.Repeat("0", 64)
			}, ok...)
		}, "only files of the package's own folder"},
		{"no vectors", func(t *testing.T) string {
			return writePackage(t, "count", "1", func(m map[string]any) { m["files"] = map[string]any{} }, ok...)
		}, "a package without test vectors is refused"},
		{"no request vectors", func(t *testing.T) string {
			return writePackage(t, "count", "1", nil)
		}, "has no request vectors"},
		{"bad histogram", func(t *testing.T) string {
			return writePackage(t, "count", "1", func(m map[string]any) { m["histogram"] = map[string]any{"from": 1, "to": 0, "width": 1} }, ok...)
		}, "histogram"},
		{"bad name", func(t *testing.T) string {
			return writePackage(t, "count", "1", func(m map[string]any) { m["name"] = "../x" }, ok...)
		}, "is not a name"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := ml.Open(c.dir(t))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %v; want one with %q", err, c.want)
			}
		})
	}
}

func TestOpenRef(t *testing.T) {
	dir := writePackage(t, "count", "1", nil, testRequest{1, 0.5})
	models := filepath.Dir(dir)
	if _, err := ml.OpenRef(models, "count", "2"); err == nil || !strings.Contains(err.Error(), "is not on this machine") {
		t.Fatalf("a missing version: %v", err)
	}
	if _, err := ml.OpenRef(models, "Count/..", "1"); err == nil || !strings.Contains(err.Error(), "is not a name") {
		t.Fatalf("a bad name: %v", err)
	}
	if err := os.Rename(dir, filepath.Join(models, "other-1")); err != nil {
		t.Fatal(err)
	}
	if _, err := ml.OpenRef(models, "other", "1"); err == nil || !strings.Contains(err.Error(), "holds model count 1") {
		t.Fatalf("a folder holding another model: %v", err)
	}
}

// List reads the manifests of a models folder, sorted, and says which
// folder holds another model; folders without model.json are not listed.
func TestList(t *testing.T) {
	dir := writePackage(t, "count", "2", nil, testRequest{1, 0.5})
	models := filepath.Dir(dir)
	if err := os.Rename(writePackage(t, "count", "10", nil, testRequest{1, 0.5}), filepath.Join(models, "count-10")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(models, "empty-1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(dir, filepath.Join(models, "other-1")); err != nil {
		t.Fatal(err)
	}
	got := ml.List(models)
	if len(got) != 2 || got[0].Ref.String() != "count 10" || got[0].Error != "" || got[1].Ref.String() != "count 2" || !strings.Contains(got[1].Error, "the folder other-1 holds model count 2") {
		t.Errorf("list %+v", got)
	}
	if got[0].Manifest.Engine != "test-header-count" {
		t.Errorf("manifest %+v", got[0].Manifest)
	}
	if ml.List(filepath.Join(models, "missing")) != nil {
		t.Error("a missing folder lists packages")
	}
}

func TestGramJSON(t *testing.T) {
	b, err := json.Marshal([]ml.Gram{{Text: "<scr", Share: 0.123456}, {Text: `"'`, Share: 2}})
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != `[["\u003cscr",0.123],["\"'",2]]` {
		t.Fatalf("%s", b)
	}
	var back []ml.Gram
	if err := json.Unmarshal(b, &back); err != nil || back[0].Text != "<scr" || back[1].Share != 2 {
		t.Fatalf("%v %v", back, err)
	}
}
