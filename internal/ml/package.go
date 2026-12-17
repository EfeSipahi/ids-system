package ml

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/EfeSipahi/ids-system/internal/httpmodel"
)

// Manifest is a package's model.json (docs/ml/build-plan-ml-layer.md,
// section 6). Settings belong to the engine, which reads them strictly.
type Manifest struct {
	Name      string                     `json:"name"`
	Version   string                     `json:"version"`
	Engine    string                     `json:"engine"`
	Source    json.RawMessage            `json:"source,omitempty"`
	Files     map[string]string          `json:"files"`
	Settings  json.RawMessage            `json:"settings"`
	Threshold float64                    `json:"threshold"`
	Histogram Histogram                  `json:"histogram"`
	Rules     map[string]json.RawMessage `json:"rules,omitempty"`
	Data      string                     `json:"data,omitempty"`
	Licences  json.RawMessage            `json:"licences,omitempty"`
	Results   map[string]string          `json:"results,omitempty"`
}

// Histogram is the range of the scores that the counts records keep
// (ML4): bins Width wide from From to To, and one under and one over.
type Histogram struct {
	From  float64 `json:"from"`
	To    float64 `json:"to"`
	Width float64 `json:"width"`
}

// Bins is the number of bins between From and To.
func (h Histogram) Bins() int { return int(math.Round((h.To - h.From) / h.Width)) }

// A Package is a model package: its folder, manifest and loaded model.
type Package struct {
	Dir      string
	Manifest Manifest
	// SHA256 is that of model.json, which holds the SHA-256 of every other
	// file: it names this exact package.
	SHA256 string
	Model  Model

	vectors []Vector
}

// ID is the package's name and version, as records give it ("lorica 6").
func (p *Package) ID() string { return p.Manifest.Name + " " + p.Manifest.Version }

// A Vector is one line of vectors.jsonl.gz: Lorica's own answer for an
// input, which the IDS must give too.
type Vector struct {
	Kind string `json:"k"`
	Raw  json.RawMessage
}

// Vectors are the package's vectors of one kind.
func (p *Package) Vectors(kind string) []Vector { return OfKind(p.vectors, kind) }

var (
	namePattern    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	versionPattern = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._-]{0,31}$`)
	cache          sync.Map // folder and model.json's SHA-256 → *Package, checked once per process
)

// Dir is the folder of the package with this name and version in a models
// folder.
func Dir(models, name, version string) (string, error) {
	if !namePattern.MatchString(name) {
		return "", fmt.Errorf("model name %q is not a name such as lorica", name)
	}
	if !versionPattern.MatchString(version) {
		return "", fmt.Errorf("model version %q is not a version such as 6", version)
	}
	return filepath.Join(models, name+"-"+version), nil
}

// OpenRef opens the package of a name and version in a models folder.
func OpenRef(models, name, version string) (*Package, error) {
	dir, err := Dir(models, name, version)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(filepath.Join(dir, "model.json")); err != nil {
		return nil, fmt.Errorf("model %s %s is not on this machine: %s is missing; the machine file's models names the folder that holds <name>-<version>", name, version, filepath.Join(dir, "model.json"))
	}
	p, err := Open(dir)
	if err != nil {
		return nil, err
	}
	if p.Manifest.Name != name || p.Manifest.Version != version {
		return nil, fmt.Errorf("%s holds model %s, not %s %s", dir, p.ID(), name, version)
	}
	return p, nil
}

// Open loads a package and checks it: every file against its SHA-256 in
// model.json, the engine, the engine's settings and vectors, then the
// request vectors that every engine must reproduce. A package that fails
// any check is refused (docs/ml/development-plan-ml-layer.md, section 9).
// A package is checked once per process; opening it again gives the same
// one.
func Open(dir string) (*Package, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "model.json"))
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	id := hex.EncodeToString(sum[:])
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	key := abs + "\x00" + id
	if p, ok := cache.Load(key); ok {
		if err := checkFiles(dir, p.(*Package).Manifest.Files); err == nil {
			return p.(*Package), nil
		}
	}
	p := &Package{Dir: dir, SHA256: id}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p.Manifest); err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Join(dir, "model.json"), err)
	}
	if err := p.checkManifest(); err != nil {
		return nil, fmt.Errorf("model %s: %w", dir, err)
	}
	if err := checkFiles(dir, p.Manifest.Files); err != nil {
		return nil, fmt.Errorf("model %s: %w", p.ID(), err)
	}
	engine, ok := engines[p.Manifest.Engine]
	if !ok {
		return nil, fmt.Errorf("model %s needs the engine %s, which this IDS does not have (it has %s)", p.ID(), p.Manifest.Engine, strings.Join(EngineNames(), ", "))
	}
	if err := p.readVectors(); err != nil {
		return nil, fmt.Errorf("model %s: %w", p.ID(), err)
	}
	p.Model, err = engine.Load(p)
	if err != nil {
		return nil, fmt.Errorf("model %s: %w", p.ID(), err)
	}
	if err := p.checkRequestVectors(); err != nil {
		return nil, fmt.Errorf("model %s: %w", p.ID(), err)
	}
	p.vectors = nil // checked: no need to keep them
	cache.Store(key, p)
	return p, nil
}

func (p *Package) checkManifest() error {
	m := p.Manifest
	switch {
	case !namePattern.MatchString(m.Name):
		return fmt.Errorf("name %q is not a name such as lorica", m.Name)
	case !versionPattern.MatchString(m.Version):
		return fmt.Errorf("version %q is not a version such as 6", m.Version)
	case m.Engine == "":
		return errors.New("model.json names no engine")
	case math.IsNaN(m.Threshold) || math.IsInf(m.Threshold, 0):
		return errors.New("the threshold is not a number")
	case !(m.Histogram.Width > 0) || !(m.Histogram.To > m.Histogram.From) || m.Histogram.Bins() < 1 || m.Histogram.Bins() > 400:
		return errors.New("the histogram needs from < to and a width giving 1 to 400 bins")
	case len(m.Settings) == 0:
		return errors.New("model.json has no settings")
	}
	if _, ok := m.Files["vectors.jsonl.gz"]; !ok {
		return errors.New("model.json lists no vectors.jsonl.gz: a package without test vectors is refused")
	}
	return nil
}

// checkFiles compares every listed file with its SHA-256, and refuses a
// path that leaves the package's folder.
func checkFiles(dir string, files map[string]string) error {
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, name := range names {
		want, ok := strings.CutPrefix(files[name], "sha256:")
		if !ok || len(want) != 64 {
			return fmt.Errorf("file %s: %q is not sha256:<64 hex digits>", name, files[name])
		}
		if name == "model.json" || name != filepath.Base(name) || name == "." || name == ".." {
			return fmt.Errorf("file %q: only files of the package's own folder are listed", name)
		}
		f, err := os.Open(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		h := sha256.New()
		_, err = io.Copy(h, f)
		f.Close()
		if err != nil {
			return err
		}
		if got := hex.EncodeToString(h.Sum(nil)); got != want {
			return fmt.Errorf("file %s has SHA-256 %s; model.json gives %s", name, got, want)
		}
	}
	return nil
}

func (p *Package) readVectors() error {
	vs, err := ReadVectors(p.Dir)
	if err != nil {
		return err
	}
	p.vectors = vs
	if len(p.Vectors("request")) == 0 {
		return errors.New("vectors.jsonl.gz has no request vectors")
	}
	return nil
}

// ReadVectors reads the vectors of the package in a folder.
func ReadVectors(dir string) ([]Vector, error) {
	f, err := os.Open(filepath.Join(dir, "vectors.jsonl.gz"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("vectors.jsonl.gz: %w", err)
	}
	var vs []Vector
	sc := bufio.NewScanner(gz)
	sc.Buffer(nil, 16<<20)
	for sc.Scan() {
		var v Vector
		if err := json.Unmarshal(sc.Bytes(), &v); err != nil {
			return nil, fmt.Errorf("vectors.jsonl.gz: %w", err)
		}
		v.Raw = slices.Clone(sc.Bytes())
		vs = append(vs, v)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("vectors.jsonl.gz: %w", err)
	}
	return vs, nil
}

// OfKind are the vectors of one kind.
func OfKind(vs []Vector, kind string) []Vector {
	var out []Vector
	for _, v := range vs {
		if v.Kind == kind {
			out = append(out, v)
		}
	}
	return out
}

// RequestVector is a whole request with Lorica's answer for it.
type RequestVector struct {
	ID      string      `json:"id"`
	Method  string      `json:"method"`
	Target  string      `json:"target"`
	Headers [][2]string `json:"headers"`
	Body    string      `json:"body"`
	Score   *float64    `json:"score"`
	Top     *struct {
		Loc  string  `json:"loc"`
		Name *string `json:"name"`
		B64  bool    `json:"b64"`
	} `json:"top"`
	Path  *string `json:"path"`
	Deser *struct {
		Loc      string  `json:"loc"`
		Name     *string `json:"name"`
		Format   string  `json:"format"`
		Check    string  `json:"check"`
		Decoding string  `json:"decoding"`
	} `json:"deser"`
}

// Received is the vector's request as the IDS receives it.
func (v *RequestVector) Received() (*httpmodel.Received, error) {
	dec := func(s string) (string, error) {
		b, err := base64.StdEncoding.DecodeString(s)
		return string(b), err
	}
	rec := &httpmodel.Received{Method: v.Method, Version: "HTTP/1.1"}
	var err error
	if rec.Target, err = dec(v.Target); err != nil {
		return nil, err
	}
	body, err := dec(v.Body)
	if err != nil {
		return nil, err
	}
	rec.Body = []byte(body)
	rec.BodyLength = int64(len(body))
	for _, h := range v.Headers {
		n, err := dec(h[0])
		if err != nil {
			return nil, err
		}
		val, err := dec(h[1])
		if err != nil {
			return nil, err
		}
		rec.Headers = append(rec.Headers, httpmodel.Header{Name: n, Value: val})
	}
	return rec, nil
}

// ScoreTolerance is how far a score may be from Lorica's.
const ScoreTolerance = 1e-6

// Compare gives the first difference between a model's result and the
// vector's answer, or "".
func (v *RequestVector) Compare(r Result) string {
	name := func(s *string) string {
		if s == nil {
			return ""
		}
		return *s
	}
	switch {
	case v.Score == nil && r.Scored:
		return fmt.Sprintf("scored %.6f; Lorica scores no field", r.Score)
	case v.Score != nil && !r.Scored:
		return fmt.Sprintf("no field scored; Lorica gives %.6f", *v.Score)
	case v.Score != nil && math.Abs(*v.Score-r.Score) > ScoreTolerance:
		return fmt.Sprintf("score %.9f; Lorica gives %.9f", r.Score, *v.Score)
	case v.Top != nil && (v.Top.Loc != r.Field.Location || name(v.Top.Name) != r.Field.Name || v.Top.B64 != r.Field.Base64):
		return fmt.Sprintf("top field %s %q (base64 %v); Lorica's is %s %q (base64 %v)", r.Field.Location, r.Field.Name, r.Field.Base64, v.Top.Loc, name(v.Top.Name), v.Top.B64)
	}
	var path, deser *RuleHit
	for i := range r.Rules {
		switch r.Rules[i].Rule {
		case RulePath:
			path = &r.Rules[i]
		case RuleDeser:
			deser = &r.Rules[i]
		}
	}
	switch {
	case (v.Path == nil) != (path == nil) || v.Path != nil && *v.Path != path.Name:
		return fmt.Sprintf("path rule %v; Lorica's %v", hitName(path), name(v.Path))
	case (v.Deser == nil) != (deser == nil):
		return fmt.Sprintf("deserialization rule %v; Lorica's %v", deser != nil, v.Deser != nil)
	case v.Deser != nil && (v.Deser.Loc != deser.Field.Location || name(v.Deser.Name) != deser.Field.Name ||
		v.Deser.Format != deser.Format || v.Deser.Check != deser.Check || v.Deser.Decoding != deser.Decoding):
		return fmt.Sprintf("deserialization hit %+v %+v; Lorica's %+v", *deser, *deser.Field, *v.Deser)
	}
	return ""
}

func hitName(h *RuleHit) string {
	if h == nil {
		return "none"
	}
	return h.Name
}

// checkRequestVectors scores every request vector, on all CPUs, and gives
// the first difference.
func (p *Package) checkRequestVectors() error {
	vs := p.Vectors("request")
	errs := make([]string, len(vs))
	var wg sync.WaitGroup
	work := make(chan int)
	for range max(1, runtime.GOMAXPROCS(0)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range work {
				var v RequestVector
				if err := json.Unmarshal(vs[i].Raw, &v); err != nil {
					errs[i] = err.Error()
					continue
				}
				rec, err := v.Received()
				if err != nil {
					errs[i] = err.Error()
					continue
				}
				if d := v.Compare(p.Model.Score(rec, Options{})); d != "" {
					errs[i] = fmt.Sprintf("request vector %s: %s", v.ID, d)
				}
			}
		}()
	}
	for i := range vs {
		work <- i
	}
	close(work)
	wg.Wait()
	n := 0
	first := ""
	for _, e := range errs {
		if e != "" {
			if n == 0 {
				first = e
			}
			n++
		}
	}
	if n > 0 {
		return fmt.Errorf("the engine does not give Lorica's answers for %d of %d request vectors; the first: %s", n, len(vs), first)
	}
	return nil
}

// Listed is a package found in a models folder: its manifest as read, not
// checked, or why it could not be read.
type Listed struct {
	Ref      Ref
	Manifest Manifest
	Error    string
}

// List names the packages of a models folder: each folder NAME-VERSION
// with a model.json, sorted by name and then version. It reads only the
// manifests; Open checks a package. A folder that is missing gives none.
func List(models string) []Listed {
	dirs, err := os.ReadDir(models)
	if err != nil {
		return nil
	}
	var out []Listed
	for _, d := range dirs {
		if !d.IsDir() && d.Type()&os.ModeSymlink == 0 {
			continue
		}
		dir := filepath.Join(models, d.Name())
		raw, err := os.ReadFile(filepath.Join(dir, "model.json"))
		if err != nil {
			continue
		}
		l := Listed{}
		if err := json.Unmarshal(raw, &l.Manifest); err != nil {
			l.Error = "model.json can't be read: " + err.Error()
		}
		l.Ref = Ref{Name: l.Manifest.Name, Version: l.Manifest.Version}
		if l.Error == "" && d.Name() != l.Manifest.Name+"-"+l.Manifest.Version {
			l.Error = fmt.Sprintf("the folder %s holds model %s %s", d.Name(), l.Manifest.Name, l.Manifest.Version)
		}
		out = append(out, l)
	}
	slices.SortFunc(out, func(a, b Listed) int {
		if c := strings.Compare(a.Ref.Name, b.Ref.Name); c != 0 {
			return c
		}
		return strings.Compare(a.Ref.Version, b.Ref.Version)
	})
	return out
}
