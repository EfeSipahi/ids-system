// Command ml-check compares the IDS's ML layer with Lorica on Lorica's whole
// data: stage 5 of docs/ml/build-plan-ml-layer.md, the test of section 13,
// item 3 of docs/ml/development-plan-ml-layer.md.
//
//  1. Validation: the 30,000 field lists of training-set-v6 against
//     baseline-v6/val-scores (score, top location, top value, path rule).
//  2. The injected test: its field lists scored, and the rates of
//     baseline-v6/eval/manifest.json computed again (false alarms,
//     detection, swap false alarms, the path rule's).
//  3. The six test sets: each whole request split by the IDS and compared
//     with Lorica's split (fields files), then its score, top location and
//     path rule with eval/scores-<set>.
//
// With -deser, the deserialization rule's answers from
// tools/ml-export/rules_dump.py are compared too.
//
// Pass: every score within 1e-6, the same top field, the same rule hits, no
// request on the other side of the threshold. A request whose parts decode
// differently alone than with the whole request's encoding (build plan,
// section 3, item 10) is counted apart: the IDS reads each part as it comes.
//
//	go run ./tools/ml-check -lorica ../ids-model -package models/lorica-6 -deser <scratch>/deser.jsonl.gz
package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/EfeSipahi/ids-system/internal/httpmodel"
	"github.com/EfeSipahi/ids-system/internal/ml"
	"github.com/EfeSipahi/ids-system/internal/ml/lorica"
	"github.com/EfeSipahi/ids-system/internal/ml/ngramlr"
	"github.com/EfeSipahi/ids-system/internal/ml/pytext"
)

var sets = []string{"csic-2010", "srbh-2020", "ecml-pkdd-2007", "modsec-logs", "modsec-wp", "atrdf"}

// noField is Lorica's score of a request with no scored field.
const noField = -1e9

var (
	model     *ngramlr.Model
	threshold float64
	deser     map[[2]string][]*string // (source, id) → Lorica's alarm
	deserN    map[string]int          // requests per source in the dump
	show      = 5
)

func main() {
	loricaDir := flag.String("lorica", "../ids-model", "Lorica's repository")
	pkg := flag.String("package", "models/lorica-6", "the model package")
	deserFile := flag.String("deser", "", "the output of tools/ml-export/rules_dump.py (optional)")
	parts := flag.String("parts", "val,test,sets", "what to compare: val, test, sets")
	only := flag.String("sets", strings.Join(sets, ","), "the test sets to compare")
	workers := flag.Int("workers", runtime.NumCPU(), "goroutines that score")
	flag.IntVar(&show, "show", 5, "differences shown of each kind")
	flag.Parse()

	p, err := ml.Open(*pkg)
	if err != nil {
		fail(err)
	}
	m, ok := p.Model.(*ngramlr.Model)
	if !ok {
		fail(fmt.Errorf("%s is not an ngram-logreg package", p.ID()))
	}
	model, threshold = m, p.Manifest.Threshold
	if *deserFile != "" {
		if err := readDeser(*deserFile); err != nil {
			fail(err)
		}
	}
	modelDir := filepath.Join(*loricaDir, "data/processed/model")
	failed := false
	start := time.Now()
	for _, part := range strings.Split(*parts, ",") {
		var t *tally
		var err error
		switch part {
		case "val":
			t, err = checkValidation(modelDir, *workers)
		case "test":
			t, err = checkInjected(modelDir, *workers)
		case "sets":
			for _, s := range strings.Split(*only, ",") {
				t, err = checkSet(*loricaDir, modelDir, s, *workers)
				if err != nil {
					fail(err)
				}
				failed = t.print() || failed
			}
			continue
		default:
			fail(fmt.Errorf("unknown part %q", part))
		}
		if err != nil {
			fail(err)
		}
		failed = t.print() || failed
	}
	fmt.Printf("\n%s in %s\n", map[bool]string{false: "PASS", true: "FAIL"}[failed], time.Since(start).Round(time.Second))
	if failed {
		os.Exit(1)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "ml-check:", err)
	os.Exit(2)
}

// --- counting ---------------------------------------------------------------------------------

// A tally counts the requests of one part and its differences by kind.
// Kinds that start with "apart:" are requests decoded apart by design and
// do not fail the check.
type tally struct {
	name   string
	n      int
	equal  int
	apart  int
	counts map[string]int
	diffs  map[string][]diff
	notes  []string
}

type diff struct {
	idx  int
	text string
}

type outcome struct {
	idx   int
	apart bool
	diffs [][2]string // kind, text
}

func newTally(name string) *tally {
	return &tally{name: name, counts: map[string]int{}, diffs: map[string][]diff{}}
}

func (t *tally) add(o outcome) {
	t.n++
	if o.apart {
		t.apart++
	}
	if len(o.diffs) == 0 {
		t.equal++
	}
	for _, d := range o.diffs {
		kind := d[0]
		if o.apart {
			kind = "apart: " + kind
		}
		t.counts[kind]++
		if len(t.diffs[kind]) < 1000 {
			t.diffs[kind] = append(t.diffs[kind], diff{o.idx, d[1]})
		}
	}
}

// print writes the tally and reports whether it failed.
func (t *tally) print() bool {
	fmt.Printf("\n%s: %s requests, %s equal in every check", t.name, num(t.n), num(t.equal))
	if t.apart > 0 {
		fmt.Printf("; %s decoded apart by design", num(t.apart))
	}
	fmt.Println()
	kinds := make([]string, 0, len(t.counts))
	failed := false
	for k := range t.counts {
		kinds = append(kinds, k)
		if !strings.HasPrefix(k, "apart: ") {
			failed = true
		}
	}
	slices.Sort(kinds)
	for _, k := range kinds {
		fmt.Printf("  %s: %s of %s\n", k, num(t.counts[k]), num(t.n))
		ds := t.diffs[k]
		slices.SortFunc(ds, func(a, b diff) int { return a.idx - b.idx })
		for _, d := range ds[:min(show, len(ds))] {
			fmt.Printf("    %s\n", d.text)
		}
	}
	for _, n := range t.notes {
		fmt.Printf("  %s\n", n)
	}
	return failed
}

func num(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// run scores jobs on workers and adds their outcomes to a tally in order of
// arrival.
func run[J any](t *tally, workers int, produce func(chan<- J) error, work func(J) outcome) error {
	jobs := make(chan J, 256)
	outs := make(chan outcome, 256)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				outs <- work(j)
			}
		}()
	}
	done := make(chan struct{})
	go func() {
		for o := range outs {
			t.add(o)
		}
		close(done)
	}()
	err := produce(jobs)
	close(jobs)
	wg.Wait()
	close(outs)
	<-done
	return err
}

// --- reading ----------------------------------------------------------------------------------

type lines struct {
	f    *os.File
	r    *bufio.Reader
	next []byte
	err  error
}

func openLines(path string) (*lines, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	gz, err := gzip.NewReader(f)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	l := &lines{f: f, r: bufio.NewReaderSize(gz, 1<<20)}
	l.advance()
	return l, nil
}

func (l *lines) advance() {
	if l.err != nil {
		l.next = nil
		return
	}
	b, err := l.r.ReadBytes('\n')
	if err != nil && (err != io.EOF || len(b) == 0) {
		l.err, l.next = err, nil
		return
	}
	l.next = bytes.TrimRight(b, "\n")
}

// take gives the current line and moves on; nil at the end.
func (l *lines) take() []byte {
	b := l.next
	l.advance()
	return b
}

func (l *lines) close() error {
	l.f.Close()
	if l.err != nil && l.err != io.EOF {
		return l.err
	}
	return nil
}

var sidPrefix = []byte(`"sample_id":"`)

// sampleID reads the sample_id of a line without decoding it all.
func sampleID(line []byte) string {
	i := bytes.Index(line, sidPrefix)
	if i < 0 {
		return ""
	}
	rest := line[i+len(sidPrefix):]
	j := bytes.IndexByte(rest, '"')
	if j < 0 || bytes.IndexByte(rest[:j], '\\') >= 0 {
		var v struct {
			SampleID string `json:"sample_id"`
		}
		json.Unmarshal(line, &v)
		return v.SampleID
	}
	return string(rest[:j])
}

func readDeser(path string) error {
	l, err := openLines(path)
	if err != nil {
		return err
	}
	deser, deserN = map[[2]string][]*string{}, map[string]int{}
	for b := l.take(); b != nil; b = l.take() {
		var v struct {
			Src      string    `json:"src"`
			ID       string    `json:"id"`
			Deser    []*string `json:"deser"`
			Requests *int      `json:"requests"`
		}
		if err := json.Unmarshal(b, &v); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if v.Requests != nil {
			deserN[v.Src] = *v.Requests
			continue
		}
		deser[[2]string{v.Src, v.ID}] = v.Deser
	}
	return l.close()
}

// --- comparing --------------------------------------------------------------------------------

func str(s *string) string {
	if s == nil {
		return "null"
	}
	return strconv.Quote(*s)
}

func cut(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

func firstRunes(s string, n int) string {
	i := 0
	for k := 0; k < n && i < len(s); k++ {
		_, size := utf8.DecodeRuneInString(s[i:])
		i += size
	}
	return s[:i]
}

func hit(r ml.Result, rule string) *ml.RuleHit {
	for i := range r.Rules {
		if r.Rules[i].Rule == rule {
			return &r.Rules[i]
		}
	}
	return nil
}

// compareScore adds the differences of score and threshold side.
func compareScore(o *outcome, id string, r ml.Result, want float64) {
	if want == noField {
		if r.Scored {
			o.diffs = append(o.diffs, [2]string{"score", fmt.Sprintf("%s: scored %.9f; Lorica scores no field", id, r.Score)})
		}
		return
	}
	if !r.Scored {
		o.diffs = append(o.diffs, [2]string{"score", fmt.Sprintf("%s: no field scored; Lorica %.9f", id, want)})
		return
	}
	if math.Abs(r.Score-want) > ml.ScoreTolerance {
		o.diffs = append(o.diffs, [2]string{"score", fmt.Sprintf("%s: %.9f; Lorica %.9f", id, r.Score, want)})
	}
	if (r.Score > threshold) != (want > threshold) {
		o.diffs = append(o.diffs, [2]string{"other side of the threshold", fmt.Sprintf("%s: %.9f; Lorica %.9f", id, r.Score, want)})
	}
}

// compareDeser adds a difference of the deserialization rule.
func compareDeser(o *outcome, src, id string, r ml.Result) {
	if deser == nil {
		return
	}
	want, alarm := deser[[2]string{src, id}]
	got := hit(r, ml.RuleDeser)
	switch {
	case !alarm && got == nil:
		return
	case alarm && got != nil:
		w := []string{"", "", "", "", ""}
		for i, s := range want {
			if s != nil {
				w[i] = *s
			}
		}
		if w[0] == got.Field.Location && w[1] == got.Field.Name && w[2] == got.Format && w[3] == got.Check && w[4] == got.Decoding {
			return
		}
	}
	text := fmt.Sprintf("%s: IDS %v; Lorica %v", id, deserText(got), deserWant(want))
	o.diffs = append(o.diffs, [2]string{"deserialization rule", text})
}

func deserText(h *ml.RuleHit) string {
	if h == nil {
		return "none"
	}
	return fmt.Sprintf("[%s %q %s %q %s]", h.Field.Location, h.Field.Name, h.Format, h.Check, h.Decoding)
}

func deserWant(w []*string) string {
	if w == nil {
		return "none"
	}
	parts := make([]string, len(w))
	for i, s := range w {
		parts[i] = str(s)
	}
	return "[" + strings.Join(parts, " ") + "]"
}

// fieldList reads Lorica's field lists: [location, name|null, value(, label)].
func fieldList(raw [][]json.RawMessage) ([]lorica.Field, error) {
	out := make([]lorica.Field, 0, len(raw))
	for _, f := range raw {
		if len(f) < 3 {
			return nil, fmt.Errorf("a field of %d items", len(f))
		}
		var loc, value string
		var name *string
		if err := json.Unmarshal(f[0], &loc); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(f[1], &name); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(f[2], &value); err != nil {
			return nil, err
		}
		fd := lorica.Field{Location: loc, Value: value}
		if name != nil {
			fd.Name, fd.Named = *name, true
		}
		out = append(out, fd)
	}
	return out, nil
}

// --- 1. validation ----------------------------------------------------------------------------

type valJob struct {
	idx         int
	req, scores []byte
}

func checkValidation(modelDir string, workers int) (*tally, error) {
	t := newTally("validation (training-set-v6 val-requests against baseline-v6 val-scores)")
	reqs, err := openLines(filepath.Join(modelDir, "training-set-v6/val-requests.jsonl.gz"))
	if err != nil {
		return nil, err
	}
	scores, err := openLines(filepath.Join(modelDir, "baseline-v6/val-scores.jsonl.gz"))
	if err != nil {
		return nil, err
	}
	err = run(t, workers, func(jobs chan<- valJob) error {
		for i := 0; ; i++ {
			a, b := reqs.take(), scores.take()
			if a == nil || b == nil {
				if (a == nil) != (b == nil) {
					return fmt.Errorf("val-requests and val-scores differ in length")
				}
				return nil
			}
			jobs <- valJob{i, a, b}
		}
	}, func(j valJob) outcome {
		o := outcome{idx: j.idx}
		var r struct {
			ID     string              `json:"request_id"`
			Fields [][]json.RawMessage `json:"fields"`
		}
		var s struct {
			ID       string  `json:"request_id"`
			Score    float64 `json:"score_C"`
			TopLoc   *string `json:"top_location_C"`
			TopValue *string `json:"top_value_C"`
			PathRule bool    `json:"path_rule"`
		}
		if err := json.Unmarshal(j.req, &r); err != nil {
			o.diffs = append(o.diffs, [2]string{"unreadable", err.Error()})
			return o
		}
		if err := json.Unmarshal(j.scores, &s); err != nil || s.ID != r.ID {
			o.diffs = append(o.diffs, [2]string{"unreadable", fmt.Sprintf("line %d: %v (ids %s, %s)", j.idx, err, r.ID, s.ID)})
			return o
		}
		fields, err := fieldList(r.Fields)
		if err != nil {
			o.diffs = append(o.diffs, [2]string{"unreadable", err.Error()})
			return o
		}
		res, top := model.ScoreFieldsTop(fields, ml.Options{})
		compareScore(&o, r.ID, res, s.Score)
		if res.Scored && s.TopLoc != nil && res.Field.Location != *s.TopLoc {
			o.diffs = append(o.diffs, [2]string{"top location", fmt.Sprintf("%s: %s; Lorica %s", r.ID, res.Field.Location, *s.TopLoc)})
		}
		if res.Scored && s.TopValue != nil && firstRunes(top, 200) != *s.TopValue {
			o.diffs = append(o.diffs, [2]string{"top value", fmt.Sprintf("%s: %+q; Lorica %+q", r.ID, cut(top, 120), cut(*s.TopValue, 120))})
		}
		if (hit(res, ml.RulePath) != nil) != s.PathRule {
			o.diffs = append(o.diffs, [2]string{"path rule", fmt.Sprintf("%s: IDS %v; Lorica %v", r.ID, hit(res, ml.RulePath) != nil, s.PathRule)})
		}
		compareDeser(&o, "val", r.ID, res)
		return o
	})
	if err == nil {
		err = errorsJoin(reqs.close(), scores.close())
	}
	if deserN != nil && deserN["val"] != t.n {
		t.notes = append(t.notes, fmt.Sprintf("note: the deserialization dump has %d validation requests, not %d", deserN["val"], t.n))
	}
	return t, err
}

func errorsJoin(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}

// --- 2. the injected test ---------------------------------------------------------------------

type testOutcome struct {
	kind      string
	over      bool
	pathRule  bool
	attackKey string
}

func checkInjected(modelDir string, workers int) (*tally, error) {
	t := newTally("injected test (training-set-v6 test-requests against baseline-v6/eval/manifest.json)")
	reqs, err := openLines(filepath.Join(modelDir, "training-set-v6/test-requests.jsonl.gz"))
	if err != nil {
		return nil, err
	}
	var mu sync.Mutex
	over, total, rule := map[string]int{}, map[string]int{}, map[string]int{}
	err = run(t, workers, func(jobs chan<- valJob) error {
		for i := 0; ; i++ {
			a := reqs.take()
			if a == nil {
				return nil
			}
			jobs <- valJob{idx: i, req: a}
		}
	}, func(j valJob) outcome {
		o := outcome{idx: j.idx}
		var r struct {
			ID     string              `json:"request_id"`
			Kind   string              `json:"kind"`
			Fields [][]json.RawMessage `json:"fields"`
		}
		if err := json.Unmarshal(j.req, &r); err != nil {
			o.diffs = append(o.diffs, [2]string{"unreadable", err.Error()})
			return o
		}
		fields, err := fieldList(r.Fields)
		if err != nil {
			o.diffs = append(o.diffs, [2]string{"unreadable", err.Error()})
			return o
		}
		res := model.ScoreFields(fields, ml.Options{})
		mu.Lock()
		total[r.Kind]++
		if res.Scored && res.Score > threshold {
			over[r.Kind]++
		}
		if hit(res, ml.RulePath) != nil {
			rule[r.Kind]++
		}
		mu.Unlock()
		compareDeser(&o, "test", r.ID, res)
		return o
	})
	if err != nil {
		return t, err
	}
	if err := reqs.close(); err != nil {
		return t, err
	}
	raw, err := os.ReadFile(filepath.Join(modelDir, "baseline-v6/eval/manifest.json"))
	if err != nil {
		return t, err
	}
	var man struct {
		Results struct {
			Injected map[string]map[string]any `json:"injected-test"`
			PathRule map[string]float64        `json:"injected-test-path-rule"`
		} `json:"results"`
	}
	if err := json.Unmarshal(raw, &man); err != nil {
		return t, err
	}
	rate := func(n, d int) float64 {
		v, _ := strconv.ParseFloat(strconv.FormatFloat(float64(n)/float64(d), 'f', 4, 64), 64)
		return v
	}
	c := man.Results.Injected["C"]
	checks := []struct {
		name string
		got  float64
		want any
	}{
		{"false alarms", rate(over["normal"], total["normal"]), c["false_alarms"]},
		{"detection", rate(over["attack"], total["attack"]), c["detection"]},
		{"swap false alarms", rate(over["swap"], total["swap"]), c["swap_false_alarms"]},
		{"path rule false alarms", rate(rule["normal"], total["normal"]), man.Results.PathRule["false_alarms"]},
		{"path rule swap false alarms", rate(rule["swap"], total["swap"]), man.Results.PathRule["swap_false_alarms"]},
		{"path rule detection", rate(rule["attack"], total["attack"]), man.Results.PathRule["detection"]},
	}
	for _, ch := range checks {
		want, _ := ch.want.(float64)
		line := fmt.Sprintf("%s: IDS %.4f, Lorica %.4f", ch.name, ch.got, want)
		if ch.got != want {
			t.counts["rate"]++
			t.diffs["rate"] = append(t.diffs["rate"], diff{len(t.diffs["rate"]), line})
			continue
		}
		t.notes = append(t.notes, "equal "+line)
	}
	t.notes = append(t.notes, fmt.Sprintf("requests: %d normal, %d attack, %d swap", total["normal"], total["attack"], total["swap"]))
	return t, nil
}

// --- 3. the test sets -------------------------------------------------------------------------

type setJob struct {
	idx    int
	req    []byte
	fields [][]byte
	score  []byte
}

type loricaRequest struct {
	SampleID string      `json:"sample_id"`
	Method   string      `json:"method"`
	Target   string      `json:"request_target"`
	Headers  [][2]string `json:"headers"`
	Body     string      `json:"body"`
	Meta     struct {
		Encoding string `json:"encoding"`
	} `json:"meta"`
}

var surrogate = regexp.MustCompile(`\\u[dD][89a-fA-F][0-9a-fA-F]{2}`)

func checkSet(loricaDir, modelDir, set string, workers int) (*tally, error) {
	t := newTally("test set " + set + " (whole requests against Lorica's fields and eval/scores-" + set + ")")
	common := filepath.Join(loricaDir, "data/processed/common")
	reqs, err := openLines(filepath.Join(common, set+"-v1/requests.jsonl.gz"))
	if err != nil {
		return nil, err
	}
	fields, err := openLines(filepath.Join(common, set+"-fields-v1/fields.jsonl.gz"))
	if err != nil {
		return nil, err
	}
	scores, err := openLines(filepath.Join(modelDir, "baseline-v6/eval/scores-"+set+".jsonl.gz"))
	if err != nil {
		return nil, err
	}
	err = run(t, workers, func(jobs chan<- setJob) error {
		for i := 0; ; i++ {
			r := reqs.take()
			if r == nil {
				if scores.next != nil || fields.next != nil {
					return fmt.Errorf("%s: the scores or fields file is longer than the requests file", set)
				}
				return nil
			}
			sid := sampleID(r)
			j := setJob{idx: i, req: r}
			for fields.next != nil && sampleID(fields.next) == sid {
				j.fields = append(j.fields, fields.take())
			}
			j.score = scores.take()
			if j.score == nil || sampleID(j.score) != sid {
				return fmt.Errorf("%s: request %d (%s) has no score line in the same place", set, i, sid)
			}
			jobs <- j
		}
	}, func(j setJob) outcome { return compareSetRequest(set, j) })
	if err == nil {
		err = errorsJoin(reqs.close(), fields.close(), scores.close())
	}
	if deserN != nil && deserN[set] > t.n {
		t.notes = append(t.notes, fmt.Sprintf("note: the deserialization dump has %d requests of %s, more than %d", deserN[set], set, t.n))
	}
	return t, err
}

func compareSetRequest(set string, j setJob) outcome {
	o := outcome{idx: j.idx}
	var r loricaRequest
	if err := json.Unmarshal(j.req, &r); err != nil {
		o.diffs = append(o.diffs, [2]string{"unreadable", err.Error()})
		return o
	}
	var s struct {
		Score    float64 `json:"score_C"`
		TopLoc   *string `json:"top_location_C"`
		PathRule *string `json:"path_rule"`
	}
	if err := json.Unmarshal(j.score, &s); err != nil {
		o.diffs = append(o.diffs, [2]string{"unreadable", err.Error()})
		return o
	}
	rec, apart := received(&r)
	o.apart = apart || surrogate.Match(j.req)
	want := make([]lorica.Field, 0, len(j.fields))
	for _, line := range j.fields {
		var f struct {
			Location string  `json:"location"`
			Name     *string `json:"name"`
			Value    string  `json:"value"`
		}
		if err := json.Unmarshal(line, &f); err != nil {
			o.diffs = append(o.diffs, [2]string{"unreadable", err.Error()})
			return o
		}
		fd := lorica.Field{Location: f.Location, Value: f.Value}
		if f.Name != nil {
			fd.Name, fd.Named = *f.Name, true
		}
		want = append(want, fd)
	}
	got := lorica.Split(rec)
	if k := firstDifference(got, want); k >= 0 {
		o.diffs = append(o.diffs, [2]string{"split", fmt.Sprintf("%s: field %d: IDS %s; Lorica %s", r.SampleID, k, fieldText(got, k), fieldText(want, k))})
	}
	res := model.ScoreFields(got, ml.Options{})
	compareScore(&o, r.SampleID, res, s.Score)
	if res.Scored && s.TopLoc != nil && res.Field.Location != *s.TopLoc {
		o.diffs = append(o.diffs, [2]string{"top location", fmt.Sprintf("%s: %s; Lorica %s", r.SampleID, res.Field.Location, *s.TopLoc)})
	}
	if h := hit(res, ml.RulePath); (h == nil) != (s.PathRule == nil) || h != nil && h.Name != *s.PathRule {
		name := "none"
		if h != nil {
			name = h.Name
		}
		o.diffs = append(o.diffs, [2]string{"path rule", fmt.Sprintf("%s: IDS %s; Lorica %s", r.SampleID, name, str(s.PathRule))})
	}
	compareDeser(&o, set, r.SampleID, res)
	return o
}

// received gives the request's bytes as Lorica read them (to_bytes with the
// request's encoding), and whether a part of it decodes differently alone.
func received(r *loricaRequest) (*httpmodel.Received, bool) {
	apart := false
	enc := func(s string) []byte {
		b := []byte(s)
		if r.Meta.Encoding == "latin-1" {
			if l, ok := pytext.Latin1Bytes(s); ok {
				b = l
			} else {
				apart = true
			}
		}
		if back, _ := pytext.DecodeBytes(b); back != s {
			apart = true
		}
		return b
	}
	rec := &httpmodel.Received{Method: r.Method, Target: string(enc(r.Target)), Version: "HTTP/1.1"}
	for _, h := range r.Headers {
		rec.Headers = append(rec.Headers, httpmodel.Header{Name: string(enc(h[0])), Value: string(enc(h[1]))})
	}
	rec.Body = enc(r.Body)
	rec.BodyLength = int64(len(rec.Body))
	return rec, apart
}

func firstDifference(got, want []lorica.Field) int {
	for k := 0; k < max(len(got), len(want)); k++ {
		if k >= len(got) || k >= len(want) || got[k] != want[k] {
			return k
		}
	}
	return -1
}

func fieldText(fs []lorica.Field, k int) string {
	if k >= len(fs) {
		return "(none)"
	}
	f := fs[k]
	name := "null"
	if f.Named {
		name = strconv.Quote(f.Name)
	}
	return fmt.Sprintf("[%s %s %+q]", f.Location, name, cut(f.Value, 100))
}
