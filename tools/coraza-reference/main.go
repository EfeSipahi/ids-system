// Command coraza-reference runs example requests through the Coraza WAF
// engine and writes down which rules matched. The output is a reference
// file: the tests of our own engine compare their results with it.
//
// This program is a separate Go module on purpose. Coraza is needed only to
// produce the reference file, so it is not a dependency of the IDS itself
// (M15).
//
// Usage, from this directory:
//
//	go run -tags coraza.rule.no_regex_multiline . \
//	    -config ../../testdata/crs-tests.json \
//	    -requests ../../testdata/requests/crs \
//	    -out ../../testdata/reference/coraza-first-engine.json
//
// -config takes a configuration of format 0, which lists its files, or a
// policy of format 1, whose rule set by version is the setup file and every
// REQUEST and RESPONSE file of coreruleset-<version> beside the policy's
// folder, as the IDS loads it. -requests takes files, folders and patterns
// such as crs/95*.json.
//
// A request with a "response" (docs/engine/development-plan-response-rules.md)
// is given to Coraza's phases 3 and 4. Coraza does not unzip a body, and
// CRS's rule 950020 then skips the response rules; the IDS does unzip
// (B4). So that both engines' rules see the same body, this program unzips
// it as the IDS does, gzip, deflate, br and zstd, and leaves out
// Content-Encoding and Content-Length; a body it can't unzip is not given,
// with the headers as they were. The comparison is of the rules.
//
// The build tag turns off Coraza's habit of adding the multi-line flag to
// every pattern, which ModSecurity does not do; see the README next to the
// reference files. -paranoia-level chooses the CRS level, 1 by default.
//
// The program loads the same rule files as our engine, in the same order,
// with the rule engine in detection-only mode. Of the rules our
// configuration excludes, it removes those outside the setup file 901, so
// that both engines run the same detection rules. The setup rules stay,
// because Coraza supports them and needs them to behave normally.
package main

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"

	"github.com/andybalholm/brotli"
	"github.com/corazawaf/coraza/v3"
	"github.com/klauspost/compress/zstd"
)

// engineConfig is the part of our engine's configuration that is used
// here: of format 0, the files and the exclusions; of format 1, the rule
// set and the exceptions that switch a rule off.
type engineConfig struct {
	Files   []string `json:"files"`
	Exclude []struct {
		ID int `json:"id"`
	} `json:"exclude"`

	Format  int `json:"format"`
	RuleSet *struct {
		Version string   `json:"version"`
		Setup   []string `json:"setup"`
	} `json:"rule_set"`
	Exceptions []struct {
		Rule int  `json:"rule"`
		Off  bool `json:"off"`
	} `json:"exceptions"`
}

// example is one request of an example file.
type example struct {
	Name    string     `json:"name"`
	Method  string     `json:"method"`
	URI     string     `json:"uri"`
	Version *string    `json:"version"`
	Headers [][]string `json:"headers"`
	Body    string     `json:"body"`
	// BodyBase64 holds a body that is not UTF-8 text.
	BodyBase64 string `json:"body_base64"`
	// RemoteAddr is the client address; it may be empty.
	RemoteAddr string `json:"remote_addr"`
	// Response is the application's answer, when the example gives one.
	Response *exampleResponse `json:"response"`
}

type exampleResponse struct {
	Status     int        `json:"status"`
	Version    string     `json:"version"`
	Headers    [][]string `json:"headers"`
	Body       string     `json:"body"`
	BodyBase64 string     `json:"body_base64"`
}

// reference is the output file.
type reference struct {
	Engine string `json:"engine"`
	// ParanoiaLevel is the CRS paranoia level the rules ran at.
	ParanoiaLevel int `json:"paranoia_level"`
	// RemovedRules are the rules taken out so that both engines run the
	// same detection rules.
	RemovedRules []int `json:"removed_rules"`
	// SkippedTargetUpdates are the rule ids of SecRuleUpdateTargetById
	// lines that were left out because the rule is not in the loaded
	// files.
	SkippedTargetUpdates []int    `json:"skipped_target_updates"`
	Results              []result `json:"results"`
}

// result is what Coraza found for one request.
type result struct {
	Source string `json:"source"` // the example file, without ".json"
	Index  int    `json:"index"`  // position in that file, from 1
	Name   string `json:"name,omitempty"`

	// Matches lists every matched rule that has a message, in the order
	// Coraza reports them. Rules without a message are setup and gate
	// rules.
	Matches []match `json:"matches"`

	// Score is the total in the message of rule 949110, or 0 when that
	// rule did not match; OutboundScore the same of rule 959100, for a
	// request with a response.
	Score         int `json:"score"`
	OutboundScore int `json:"outbound_score,omitempty"`
}

type match struct {
	RuleID int `json:"rule_id"`
	// Variables are the places the rule matched, such as "ARGS:arg".
	Variables []string `json:"variables"`
}

var (
	totalScore    = regexp.MustCompile(`Total Score: (\d+)`)
	ruleID        = regexp.MustCompile(`\bid:'?(\d+)`)
	outboundScore = regexp.MustCompile(`Outbound Anomaly Score Exceeded \(Total Score: (\d+)`)
	targetUpdate  = regexp.MustCompile(`(?m)^\s*SecRuleUpdateTargetById\s+(\d+)\s`)
)

// engineSetup is loaded before the rule files. The two rules choose the XML
// and JSON body readers from the Content-Type; they are copied from
// coraza.conf-recommended, the configuration Coraza suggests for every
// deployment. Form and multipart bodies are recognised by Coraza itself.
//
// The response settings are the copier's defaults (T4, B5): the types it
// copies and 512 KiB, the rest read partly. Rule 200002 makes Coraza read
// any body it is given, as the IDS does: the copier has chosen the types.
const engineSetup = `
SecRuleEngine DetectionOnly
SecRequestBodyAccess On
SecResponseBodyAccess On
SecResponseBodyMimeType text/plain text/html text/xml application/json
SecResponseBodyLimit 524288
SecResponseBodyLimitAction ProcessPartial
SecAction "id:200002,phase:3,pass,nolog,ctl:forceResponseBodyVariable=On"
SecRule REQUEST_HEADERS:Content-Type "^(?:application(?:/soap\+|/)|text/)xml" \
     "id:'200000',phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"
SecRule REQUEST_HEADERS:Content-Type "^application/json" \
     "id:'200001',phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
`

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "coraza-reference: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	configPath := flag.String("config", "", "our engine configuration `file`")
	requestsPath := flag.String("requests", "", "example `file` or directory; may be given as a comma-separated list")
	outPath := flag.String("out", "", "reference `file` to write")
	level := flag.Int("paranoia-level", 1, "CRS paranoia `level`, 1 to 4")
	flag.Parse()
	if *configPath == "" || *requestsPath == "" || *outPath == "" {
		return fmt.Errorf("-config, -requests and -out are all required")
	}

	var cfg engineConfig
	if err := readJSON(*configPath, &cfg); err != nil {
		return err
	}
	if cfg.Format == 1 {
		if err := cfg.byVersion(*configPath); err != nil {
			return err
		}
	}

	if *level < 1 || *level > 4 {
		return fmt.Errorf("paranoia level %d is not 1 to 4", *level)
	}
	ref := reference{Engine: "coraza " + corazaVersion(), ParanoiaLevel: *level, RemovedRules: []int{}, SkippedTargetUpdates: []int{}, Results: []result{}}

	// Coraza refuses a SecRuleUpdateTargetById line whose rule is not
	// loaded; our engine ignores such a line and reports it. To load the
	// same files in both, those lines are left out here. First collect the
	// ids of all rules in the files.
	var files []string
	loaded := map[int]bool{}
	for _, file := range cfg.Files {
		if !filepath.IsAbs(file) {
			file = filepath.Join(filepath.Dir(*configPath), file)
		}
		files = append(files, file)
		text, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		for _, m := range ruleID.FindAllSubmatch(text, -1) {
			id, _ := strconv.Atoi(string(m[1]))
			loaded[id] = true
		}
	}

	// The level is set the way crs-setup.conf.example describes: with rule
	// 900000, before the CRS files.
	setLevel := fmt.Sprintf("SecAction \"id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=%d\"\n", *level)
	wafConfig := coraza.NewWAFConfig().WithDirectives(engineSetup + setLevel)
	for _, file := range files {
		text, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		if !targetUpdate.Match(text) {
			wafConfig = wafConfig.WithDirectivesFromFile(file)
			continue
		}
		var kept []string
		for _, line := range strings.Split(string(text), "\n") {
			if m := targetUpdate.FindStringSubmatch(line); m != nil {
				if id, _ := strconv.Atoi(m[1]); !loaded[id] {
					ref.SkippedTargetUpdates = append(ref.SkippedTargetUpdates, id)
					continue
				}
			}
			kept = append(kept, line)
		}
		wafConfig = wafConfig.WithDirectives(strings.Join(kept, "\n"))
	}
	for _, ex := range cfg.Exclude {
		if ex.ID/1000 == 901 {
			continue
		}
		ref.RemovedRules = append(ref.RemovedRules, ex.ID)
		wafConfig = wafConfig.WithDirectives("SecRuleRemoveById " + strconv.Itoa(ex.ID) + "\n")
	}
	waf, err := coraza.NewWAF(wafConfig)
	if err != nil {
		return fmt.Errorf("loading the rules into Coraza: %w", err)
	}

	var exampleFiles []string
	for _, path := range strings.Split(*requestsPath, ",") {
		found, err := requestFiles(path)
		if err != nil {
			return err
		}
		exampleFiles = append(exampleFiles, found...)
	}
	for _, file := range exampleFiles {
		var examples []example
		if err := readJSON(file, &examples); err != nil {
			return err
		}
		source := strings.TrimSuffix(filepath.Base(file), ".json")
		for i, ex := range examples {
			res, err := evaluate(waf, ex)
			if err != nil {
				return fmt.Errorf("%s, example %d: %w", file, i+1, err)
			}
			res.Source, res.Index, res.Name = source, i+1, ex.Name
			ref.Results = append(ref.Results, res)
		}
	}

	out, err := json.MarshalIndent(ref, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(*outPath, append(out, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Printf("%s: %d requests from %d files written to %s\n", ref.Engine, len(ref.Results), len(exampleFiles), *outPath)
	return nil
}

// evaluate runs one request through Coraza.
func evaluate(waf coraza.WAF, ex example) (result, error) {
	// A version left out of the example means HTTP/1.1. An empty one is a
	// request line without a version, which both ModSecurity and our
	// engine read as HTTP/0.9.
	version := "HTTP/1.1"
	if ex.Version != nil {
		version = *ex.Version
		if version == "" {
			version = "HTTP/0.9"
		}
	}

	tx := waf.NewTransaction()
	defer tx.Close()

	// The client address of the example, as our engine gets it. Without
	// one, REMOTE_ADDR is empty in both engines.
	tx.ProcessConnection(ex.RemoteAddr, 40000, "127.0.0.1", 80)
	tx.ProcessURI(ex.URI, ex.Method, version)
	for _, h := range ex.Headers {
		if len(h) != 2 {
			return result{}, fmt.Errorf("a header is not a [name, value] pair")
		}
		tx.AddRequestHeader(h[0], h[1])
		if strings.EqualFold(h[0], "Host") {
			tx.SetServerName(h[1])
		}
	}
	tx.ProcessRequestHeaders()
	body := []byte(ex.Body)
	if ex.BodyBase64 != "" {
		var err error
		if body, err = base64.StdEncoding.DecodeString(ex.BodyBase64); err != nil {
			return result{}, fmt.Errorf("body_base64: %w", err)
		}
	}
	if len(body) > 0 && tx.IsRequestBodyAccessible() {
		if _, _, err := tx.WriteRequestBody(body); err != nil {
			return result{}, err
		}
	}
	if _, err := tx.ProcessRequestBody(); err != nil {
		return result{}, err
	}
	if r := ex.Response; r != nil {
		status, proto := r.Status, r.Version
		if status == 0 {
			status = 200
		}
		if proto == "" {
			proto = version
		}
		body := []byte(r.Body)
		if r.BodyBase64 != "" {
			var err error
			if body, err = base64.StdEncoding.DecodeString(r.BodyBase64); err != nil {
				return result{}, fmt.Errorf("response body_base64: %w", err)
			}
		}
		headers, body := unzip(r.Headers, body)
		for _, h := range headers {
			if len(h) != 2 {
				return result{}, fmt.Errorf("a response header is not a [name, value] pair")
			}
			tx.AddResponseHeader(h[0], h[1])
		}
		tx.ProcessResponseHeaders(status, proto)
		if len(body) > 0 {
			if _, _, err := tx.WriteResponseBody(body); err != nil {
				return result{}, err
			}
		}
		if _, err := tx.ProcessResponseBody(); err != nil {
			return result{}, err
		}
	}
	tx.ProcessLogging()

	res := result{Matches: []match{}}
	for _, mr := range tx.MatchedRules() {
		if mr.Message() == "" {
			continue
		}
		m := match{RuleID: mr.Rule().ID(), Variables: []string{}}
		// For a chained rule Coraza lists what every rule of the chain
		// matched. Our engine reports what the last rule matched, so
		// only the deepest level is kept.
		deepest := 0
		for _, md := range mr.MatchedDatas() {
			if md.ChainLevel() > deepest {
				deepest = md.ChainLevel()
			}
		}
		for _, md := range mr.MatchedDatas() {
			if md.ChainLevel() != deepest {
				continue
			}
			name := md.Variable().Name()
			if md.Key() != "" {
				name += ":" + md.Key()
			}
			m.Variables = append(m.Variables, name)
		}
		res.Matches = append(res.Matches, m)
		if found := totalScore.FindStringSubmatch(mr.Message()); m.RuleID == 949110 && found != nil {
			res.Score, _ = strconv.Atoi(found[1])
		}
		if found := outboundScore.FindStringSubmatch(mr.Message()); m.RuleID == 959100 && found != nil {
			res.OutboundScore, _ = strconv.Atoi(found[1])
		}
	}
	return res, nil
}

func readJSON(path string, into any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, into); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// requestFiles returns path itself, or the *.json files in it when path is
// a directory, sorted by name.
func requestFiles(path string) ([]string, error) {
	if strings.ContainsAny(path, "*?[") {
		files, err := filepath.Glob(path)
		if err != nil || len(files) == 0 {
			return nil, fmt.Errorf("%s matches no file", path)
		}
		sort.Strings(files)
		return files, nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return []string{path}, nil
	}
	files, err := filepath.Glob(filepath.Join(path, "*.json"))
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	return files, nil
}

// corazaVersion returns the version of the Coraza module this program was
// built with.
func corazaVersion() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, dep := range info.Deps {
			if dep.Path == "github.com/corazawaf/coraza/v3" {
				return dep.Version
			}
		}
	}
	return "(unknown version)"
}

// byVersion turns a policy of format 1 into the files and exclusions the
// IDS loads for it: crs-setup.conf.example of coreruleset-<version> beside
// the policy's folder, its setup files, then every REQUEST and RESPONSE
// file in name order; a rule switched off is excluded.
func (c *engineConfig) byVersion(path string) error {
	if c.RuleSet == nil || c.RuleSet.Version == "" {
		return fmt.Errorf("%s: format 1 without rule_set.version", path)
	}
	// Absolute paths, so that run does not join them to the policy's
	// folder once more.
	dir, err := filepath.Abs(filepath.Dir(path))
	if err != nil {
		return err
	}
	folder := filepath.Join(dir, "..", "coreruleset-"+c.RuleSet.Version)
	c.Files = []string{filepath.Join(folder, "crs-setup.conf.example")}
	for _, s := range c.RuleSet.Setup {
		if !filepath.IsAbs(s) {
			s = filepath.Join(dir, s)
		}
		c.Files = append(c.Files, s)
	}
	var rules []string
	for _, pattern := range []string{"REQUEST-*.conf", "RESPONSE-*.conf"} {
		found, err := filepath.Glob(filepath.Join(folder, "rules", pattern))
		if err != nil {
			return err
		}
		rules = append(rules, found...)
	}
	sort.Strings(rules)
	c.Files = append(c.Files, rules...)
	for _, ex := range c.Exceptions {
		if ex.Off && ex.Rule != 0 {
			c.Exclude = append(c.Exclude, struct {
				ID int `json:"id"`
			}{ID: ex.Rule})
		}
	}
	return nil
}

// unzip undoes a response body's content codings as the IDS does (B4 of
// docs/engine/development-plan-response-rules.md), and returns the headers
// without Content-Encoding and Content-Length. A body it can't unzip gives
// no body and the headers as they were.
func unzip(headers [][]string, body []byte) ([][]string, []byte) {
	var codings []string
	for _, h := range headers {
		if len(h) == 2 && strings.EqualFold(h[0], "Content-Encoding") {
			for _, c := range strings.Split(h[1], ",") {
				if c = strings.ToLower(strings.TrimSpace(c)); c != "" && c != "identity" {
					codings = append(codings, c)
				}
			}
		}
	}
	if len(codings) == 0 || len(body) == 0 {
		return headers, body
	}
	for i := len(codings) - 1; i >= 0; i-- {
		var r io.Reader
		switch codings[i] {
		case "gzip", "x-gzip":
			zr, err := gzip.NewReader(bytes.NewReader(body))
			if err != nil {
				return headers, nil
			}
			r = zr
		case "deflate":
			if zr, err := zlib.NewReader(bytes.NewReader(body)); err == nil {
				if out, err := io.ReadAll(zr); err == nil {
					body = out
					continue
				}
			}
			r = flate.NewReader(bytes.NewReader(body))
		case "br":
			r = brotli.NewReader(bytes.NewReader(body))
		case "zstd":
			zr, err := zstd.NewReader(bytes.NewReader(body), zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(8<<20))
			if err != nil {
				return headers, nil
			}
			defer zr.Close()
			r = zr
		default:
			return headers, nil
		}
		out, err := io.ReadAll(io.LimitReader(r, 524288+1))
		if err != nil {
			return headers, nil
		}
		body = out
	}
	var kept [][]string
	for _, h := range headers {
		if len(h) == 2 && (strings.EqualFold(h[0], "Content-Encoding") || strings.EqualFold(h[0], "Content-Length")) {
			continue
		}
		kept = append(kept, h)
	}
	return kept, body
}
