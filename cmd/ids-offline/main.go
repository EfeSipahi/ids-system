// Command ids-offline runs the rule engine on example requests and prints
// what it found.
//
//	ids-offline -requests testdata/requests/path-traversal.json
//	ids-offline -requests testdata/requests/crs -summary
//
// -requests names a JSON file, or a directory whose *.json files are all
// read. Without -requests only the startup report is printed: which rules
// are active, which are excluded and why.
//
// -summary prints one line per file instead of one block per request. For
// the converted CRS tests, where each file holds the tests of one rule,
// that is one line per rule.
//
// Matched values are not printed unless -show-values is given (M11).
//
// When the configuration has "applications", each request is checked
// against the profile of its application (A04): the one whose host is the
// request's Host header, with the longest path prefix that fits (F3).
// -application NAME checks every request against one application instead.
// The rules run with the application's exceptions and paranoia level, and
// the profile's findings are printed apart from the rule findings (M10).
// -paranoia-level changes the level of the configuration, which an
// application with its own level does not use (F11).
//
// -endpoints lists the endpoints and parameters of the requests, as a start
// for writing a profile (F4g), and does nothing else: no rules run and no
// records are written. Values are never listed; paths are, as received.
//
// When the configuration has a "records" section, or -records names a
// directory, the requests with a finding or an incomplete analysis are also
// written to record files there (R1), for the dashboard. Records follow
// their own rule for request content (R4): they keep who sent a request
// and what matched, with secrets masked, whatever -show-values says.
//
// Exit status: 0 on success, 1 when an example's expect_ids or
// no_expect_ids is not met, 2 when the rules or the requests cannot be
// loaded.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/EfeSipahi/ids-system/internal/analysis"
	"github.com/EfeSipahi/ids-system/internal/batch"
	"github.com/EfeSipahi/ids-system/internal/config"
	"github.com/EfeSipahi/ids-system/internal/engine"
	"github.com/EfeSipahi/ids-system/internal/httpmodel"
	"github.com/EfeSipahi/ids-system/internal/offline"
	"github.com/EfeSipahi/ids-system/internal/profile"
	"github.com/EfeSipahi/ids-system/internal/record"
	"github.com/EfeSipahi/ids-system/internal/result"
	"github.com/EfeSipahi/ids-system/internal/version"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// output is everything one run prints.
type output struct {
	Startup result.Startup `json:"startup"`
	// Requests is left out with -summary, and Summary without it.
	Requests []requestOutput `json:"requests,omitempty"`
	Summary  []groupSummary  `json:"summary,omitempty"`
	// Records says where records were written, when they were.
	Records *recordsOutput `json:"records,omitempty"`
}

// recordsOutput says what was written to the record files.
type recordsOutput struct {
	Dir      string `json:"dir"`
	Run      string `json:"run"`
	Analysed int    `json:"analysed"`
	Written  int    `json:"written"`
}

// requestOutput is the record of one example with its test expectation.
type requestOutput struct {
	Index int `json:"index"`
	// Source is the file the example came from, without ".json".
	Source string `json:"source"`
	Name   string `json:"name,omitempty"`
	// Analysed is the record of the request and, when the configuration
	// has applications, its application, profile result and what made it
	// an alert: "rules", "profile" or both.
	result.Analysed

	Expectation *expectation `json:"expectation,omitempty"`
}

// The summary and the expectations are package batch's, which the
// dashboard's Analyse files page uses too (W14).
type (
	expectation   = batch.Expectation
	groupSummary  = batch.Group
	profileCounts = batch.ProfileCounts
)

func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("ids-offline", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "configs/crs-first-engine.machine.json", "configuration `file`: a machine file or a policy (docs/engine/policy-format.md)")
	requestsPath := flags.String("requests", "", "JSON `file` with example requests, or a directory of such files")
	summary := flags.Bool("summary", false, "print one line per file instead of every request")
	asJSON := flags.Bool("json", false, "print JSON instead of text")
	showValues := flags.Bool("show-values", false, "also print matched values and the request URI (may reveal sensitive content)")
	level := flags.Int("paranoia-level", 0, "CRS paranoia `level` 1 to 4, in place of the one in the configuration; an application with its own level keeps it")
	recordsDir := flags.String("records", "", "write records to this `directory`, in place of the one in the configuration")
	appName := flags.String("application", "", "check every request against the profile of the application with this `name`, whatever its host")
	endpoints := flags.Bool("endpoints", false, "only list the endpoints and parameters of the requests, without values")
	replay := flags.Bool("replay", false, "write each record at the time its request carries (the \"time\" of the request files), in time order, as if the requests had arrived then")
	showVersion := flags.Bool("version", false, "print the version and exit")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Fprintln(stdout, "ids-offline", version.String())
		return 0
	}
	if flags.NArg() > 0 {
		fmt.Fprintf(stderr, "ids-offline: unexpected argument %q\n", flags.Arg(0))
		return 2
	}

	if *replay && (*requestsPath == "" || *endpoints) {
		fmt.Fprintln(stderr, "ids-offline: -replay needs -requests, and does not go with -endpoints")
		return 2
	}
	if *endpoints {
		if *requestsPath == "" || *recordsDir != "" || *summary || *appName != "" {
			fmt.Fprintln(stderr, "ids-offline: -endpoints needs -requests and lists the requests only; leave out -records, -summary and -application")
			return 2
		}
		return listEndpoints(*requestsPath, *asJSON, stdout, stderr)
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "ids-offline: %v\n", err)
		return 2
	}
	if *level != 0 {
		cfg.ParanoiaLevel = *level
	}
	rules, err := engine.Load(cfg.Config)
	if err != nil {
		fmt.Fprintf(stderr, "ids-offline: the rules cannot be loaded:\n%v\n", err)
		return 2
	}

	apps, err := profile.NewSet(rules, cfg.Applications, cfg.RequireProfile)
	if err != nil {
		fmt.Fprintf(stderr, "ids-offline: the applications cannot be prepared:\n%v\n", err)
		return 2
	}
	var forced *profile.App
	if *appName != "" {
		if forced = apps.ByName(*appName); forced == nil {
			fmt.Fprintf(stderr, "ids-offline: -application %s: %s\n", *appName, knownApps(apps))
			return 2
		}
	}
	profiled := len(apps.Apps()) > 0
	layer, err := cfg.OpenML()
	if err != nil {
		fmt.Fprintf(stderr, "ids-offline: the ML layer cannot be opened:\n%v\n", err)
		return 2
	}
	layers := analysis.Layers{Rules: rules, Apps: apps, ML: layer}

	out := output{Startup: result.NewStartup(rules)}
	out.Startup.SetApplications(apps)
	out.Startup.SetML(layer)
	if *requestsPath != "" {
		files, examples, err := loadExamples(*requestsPath, cfg.Parsing())
		if err != nil {
			fmt.Fprintf(stderr, "ids-offline: %v\n", err)
			return 2
		}
		// The requests in the order they are analysed: file by file, or,
		// for a replay, by their own time.
		order := make([]queued, 0)
		for i, file := range files {
			source := strings.TrimSuffix(filepath.Base(file), ".json")
			for _, ex := range examples[i] {
				order = append(order, queued{source, ex})
			}
		}
		var clock time.Time // the time of the request being recorded, in a replay
		if *replay {
			if order, err = replayOrder(order, time.Now()); err != nil {
				fmt.Fprintf(stderr, "ids-offline: %v\n", err)
				return 2
			}
			if len(order) > 0 {
				clock = order[0].ex.Time
			}
		}
		recorder, err := openRecords(cfg, *recordsDir, layers, *replay, func() time.Time { return clock })
		if err != nil {
			fmt.Fprintf(stderr, "ids-offline: %v\n", err)
			return 2
		}
		if *replay && recorder == nil {
			fmt.Fprintln(stderr, "ids-offline: -replay writes records; give -records or a configuration with a records section")
			return 2
		}
		if recorder != nil {
			out.Records = &recordsOutput{Dir: recordsDirOf(cfg, *recordsDir), Run: recorder.Run()}
		}

		opt := result.Options{ShowValues: *showValues}
		for _, q := range order {
			source, ex := q.source, q.ex
			if *replay {
				clock = ex.Time
			}
			app := forced
			if app == nil {
				app = apps.Match(ex.Request)
			}
			o := analysis.Run(layers, ex.Request, app)
			res := o.Rules
			r := requestOutput{
				Index:       len(out.Requests) + 1,
				Source:      source,
				Name:        ex.Name,
				Analysed:    result.NewAnalysed(res, o.Profile, o.ML, app, rules.ParanoiaLevel(), opt),
				Expectation: check(ex, res),
			}
			out.Requests = append(out.Requests, r)
			if recorder == nil {
				continue
			}
			if err := recorder.AddOutcome(o, nil); err != nil {
				recorder.Close()
				fmt.Fprintf(stderr, "ids-offline: %v\n", err)
				return 2
			}
			out.Records.Analysed++
			if record.WantedOutcome(o) {
				out.Records.Written++
			}
		}
		if recorder != nil {
			if err := recorder.Close(); err != nil {
				fmt.Fprintf(stderr, "ids-offline: %v\n", err)
				return 2
			}
		}
	}

	exit := 0
	for _, r := range out.Requests {
		if r.Expectation != nil && !r.Expectation.Met {
			exit = 1
		}
	}
	if *summary {
		out.Summary = summarize(out.Requests, rules.Statuses(), profiled)
		out.Requests = nil
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		if err := enc.Encode(out); err != nil {
			fmt.Fprintf(stderr, "ids-offline: %v\n", err)
			return 2
		}
	} else if *summary {
		writeSummary(stdout, out)
	} else {
		writeText(stdout, out)
	}
	return exit
}

// openRecords starts the record files of this run, or returns nil when no
// records are to be written: the configuration has no "records" section
// and -records was not given.
func openRecords(cfg *config.Product, dir string, layers analysis.Layers, replay bool, clock func() time.Time) (*record.Recorder, error) {
	rules, apps := layers.Rules, layers.Apps
	if cfg.Records == nil && dir == "" {
		return nil, nil
	}
	rc := record.Config{}
	if cfg.Records != nil {
		rc = *cfg.Records
	}
	rc.Dir = recordsDirOf(cfg, dir)
	fingerprint, err := cfg.Fingerprint(rules.ParanoiaLevel())
	if err != nil {
		return nil, err
	}
	eng := record.NewEngine(rules, fingerprint).WithML(layers.ML)
	if replay {
		return record.OpenReplay(rc, eng, rules.Statuses(), apps, time.Now(), clock)
	}
	return record.Open(rc, eng, rules.Statuses(), apps)
}

// queued is a request waiting for its analysis, with the file it came
// from.
type queued struct {
	source string
	ex     offline.Example
}

// replayOrder checks that every request of a replay has its time, none of
// them later than now, and sorts them by it; requests of the same time
// keep their order.
func replayOrder(order []queued, now time.Time) ([]queued, error) {
	for _, q := range order {
		switch {
		case q.ex.Time.IsZero():
			return nil, fmt.Errorf("-replay: request %q of %s has no time; every request of a replay needs one", q.ex.Name, q.source)
		case q.ex.Time.After(now):
			return nil, fmt.Errorf("-replay: request %q of %s has a time in the future, %s", q.ex.Name, q.source, q.ex.Time.Format(time.RFC3339))
		}
	}
	slices.SortStableFunc(order, func(a, b queued) int { return a.ex.Time.Compare(b.ex.Time) })
	return order, nil
}

// recordsDirOf returns the directory records are written to: the one of
// -records, or else the one of the configuration.
func recordsDirOf(cfg *config.Product, dir string) string {
	if dir != "" || cfg.Records == nil {
		return dir
	}
	return cfg.Records.Dir
}

// knownApps says which applications -application can name.
func knownApps(apps *profile.Set) string {
	var names []string
	for _, a := range apps.Apps() {
		names = append(names, a.Name)
	}
	if len(names) == 0 {
		return "the configuration has no applications"
	}
	return "no such application; the configuration has: " + strings.Join(names, ", ")
}

// loadExamples reads the example files of path, as requestFiles finds them.
func loadExamples(path string, opt httpmodel.Options) ([]string, [][]offline.Example, error) {
	files, err := requestFiles(path)
	if err != nil {
		return nil, nil, err
	}
	var examples [][]offline.Example
	for _, file := range files {
		ex, err := offline.LoadFileWith(file, opt)
		if err != nil {
			return nil, nil, err
		}
		examples = append(examples, ex)
	}
	return files, examples, nil
}

// listEndpoints prints the endpoints and parameters of the examples of
// path (F4g).
func listEndpoints(path string, asJSON bool, stdout, stderr io.Writer) int {
	_, examples, err := loadExamples(path, httpmodel.Options{})
	if err != nil {
		fmt.Fprintf(stderr, "ids-offline: %v\n", err)
		return 2
	}
	survey := profile.NewSurvey()
	requests := 0
	for _, file := range examples {
		for _, ex := range file {
			survey.Add(ex.Request)
			requests++
		}
	}
	list := struct {
		Requests  int                      `json:"requests"`
		Endpoints []profile.SurveyEndpoint `json:"endpoints"`
		Cookies   []profile.SurveyParam    `json:"cookies"`
	}{requests, survey.Endpoints(), survey.Cookies()}

	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		if err := enc.Encode(list); err != nil {
			fmt.Fprintf(stderr, "ids-offline: %v\n", err)
			return 2
		}
		return 0
	}
	fmt.Fprintf(stdout, "%d requests, %d endpoints (method and path as received; no values are shown)\n", list.Requests, len(list.Endpoints))
	for _, ep := range list.Endpoints {
		fmt.Fprintf(stdout, "\n%s %s  %s", ep.Method, result.Printable(ep.Path), count(ep.Count, "request"))
		if ep.BodyNotRead > 0 {
			fmt.Fprintf(stdout, ", %d with a body not read to its end", ep.BodyNotRead)
		}
		fmt.Fprintln(stdout)
		if len(ep.ContentTypes) > 0 {
			fmt.Fprintf(stdout, "  body types: %s\n", strings.Join(ep.ContentTypes, ", "))
		}
		for _, p := range ep.Params {
			writeSurveyParam(stdout, p)
		}
	}
	if len(list.Cookies) > 0 {
		fmt.Fprintln(stdout, "\nCookies")
		for _, p := range list.Cookies {
			writeSurveyParam(stdout, p)
		}
	}
	fmt.Fprintln(stdout, "\nsent: requests that sent it; max: the longest value in bytes after decoding")
	return 0
}

func writeSurveyParam(w io.Writer, p profile.SurveyParam) {
	fmt.Fprintf(w, "  %-6s  %-30s  sent %5d  max %5d", p.In, result.Printable(p.Name), p.Count, p.MaxLength)
	if p.AllInteger {
		fmt.Fprint(w, "  integers only")
	}
	if p.Repeated {
		fmt.Fprint(w, "  repeated")
	}
	fmt.Fprintln(w)
}

// requestFiles returns path itself, or the *.json files in it when path is
// a directory, sorted by name.
func requestFiles(path string) ([]string, error) {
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
	if len(files) == 0 {
		return nil, fmt.Errorf("%s: no .json files in this directory", path)
	}
	sort.Strings(files)
	return files, nil
}

// summarize counts the requests of each source file, in the order the
// files were read.
func summarize(requests []requestOutput, statuses []engine.RuleStatus, profiled bool) []groupSummary {
	items := make([]batch.Item, 0, len(requests))
	for _, r := range requests {
		it := batch.Item{Source: r.Source, Exceeded: r.RulesAlert(), Complete: r.Analysis.Complete,
			ByProfile: slices.Contains(r.AlertBy, result.AlertByProfile), Expectation: r.Expectation}
		if r.Application != nil {
			it.Application = r.Application.Name
		}
		if r.Profile != nil {
			it.Findings = r.Profile.Findings
		}
		items = append(items, it)
	}
	return batch.Summarize(items, statuses, profiled)
}

func writeSummary(w io.Writer, out output) {
	result.WriteStartup(w, out.Startup, len(out.Summary) > 0, startupHint)
	if len(out.Summary) == 0 {
		return
	}
	profiled := out.Summary[0].Profile != nil
	fmt.Fprintf(w, "\n%-24s  %-10s  %5s  %7s  %6s  %6s  %13s", "file", "rule", "tests", "flagged", "passed", "failed", "not inspected")
	if profiled {
		fmt.Fprintf(w, "  %7s  %7s  %8s  %6s", "profile", "unknown", "p.alerts", "no app")
	}
	fmt.Fprintln(w)
	total := groupSummary{Profile: &profileCounts{}}
	row := func(name, status string, g groupSummary) {
		fmt.Fprintf(w, "%-24s  %-10s  %5d  %7d  %6d  %6d  %13d", name, status, g.Tests, g.Flagged, g.Passed, g.Failed, g.NotInspected)
		if profiled {
			fmt.Fprintf(w, "  %7d  %7d  %8d  %6d", g.Profile.Findings, g.Profile.UnknownEndpoints, g.Profile.Alerts, g.Profile.NoApplication)
		}
		fmt.Fprintln(w)
	}
	for _, g := range out.Summary {
		row(g.Source, orDash(g.RuleStatus), g)
		total.Tests += g.Tests
		total.Flagged += g.Flagged
		total.Passed += g.Passed
		total.Failed += g.Failed
		total.NotInspected += g.NotInspected
		if profiled {
			total.Profile.Findings += g.Profile.Findings
			total.Profile.UnknownEndpoints += g.Profile.UnknownEndpoints
			total.Profile.Alerts += g.Profile.Alerts
			total.Profile.NoApplication += g.Profile.NoApplication
		}
	}
	row("total", "", total)
	fmt.Fprintln(w, "\nflagged: the anomaly score reached the threshold")
	fmt.Fprintln(w, "failed: the expectation was not met although the whole request was inspected")
	fmt.Fprintln(w, "not inspected: the expectation was not met and the body could not be read")
	if profiled {
		fmt.Fprintln(w, "profile: requests with a profile finding; unknown: of these, requests whose path fits no endpoint")
		fmt.Fprintln(w, "p.alerts: alerts because of a profile in alert mode; no app: requests of no application")
	}
	writeRecords(w, out.Records)
}

// check compares the matched rule ids with what an example expects.
func check(ex offline.Example, res *engine.Result) *expectation {
	return batch.Check(ex, res)
}

func writeText(w io.Writer, out output) {
	result.WriteStartup(w, out.Startup, len(out.Requests) > 0, startupHint)

	failed := 0
	for _, r := range out.Requests {
		fmt.Fprintf(w, "\n[%d] %s\n", r.Index, orNone(r.Name))
		fmt.Fprintf(w, "    request: %s", r.Method)
		if r.URI != "" {
			fmt.Fprintf(w, " %s", r.URI)
		}
		fmt.Fprintf(w, ", body %s", r.Analysis.Body)
		if r.Analysis.BodyFormat != "" {
			fmt.Fprintf(w, " as %s", r.Analysis.BodyFormat)
		}
		if r.Analysis.BodyReason != "" {
			fmt.Fprintf(w, " (%s)", r.Analysis.BodyReason)
		}
		fmt.Fprintln(w)
		if a := r.Application; a != nil {
			fmt.Fprintf(w, "    application: %s, paranoia level %d", a.Name, a.ParanoiaLevel)
			if a.Mode != "" {
				fmt.Fprintf(w, ", profile mode %s", a.Mode)
			}
			fmt.Fprintln(w)
		}
		if !r.Analysis.Complete {
			fmt.Fprintln(w, "    ANALYSIS INCOMPLETE: no finding here does not mean the request is clean")
		}
		for _, issue := range r.Analysis.Issues {
			fmt.Fprintf(w, "    note (%s): %s\n", issue.Part, issue.Message)
		}

		if len(r.Findings) == 0 {
			fmt.Fprintln(w, "    no findings")
		}
		for _, f := range r.Findings {
			msg := f.Message
			if f.TryOut {
				msg = "(tried out, not counted) " + msg
			}
			fmt.Fprintf(w, "    %d  %-8s  %-34s  %s\n", f.RuleID, orDash(f.Severity), orDash(f.Location), msg)
			if f.Value != nil {
				fmt.Fprintf(w, "            value: %s\n", *f.Value)
			}
			if f.Data != nil {
				fmt.Fprintf(w, "            data:  %s\n", *f.Data)
			}
		}

		verdict := "below threshold"
		switch {
		case r.Score.Exceeded && (r.Application != nil || r.ML != nil):
			verdict = "ALERT (" + result.AlertByRules + ")"
		case r.Score.Exceeded:
			verdict = "ALERT (" + record.DecidedBy + ")"
		}
		fmt.Fprintf(w, "    score %d, threshold %d: %s\n", r.Score.Total, r.Score.Threshold, verdict)
		if o := r.Outbound; o != nil && r.Response != nil {
			// The response's own score (B6 of
			// docs/engine/development-plan-response-rules.md).
			outVerdict := "below threshold"
			if o.Exceeded {
				outVerdict = "ALERT (" + result.AlertByResponse + ")"
			}
			body := r.Response.Body
			if r.Response.Reason != "" {
				body += ": " + r.Response.Reason
			}
			fmt.Fprintf(w, "    response %d, body %s\n    outbound score %d, threshold %d: %s\n", r.Response.Status, body, o.Total, o.Threshold, outVerdict)
		}
		writeProfile(w, r)
		writeML(w, r)

		if e := r.Expectation; e != nil {
			if e.Met {
				fmt.Fprintln(w, "    expectation: met")
			} else {
				failed++
				fmt.Fprintf(w, "    expectation: NOT MET")
				if len(e.Missing) > 0 {
					fmt.Fprintf(w, ", did not match %v", e.Missing)
				}
				if len(e.Unwanted) > 0 {
					fmt.Fprintf(w, ", must not match %v", e.Unwanted)
				}
				if e.MissingLog != "" {
					fmt.Fprintf(w, ", no log line has %q", e.MissingLog)
				}
				if e.UnwantedLog != "" {
					fmt.Fprintf(w, ", a log line has %q", e.UnwantedLog)
				}
				fmt.Fprintln(w)
			}
		}
	}

	if len(out.Requests) > 0 {
		fmt.Fprintf(w, "\n%d requests, %d with an expectation that was not met\n", len(out.Requests), failed)
	}
	writeRecords(w, out.Records)
}

// writeProfile prints the profile part of a request's text.
func writeProfile(w io.Writer, r requestOutput) {
	p := r.Profile
	if p == nil {
		return
	}
	if !p.BodyChecked && r.Application.Name != profile.NoApplication {
		fmt.Fprintln(w, "    profile: the body was not read to its end, so its parameters were not checked")
	}
	switch {
	case len(p.Findings) == 0:
		fmt.Fprintln(w, "    profile: no findings")
	case slices.Contains(r.AlertBy, result.AlertByProfile):
		fmt.Fprintf(w, "    profile: %s: ALERT (%s)\n", count(len(p.Findings), "finding"), result.AlertByProfile)
	case r.Application.Mode == "":
		fmt.Fprintf(w, "    profile: %s, recorded only (no application)\n", count(len(p.Findings), "finding"))
	default:
		fmt.Fprintf(w, "    profile: %s, recorded only (mode %s)\n", count(len(p.Findings), "finding"), r.Application.Mode)
	}
	for _, f := range p.Findings {
		fmt.Fprintf(w, "      %-16s  %-34s  %s\n", f.Kind, result.Printable(f.Location), f.Message)
	}
}

// writeML prints the ML layer's part of a request's text.
func writeML(w io.Writer, r requestOutput) {
	m := r.ML
	if m == nil {
		return
	}
	verdict := "below threshold"
	found := m.Exceeded || len(m.Rules) > 0
	switch {
	case slices.Contains(r.AlertBy, result.AlertByML):
		verdict = "ALERT (" + result.AlertByML + ")"
	case found:
		verdict = "recorded only (mode " + m.Mode + ")"
	}
	if m.Score == nil {
		fmt.Fprintf(w, "    ml %s: no field scored, threshold %.4f\n", m.Model, m.Threshold)
	} else {
		name := ""
		if m.Field.Name != "" {
			name = " " + m.Field.Name
		}
		b64 := ""
		if m.Field.Base64 {
			b64 = ", its base64 text"
		}
		fmt.Fprintf(w, "    ml %s: score %.4f, threshold %.4f: %s; field %s%s%s\n", m.Model, *m.Score, m.Threshold, verdict, m.Field.Location, name, b64)
	}
	if len(m.Grams) > 0 {
		parts := make([]string, len(m.Grams))
		for i, g := range m.Grams {
			parts[i] = fmt.Sprintf("%q %.3f", g.Text, g.Share)
		}
		fmt.Fprintf(w, "      grams: %s\n", strings.Join(parts, ", "))
	}
	if m.Excerpt != "" {
		fmt.Fprintf(w, "      excerpt: %s\n", m.Excerpt)
	}
	for _, h := range m.Rules {
		switch h.Rule {
		case "path":
			fmt.Fprintf(w, "      sensitive path: %s\n", h.Name)
		default:
			fmt.Fprintf(w, "      serialized object: %s, %s, %s, in %s %s\n", h.Format, h.Check, h.Decoding, h.Field.Location, h.Field.Name)
		}
	}
	for _, f := range m.Skipped {
		fmt.Fprintf(w, "      skipped by an exception: %s %s\n", f.Location, f.Name)
	}
	if m.Inspected != result.InspectedComplete {
		fmt.Fprintf(w, "      %s: %s\n", m.Inspected, m.Reason)
	}
	if t := m.Try; t != nil {
		if t.Score == nil {
			fmt.Fprintf(w, "      try %s: no field scored\n", t.Model)
		} else {
			fmt.Fprintf(w, "      try %s: score %.4f, threshold %.4f, exceeded %v\n", t.Model, *t.Score, t.Threshold, t.Exceeded)
		}
	}
}

// writeRecords says where the records of this run went.
func writeRecords(w io.Writer, r *recordsOutput) {
	if r != nil {
		fmt.Fprintf(w, "\nRecords: %d of %d requests written to %s (run %s)\n", r.Written, r.Analysed, r.Dir, r.Run)
	}
}

// startupHint says how to see what a brief startup report leaves out.
const startupHint = "run without -requests"

// count writes n with the word, as "1 finding" or "2 findings".
func count(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return strconv.Itoa(n) + " " + word + "s"
}

func orNone(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
