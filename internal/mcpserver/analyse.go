package mcpserver

// Analyse files, the Test tab's examples and the own rule draft (MA6 and
// MA7 of docs/mcp/development-plan-mcp-2.md). The assistant analyses
// request files of the dashboard's example folder, or requests it sends in
// the call: ids-mcp reads no file of the machine it runs on. An analysis
// made with a token never writes records; it starts only while none runs,
// at most 6 an hour, and replaces the last results on the Analyse files
// page, which say who started it.
//
// The requests of an analysis, of the example folder and of the try are
// test material that may be copied from alerts: their names, paths and
// texts are given inside from_request.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime/multipart"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	// maxAnalyseRequests is how many requests one start_analysis sends.
	maxAnalyseRequests = 1000
	// maxAnalyseText is the longest text of one request or response, as
	// the Test tab takes it.
	maxAnalyseText = 1 << 20
	// cutExample is the cut of an example's text and response.
	cutExample = 2000
	// analyseWait is how long start_analysis waits for the analysis to
	// end before it answers that it runs.
	analyseWait = 60 * time.Second
)

var pseudonymOnly = regexp.MustCompile(`^c-[0-9a-f]{10}$`)

// AnalyseRequest is a request start_analysis sends, as raw text.
type AnalyseRequest struct {
	Name        string `json:"name" jsonschema:"a name for the request, shown in the result"`
	Text        string `json:"text" jsonschema:"the raw HTTP request: the request line, the headers, an empty line and the body; lines may end in LF"`
	Client      string `json:"client,omitempty" jsonschema:"the client's address, for the rules that read it; a documentation address such as 192.0.2.10. A pseudonym can't be analysed"`
	Response    string `json:"response,omitempty" jsonschema:"the raw HTTP response, for the response rules: status line, headers, an empty line, the body"`
	ExpectIDs   []int  `json:"expect_ids,omitempty" jsonschema:"rules that must match it"`
	NoExpectIDs []int  `json:"no_expect_ids,omitempty" jsonschema:"rules that must not match it"`
}

// StartAnalysisIn are the arguments of start_analysis.
type StartAnalysisIn struct {
	Config   string           `json:"config,omitempty" jsonschema:"a configuration of analysis_status's configs, by name; the IDS's own by default"`
	Mix      string           `json:"mix,omitempty" jsonschema:"run a sandbox mix's rules instead, by its id: at every level, for every request, so with no level or app"`
	Level    int              `json:"level,omitempty" jsonschema:"the paranoia level, 1 to 4; 0 or left out for the configuration's"`
	App      string           `json:"app,omitempty" jsonschema:"analyse every request as this application's; left out, each by its Host and path"`
	Folder   []string         `json:"folder,omitempty" jsonschema:"files of the dashboard's example folder, as list_test_examples names them; [\"*\"] for every file"`
	Requests []AnalyseRequest `json:"requests,omitempty" jsonschema:"requests to analyse, at most 1,000"`
}

// AnalysisStatusIn are the arguments of analysis_status.
type AnalysisStatusIn struct {
	Show string `json:"show,omitempty" jsonschema:"which requests to list: all (the default), alerts, no_alerts or unmet (an expectation not met)"`
	Page int    `json:"page,omitempty"`
}

// TryAnalysisIn are the arguments of try_analysis.
type TryAnalysisIn struct {
	App string `json:"app" jsonschema:"the application whose pending changes to try, or global for the changes for every application"`
}

// ExampleIn are the arguments of get_test_example: one of the three.
type ExampleIn struct {
	Example string `json:"example,omitempty" jsonschema:"a built-in example, by its name in list_test_examples"`
	File    string `json:"file,omitempty" jsonschema:"a file of the example folder, by its name in list_test_examples: its requests, 50 a page"`
	OwnRule int    `json:"own_rule,omitempty" jsonschema:"an own rule: a request it matches, made from its conditions"`
	Page    int    `json:"page,omitempty"`
}

// DraftOwnIn are the arguments of draft_own_rule.
type DraftOwnIn struct {
	Rule int      `json:"rule,omitempty" jsonschema:"an own rule to change; left out for a new one"`
	Own  *OwnForm `json:"own" jsonschema:"the rule as the own-rule form gives it; list_own_rules gives the places, tests and severities"`
}

func (s *Server) addAnalyseTools() {
	yes := true
	add := s.tool
	ro := mcp.ToolAnnotations{ReadOnlyHint: true}

	mcp.AddTool(s.mcp, add("analysis_status", "Read Analyse files",
		"Gives Analyse files: the configurations, the example folder's files and the sandbox's mixes an analysis can use, and the last analysis, running or ended, with its summary and its requests, 50 a page. There is one analysis at a time for the whole dashboard; it says who started it.", ro),
		func(ctx context.Context, req *mcp.CallToolRequest, in AnalysisStatusIn) (*mcp.CallToolResult, Result, error) {
			res, err := s.analysisStatus(ctx, in)
			return nil, res, analyseError(err)
		})
	mcp.AddTool(s.mcp, add("start_analysis", "Analyse request files",
		"Analyses many requests at once, as the IDS would: files of the example folder, or requests sent in the call. Start one only when the person asks for it: it replaces the last results on the Analyse files page. It starts only while no analysis runs, at most 6 an hour, never writes records, and waits up to a minute for the result.",
		mcp.ToolAnnotations{DestructiveHint: &yes}),
		func(ctx context.Context, req *mcp.CallToolRequest, in StartAnalysisIn) (*mcp.CallToolResult, Result, error) {
			res, err := s.startAnalysis(ctx, in)
			return nil, res, analyseError(err)
		})
	mcp.AddTool(s.mcp, add("stop_analysis", "Stop an analysis",
		"Stops the analysis that runs, if your token owner's tokens started it; a person's, or another user's assistant's, can't be stopped with a token. The requests analysed until then stay as the result.",
		mcp.ToolAnnotations{DestructiveHint: &yes}),
		func(ctx context.Context, req *mcp.CallToolRequest, in NoArgs) (*mcp.CallToolResult, Result, error) {
			var a map[string]any
			if err := s.d.call(ctx, http.MethodPost, "/api/analyse/stop", nil, struct{}{}, &a); err != nil {
				return nil, nil, analyseError(err)
			}
			return nil, Result{"stopping": a["stopping"], "next": "analysis_status gives what was analysed."}, nil
		})
	mcp.AddTool(s.mcp, add("try_analysis", "Try pending changes on the last analysis",
		"Runs the requests of the last analysis twice: with the IDS's configuration as it is, and with the pending changes of an application (or for every application). Says how many alerts it adds and removes, with examples. It shows what a change that adds detection does, which a preview from the records can't. Changes nothing; counts as heavy.", ro),
		func(ctx context.Context, req *mcp.CallToolRequest, in TryAnalysisIn) (*mcp.CallToolResult, Result, error) {
			if in.App == "" {
				return nil, nil, toolError(fmt.Errorf("app: give an application, or global"))
			}
			to, err := mixTarget(in.App)
			if err != nil {
				return nil, nil, toolError(err)
			}
			res, err := s.shaped(ctx, http.MethodPost, "/api/analyse/try", nil, map[string]string{"object": to},
				shape{fromRequest: []place{{"examples.*.path", cutPath}, {"examples.*.name", maxMixName}}}, 0)
			if err == nil {
				res["next"] = "These are the requests of the last analysis; analysis_status says which files they came from."
			}
			return nil, res, analyseError(err)
		})
}

// analyseError is toolError with Analyse files' own advice: a 409 is an
// analysis that runs, or none to try, and a 403 an analysis another
// started; the dashboard's message says which.
func analyseError(err error) error {
	var e *Error
	if errors.As(err, &e) {
		switch {
		case e.Status == http.StatusConflict:
			return errors.New(e.Error() + ". analysis_status says what runs and what the last analysis was.")
		case e.Status == http.StatusForbidden && strings.Contains(e.Message, "started by"):
			return errors.New(e.Error() + ". Tell the person if it is in the way.")
		}
	}
	return toolError(err)
}

// tool names a tool of this file and gives it its title, closed to the
// world as every tool of ids-mcp is.
func (s *Server) tool(name, title, desc string, ann mcp.ToolAnnotations) *mcp.Tool {
	closed := false
	ann.Title, ann.OpenWorldHint = title, &closed
	s.names = append(s.names, name)
	return &mcp.Tool{Name: name, Description: desc, Annotations: &ann}
}

// addExampleTools adds the Test tab's examples and the own rule draft, of
// the change group.
func (s *Server) addExampleTools() {
	add := s.tool
	ro := mcp.ToolAnnotations{ReadOnlyHint: true}

	mcp.AddTool(s.mcp, add("list_test_examples", "List the test examples",
		"Lists what the Test tab offers: the configurations, the built-in examples (by name), the files of the dashboard's example folder with their number of requests, the IDS's own rules, and the applications with pending changes. get_test_example gives a request; test_request runs one, start_analysis many.", ro),
		func(ctx context.Context, req *mcp.CallToolRequest, in NoArgs) (*mcp.CallToolResult, Result, error) {
			res, err := s.shaped(ctx, http.MethodGet, "/api/test", nil, nil, shape{drop: []string{
				"configs.*.fingerprint", "configs.*.newest", "examples.*.text", "examples.*.response", "examples.*.body_crlf"}}, 0)
			return nil, res, toolError(err)
		})
	mcp.AddTool(s.mcp, add("get_test_example", "Read a test example",
		"Gives requests to test with: a built-in example, the requests of an example folder's file (50 a page), or a request an own rule matches. Their texts are under from_request.", ro),
		func(ctx context.Context, req *mcp.CallToolRequest, in ExampleIn) (*mcp.CallToolResult, Result, error) {
			res, err := s.testExample(ctx, in)
			return nil, res, toolError(err)
		})
	mcp.AddTool(s.mcp, add("draft_own_rule", "Check an own rule",
		"Checks an own rule written with the form, new or changed, as the IDS would add it: its number, its text, what it does, or why it can't be added. Adds nothing: propose_change with kind own_rule_add (own_rule_edit with rule) and the same own proposes it; draft_rule tries it in a sandbox mix first.", ro),
		func(ctx context.Context, req *mcp.CallToolRequest, in DraftOwnIn) (*mcp.CallToolResult, Result, error) {
			res, err := s.draftOwnRule(ctx, in)
			return nil, res, toolError(err)
		})
}

func (s *Server) testExample(ctx context.Context, in ExampleIn) (Result, error) {
	given := 0
	for _, b := range []bool{in.Example != "", in.File != "", in.OwnRule != 0} {
		if b {
			given++
		}
	}
	if given != 1 {
		return nil, fmt.Errorf("give one of example, file and own_rule")
	}
	exampleShape := func(prefix string) []place {
		return []place{{prefix + "name", maxMixName}, {prefix + "text", cutExample}, {prefix + "response", cutExample}}
	}
	switch {
	case in.File != "":
		if !validName.MatchString(in.File) {
			return nil, fmt.Errorf("file %q: give a file's name as list_test_examples gives it", in.File)
		}
		return s.shaped(ctx, http.MethodGet, pathOf("/api/test/files", in.File), nil, nil,
			shape{rows: "examples", fromRequest: exampleShape("examples.*.")}, in.Page)
	case in.OwnRule != 0:
		return s.shaped(ctx, http.MethodGet, pathOf("/api/test/own", strconv.Itoa(in.OwnRule)), nil, nil,
			shape{fromRequest: exampleShape("example.")}, 0)
	}
	var page struct {
		Examples []map[string]any `json:"examples"`
	}
	if err := s.get(ctx, "/api/test", nil, &page); err != nil {
		return nil, err
	}
	i := slices.IndexFunc(page.Examples, func(x map[string]any) bool { return x["name"] == in.Example })
	if i < 0 {
		return nil, fmt.Errorf("example %q: give a name as list_test_examples gives it", in.Example)
	}
	raw, _ := json.Marshal(map[string]any{"example": page.Examples[i]})
	return reshape(raw, shape{fromRequest: exampleShape("example.")}, 0)
}

func (s *Server) draftOwnRule(ctx context.Context, in DraftOwnIn) (Result, error) {
	if in.Own == nil {
		return nil, fmt.Errorf("own: give the rule as the form gives it")
	}
	var a struct {
		Rule  int    `json:"rule"`
		Text  string `json:"text"`
		What  string `json:"what"`
		Error string `json:"error"`
	}
	if err := s.d.call(ctx, http.MethodPost, "/api/own-rules/draft", nil, map[string]any{"rule": in.Rule, "own": in.Own}, &a); err != nil {
		return nil, err
	}
	if a.Error != "" {
		return nil, fmt.Errorf("the rule can't be added: %s", a.Error)
	}
	kind := "own_rule_add"
	if in.Rule != 0 {
		kind = "own_rule_edit"
	}
	var c cuts
	return Result{"rule": a.Rule, "text": c.text(a.Text, cutDraft), "what": a.What,
		"next": fmt.Sprintf("propose_change with kind %s and the same own proposes it, for every application; draft_rule tries it in a sandbox mix first.", kind)}, nil
}

// analysisStatus gives Analyse files' page, with the last analysis's
// requests chosen by show and paged.
func (s *Server) analysisStatus(ctx context.Context, in AnalysisStatusIn) (Result, error) {
	if !slices.Contains([]string{"", "all", "alerts", "no_alerts", "unmet"}, in.Show) {
		return nil, fmt.Errorf("show %q: give all, alerts, no_alerts or unmet", in.Show)
	}
	var raw json.RawMessage
	if err := s.get(ctx, "/api/analyse", nil, &raw); err != nil {
		return nil, err
	}
	var page map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&page); err != nil {
		return nil, fmt.Errorf("the dashboard's answer is not what ids-mcp expects: %v", err)
	}
	delete(page, "write")
	// The job's requests become the result's rows, to be paged.
	rows := []any{}
	if job, ok := page["job"].(map[string]any); ok {
		list, _ := job["rows"].([]any)
		for _, r := range list {
			row, _ := r.(map[string]any)
			exp, _ := row["expectation"].(map[string]any)
			switch in.Show {
			case "alerts":
				if row["alert"] != true {
					continue
				}
			case "no_alerts":
				if row["alert"] == true {
					continue
				}
			case "unmet":
				if exp == nil || exp["met"] == true {
					continue
				}
			}
			rows = append(rows, row)
		}
		delete(job, "rows")
		if job["running"] == true {
			page["next"] = "The analysis runs; ask again in a little while."
		}
	} else {
		page["job"] = nil
	}
	page["rows"] = rows
	b, _ := json.Marshal(page)
	return reshape(b, shape{rows: "rows", fromRequest: []place{{"rows.*.name", maxMixName}, {"rows.*.method", cutText}, {"rows.*.path", cutPath}}}, in.Page)
}

func (s *Server) startAnalysis(ctx context.Context, in StartAnalysisIn) (Result, error) {
	if len(in.Folder) == 0 && len(in.Requests) == 0 {
		return nil, fmt.Errorf("give files of the example folder, or requests")
	}
	if len(in.Requests) > maxAnalyseRequests {
		return nil, fmt.Errorf("requests: at most %d in one analysis", maxAnalyseRequests)
	}
	if in.Mix != "" {
		if err := (MixIn{in.Mix}).check(); err != nil {
			return nil, err
		}
	}
	if err := checkApp(in.App); err != nil {
		return nil, err
	}
	for _, f := range in.Folder {
		if f != "*" && !validName.MatchString(f) {
			return nil, fmt.Errorf("folder: %q is not a file's name as list_test_examples gives it", f)
		}
	}
	var file []byte
	if len(in.Requests) > 0 {
		var err error
		if file, err = requestFile(in.Requests); err != nil {
			return nil, err
		}
	}
	var page struct {
		Configs []struct {
			Index int    `json:"index"`
			Name  string `json:"name"`
			IDS   bool   `json:"ids"`
		} `json:"configs"`
	}
	if err := s.get(ctx, "/api/analyse", nil, &page); err != nil {
		return nil, err
	}
	index, names := -1, []string{}
	for _, c := range page.Configs {
		names = append(names, c.Name)
		if in.Config == "" && c.IDS || in.Config != "" && c.Name == in.Config {
			index = c.Index
		}
	}
	if index < 0 {
		if in.Config == "" {
			return nil, fmt.Errorf("the dashboard has no IDS configuration to analyse with; give config, one of %s", strings.Join(names, ", "))
		}
		return nil, fmt.Errorf("config %q: give one of %s", in.Config, strings.Join(names, ", "))
	}

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	mw.WriteField("config", strconv.Itoa(index))
	if in.Level != 0 {
		mw.WriteField("level", strconv.Itoa(in.Level))
	}
	if in.App != "" {
		mw.WriteField("application", in.App)
	}
	if in.Mix != "" {
		mw.WriteField("mix", in.Mix)
	}
	for _, f := range in.Folder {
		mw.WriteField("folder", f)
	}
	if file != nil {
		fw, _ := mw.CreateFormFile("files", "assistant.json")
		fw.Write(file)
	}
	mw.Close()
	var started struct {
		ID string `json:"id"`
	}
	if err := s.d.call(ctx, http.MethodPost, "/api/analyse", nil, formBody{mw.FormDataContentType(), body.Bytes()}, &started); err != nil {
		return nil, err
	}

	// Wait for it, a little.
	wait := s.analyseWait
	if wait == 0 {
		wait = analyseWait
	}
	for end := time.Now().Add(wait); ; {
		var now struct {
			Job *struct {
				ID      string `json:"id"`
				Running bool   `json:"running"`
				Done    int    `json:"done"`
				Total   int    `json:"total"`
			} `json:"job"`
		}
		if err := s.get(ctx, "/api/analyse", nil, &now); err != nil {
			return nil, err
		}
		switch {
		case now.Job == nil || now.Job.ID != started.ID:
			return Result{"id": started.ID, "note": "another analysis has replaced it already"}, nil
		case !now.Job.Running:
			res, err := s.analysisStatus(ctx, AnalysisStatusIn{})
			if err == nil {
				res["next"] = "analysis_status lists the requests by alerts or unmet expectations; try_analysis tries pending changes on them."
			}
			return res, err
		case time.Now().After(end):
			return Result{"id": started.ID, "running": true, "done": now.Job.Done, "total": now.Job.Total,
				"next": "The analysis runs; analysis_status gives the result when it ends."}, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// requestFile writes requests as a request file of Analyse files: a JSON
// list of requests with their method, target, version, headers and body
// (docs/engine: the file format of ids-offline). The dashboard checks it
// as it checks any file.
func requestFile(reqs []AnalyseRequest) ([]byte, error) {
	type response struct {
		Status  int        `json:"status,omitempty"`
		Version string     `json:"version,omitempty"`
		Headers [][]string `json:"headers"`
		Body    string     `json:"body,omitempty"`
	}
	type example struct {
		Name        string     `json:"name"`
		Method      string     `json:"method"`
		URI         string     `json:"uri"`
		Version     *string    `json:"version"`
		Headers     [][]string `json:"headers"`
		Body        string     `json:"body,omitempty"`
		RemoteAddr  string     `json:"remote_addr,omitempty"`
		ExpectIDs   []int      `json:"expect_ids,omitempty"`
		NoExpectIDs []int      `json:"no_expect_ids,omitempty"`
		Response    *response  `json:"response,omitempty"`
	}
	list := []example{}
	for i, r := range reqs {
		where := fmt.Sprintf("request %d (%q)", i+1, r.Name)
		if strings.TrimSpace(r.Name) == "" || len(r.Name) > maxMixName {
			return nil, fmt.Errorf("request %d: give a name of at most %d bytes", i+1, maxMixName)
		}
		if len(r.Text) > maxAnalyseText || len(r.Response) > maxAnalyseText {
			return nil, fmt.Errorf("%s: a request or a response is at most 1 MB", where)
		}
		if pseudonymOnly.MatchString(r.Client) {
			return nil, fmt.Errorf("%s: client %s is a pseudonym, which an analysis can't turn back into an address; leave it out or give a documentation address such as 192.0.2.10", where, r.Client)
		}
		first, headers, body, err := splitHTTP(r.Text)
		if err != nil {
			return nil, fmt.Errorf("%s: %v", where, err)
		}
		parts := strings.Split(first, " ")
		if (len(parts) != 2 && len(parts) != 3) || slices.Contains(parts, "") {
			return nil, fmt.Errorf("%s: a request line is a method, a target and a version, separated by single spaces, such as GET /search?q=1 HTTP/1.1", where)
		}
		version := ""
		if len(parts) == 3 {
			version = parts[2]
		}
		ex := example{Name: r.Name, Method: parts[0], URI: parts[1], Version: &version, Headers: headers, Body: body,
			RemoteAddr: r.Client, ExpectIDs: r.ExpectIDs, NoExpectIDs: r.NoExpectIDs}
		if r.Response != "" {
			first, headers, body, err := splitHTTP(r.Response)
			if err != nil {
				return nil, fmt.Errorf("%s, its response: %v", where, err)
			}
			v, code, _ := strings.Cut(first, " ")
			code, _, _ = strings.Cut(code, " ")
			status, err := strconv.Atoi(code)
			if err != nil || status < 100 || status > 999 || !strings.HasPrefix(v, "HTTP/") {
				return nil, fmt.Errorf("%s: a response starts with a status line such as HTTP/1.1 200 OK", where)
			}
			ex.Response = &response{Status: status, Version: v, Headers: headers, Body: body}
		}
		list = append(list, ex)
	}
	return json.Marshal(list)
}

// splitHTTP splits a raw HTTP message into its first line, its headers
// and its body, as the Test tab reads one: empty lines before it are
// skipped, a header is "Name: value" with the spaces around the value
// left out, and the body is everything after the first empty line.
func splitHTTP(text string) (string, [][]string, string, error) {
	rest := strings.TrimLeft(text, "\r\n")
	var lines []string
	for rest != "" {
		line, after, more := strings.Cut(rest, "\n")
		line = strings.TrimSuffix(line, "\r")
		rest = after
		if !more {
			rest = ""
		}
		if line == "" {
			break
		}
		lines = append(lines, line)
	}
	if len(lines) == 0 {
		return "", nil, "", fmt.Errorf("it is empty: write a first line such as GET / HTTP/1.1")
	}
	headers := [][]string{}
	for n, h := range lines[1:] {
		name, value, ok := strings.Cut(h, ":")
		if !ok || name == "" || strings.ContainsAny(name, " \t") {
			return "", nil, "", fmt.Errorf("line %d: a header is Name: value", n+2)
		}
		headers = append(headers, []string{name, strings.Trim(value, " \t")})
	}
	return lines[0], headers, rest, nil
}
