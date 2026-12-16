package mcpserver

// The sandbox (MA5 of docs/mcp/development-plan-mcp-2.md): the assistant
// works in its token owner's sandbox, as the Sandbox page does. Its mixes
// are marked as made by the assistant; it changes and deletes only those,
// and copies a person's mix to change it. A run, a trace and a draft count
// as heavy (60 an hour); proposals from a mix are a token's proposals.
//
// A mix's requests are test material, but they may be copied from alerts:
// their names and texts, and what a run or a trace read from them, are
// given inside from_request.

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// The cuts of a mix's texts.
const (
	cutMixText  = 2000 // a request's text or response in get_mix
	cutDraft    = 4000 // a draft rule's text
	cutValue    = 300  // a value a rule tested, in a trace
	maxTraceVal = 50   // values of one rule's trace
)

var validMixID = regexp.MustCompile(`^[0-9a-f]{12}$`)

// MixIn names a mix.
type MixIn struct {
	Mix string `json:"mix" jsonschema:"the mix's id, as list_mixes gives it"`
}

func (in MixIn) check() error {
	if !validMixID.MatchString(in.Mix) {
		return fmt.Errorf("mix %q: give a mix's id, as list_mixes gives it", in.Mix)
	}
	return nil
}

func mixPath(id string, parts ...string) string {
	return pathOf(append([]string{"/api/sandbox", id}, parts...)...)
}

// MixOut is a mix as get_mix gives it.
type MixOut struct {
	ID         string              `json:"id"`
	Name       string              `json:"name"`
	Config     string              `json:"config" jsonschema:"the configuration of the Test tab it runs on"`
	Pending    bool                `json:"pending,omitempty" jsonschema:"it runs with the pending changes for every application"`
	Mine       bool                `json:"made_by_the_assistant" jsonschema:"made with an access token: you may change and delete it; copy a person's mix to change it"`
	Via        string              `json:"via,omitempty"`
	ChangedVia string              `json:"changed_via,omitempty" jsonschema:"the token of its latest change; empty when a person made it"`
	Updated    string              `json:"updated"`
	Threshold  int                 `json:"threshold,omitempty" jsonschema:"the inbound threshold the mix runs with; 0 keeps the configuration's"`
	Settings   map[string]string   `json:"settings,omitempty" jsonschema:"CRS settings the mix changes"`
	Skips      map[string][]string `json:"skips,omitempty" jsonschema:"places each rule skips, by rule"`
	Rules      []int               `json:"rules" jsonschema:"the detection rules of the mix; the rules that are not detection always run"`
	Drafts     []MixDraft          `json:"drafts" jsonschema:"rules written only in this mix; never applied"`
	Requests   []MixRequestOut     `json:"requests"`
	Cut        []string            `json:"cut,omitempty"`
}

// MixDraft is a draft rule of a mix.
type MixDraft struct {
	ID   int    `json:"id"`
	Text string `json:"text"`
}

// MixRequestOut is a request of a mix.
type MixRequestOut struct {
	Number      int    `json:"number" jsonschema:"give it to trace_mix_request"`
	Client      string `json:"client,omitempty"`
	Expect      string `json:"expect,omitempty" jsonschema:"alert, no alert, or nothing expected of the score"`
	ExpectIDs   []int  `json:"expect_ids,omitempty" jsonschema:"rules that must match"`
	NoExpectIDs []int  `json:"no_expect_ids,omitempty" jsonschema:"rules that must not match"`
	FromRequest struct {
		Name     string `json:"name"`
		Text     string `json:"text"`
		Response string `json:"response,omitempty"`
	} `json:"from_request"`
}

type dashMix struct {
	ID         string              `json:"id"`
	Name       string              `json:"name"`
	Config     string              `json:"config"`
	Pending    bool                `json:"pending"`
	Rules      []int               `json:"rules"`
	Drafts     []MixDraft          `json:"drafts"`
	Threshold  int                 `json:"threshold"`
	Settings   map[string]string   `json:"settings"`
	Skips      map[string][]string `json:"skips"`
	Updated    string              `json:"updated"`
	Via        string              `json:"via"`
	ChangedVia string              `json:"changed_via"`
	Requests   []struct {
		Name        string `json:"name"`
		Text        string `json:"text"`
		Client      string `json:"client"`
		Response    string `json:"response"`
		Expect      string `json:"expect"`
		ExpectIDs   []int  `json:"expect_ids"`
		NoExpectIDs []int  `json:"no_expect_ids"`
	} `json:"requests"`
}

// MixSummary is what make_mix, edit_mix and draft_rule give.
type MixSummary struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Config   string   `json:"config"`
	Rules    int      `json:"rules"`
	Drafts   int      `json:"drafts"`
	Requests int      `json:"requests"`
	Updated  string   `json:"updated"`
	Changed  []string `json:"changed,omitempty"`
	Next     string   `json:"next,omitempty"`
}

func summaryOf(m map[string]any) MixSummary {
	n := func(k string) int {
		l, _ := m[k].([]any)
		return len(l)
	}
	str := func(k string) string {
		v, _ := m[k].(string)
		return v
	}
	return MixSummary{ID: str("id"), Name: str("name"), Config: str("config"), Rules: n("rules"), Drafts: n("drafts"), Requests: n("requests"), Updated: str("updated")}
}

// MakeMixIn are the arguments of make_mix.
type MakeMixIn struct {
	Name   string `json:"name,omitempty" jsonschema:"a name of at most 80 characters; a copy without one is named after the mix copied"`
	From   string `json:"from,omitempty" jsonschema:"ids (the rules the configuration runs at its level, the default), empty, file:942 (every rule of one CRS file), or copy:ID (a copy of a mix, a person's too)"`
	Config string `json:"config,omitempty" jsonschema:"a configuration of list_mixes' configs; the IDS's own by default"`
}

// EditMixIn are the arguments of edit_mix.
type EditMixIn struct {
	Mix            string              `json:"mix"`
	Name           string              `json:"name,omitempty"`
	AddRules       []int               `json:"add_rules,omitempty" jsonschema:"detection rules to add, as mix_catalogue lists them"`
	RemoveRules    []int               `json:"remove_rules,omitempty"`
	AddFile        string              `json:"add_file,omitempty" jsonschema:"add every detection rule of one CRS file, such as 942"`
	Threshold      *int                `json:"threshold,omitempty" jsonschema:"the inbound threshold to run with; 0 for the configuration's"`
	Pending        *bool               `json:"pending,omitempty" jsonschema:"run with the pending changes for every application (the IDS's configuration only)"`
	Settings       map[string]string   `json:"settings,omitempty" jsonschema:"CRS settings to set, by name as list_mixes gives them; an empty value takes one back"`
	Skips          map[string][]string `json:"skips,omitempty" jsonschema:"places a rule skips, by rule number, such as {\"942100\": [\"ARGS:q\"]}; an empty list takes them back"`
	AddRequests    []MixRequestIn      `json:"add_requests,omitempty"`
	RemoveRequests []string            `json:"remove_requests,omitempty" jsonschema:"names of requests to take out"`
	RemoveDrafts   []int               `json:"remove_drafts,omitempty"`
}

// MixRequestIn is a request to add to a mix.
type MixRequestIn struct {
	Name        string `json:"name" jsonschema:"a name of at most 80 characters, unique in the mix"`
	Text        string `json:"text" jsonschema:"the raw HTTP request: request line, headers, an empty line, the body"`
	Client      string `json:"client,omitempty" jsonschema:"the client's address (one of the documentation ranges, such as 192.0.2.10) or a client's pseudonym"`
	Response    string `json:"response,omitempty" jsonschema:"the raw HTTP response, for the response rules"`
	Expect      string `json:"expect,omitempty" jsonschema:"alert or no alert"`
	ExpectIDs   []int  `json:"expect_ids,omitempty"`
	NoExpectIDs []int  `json:"no_expect_ids,omitempty"`
}

// CatalogueIn are the arguments of mix_catalogue.
type CatalogueIn struct {
	Mix   string `json:"mix"`
	Group string `json:"group,omitempty" jsonschema:"only the rules of one CRS file, such as 942, or own"`
	Kind  string `json:"kind,omitempty" jsonschema:"only rules of one kind: mixable (detection rules a mix may hold), always (rules that always run: setup, exceptions, the score) or not loaded"`
	Page  int    `json:"page,omitempty"`
}

// TraceIn are the arguments of trace_mix_request.
type TraceIn struct {
	Mix     string `json:"mix"`
	Request int    `json:"request" jsonschema:"the request's number, as get_mix gives it, from 1"`
	Rule    int    `json:"rule,omitempty" jsonschema:"a rule whose test to show in full: the values it tested and which matched"`
}

// DraftIn are the arguments of draft_rule.
type DraftIn struct {
	Mix  string   `json:"mix"`
	Rule int      `json:"rule,omitempty" jsonschema:"a draft of the mix to replace; none for a new draft"`
	Own  *OwnForm `json:"own,omitempty" jsonschema:"the rule as the own-rule form gives it (list_own_rules gives the places, tests and severities)"`
	Text string   `json:"text,omitempty" jsonschema:"or the rule as text, with its number, written with the actions own rules allow; one the form can't write stays in the sandbox and can't be proposed with a token"`
}

// MixChangesIn are the arguments of mix_changes.
type MixChangesIn struct {
	Mix   string `json:"mix"`
	To    string `json:"to" jsonschema:"the application the changes are for, or global for every application"`
	Group string `json:"group,omitempty" jsonschema:"only one group: off, on, skip, setting or draft"`
	Page  int    `json:"page,omitempty"`
}

var mixGroups = []string{"off", "on", "skip", "setting", "draft"}

// ProposeMixIn are the arguments of propose_mix_changes.
type ProposeMixIn struct {
	Mix    string   `json:"mix"`
	To     string   `json:"to" jsonschema:"as for mix_changes"`
	Keys   []string `json:"keys" jsonschema:"the changes to propose, by their key in mix_changes"`
	Reason string   `json:"reason" jsonschema:"why: what the mix showed, for the person who applies, at most 1,000 characters"`
	Broad  bool     `json:"broad,omitempty" jsonschema:"say true to propose broad changes among them: a rule off, a setting"`
}

func (s *Server) addSandboxTools() {
	no, yes, closed := false, true, false
	ro := &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: &closed}
	add := func(name, title, desc string, ann mcp.ToolAnnotations) *mcp.Tool {
		ann.Title, ann.OpenWorldHint = title, &closed
		t := &mcp.Tool{Name: name, Description: desc, Annotations: &ann}
		s.names = append(s.names, name)
		return t
	}
	roTool := func(name, title, desc string) *mcp.Tool { a := *ro; return add(name, title, desc, a) }

	mcp.AddTool(s.mcp, roTool("list_mixes", "List the sandbox's mixes",
		"Lists the mixes of the sandbox: sets of rules with requests, run with nothing of the IDS changed. They are your token owner's; those made with a token are the assistant's. Also the configurations a mix can run on and the CRS settings it may change."),
		func(ctx context.Context, req *mcp.CallToolRequest, in NoArgs) (*mcp.CallToolResult, Result, error) {
			res, err := s.shaped(ctx, http.MethodGet, "/api/sandbox", nil, nil, shape{drop: []string{"configs.*.fingerprint", "configs.*.newest"}}, 0)
			return nil, res, mixError(err)
		})
	mcp.AddTool(s.mcp, roTool("get_mix", "Read a mix", "Gives a mix: its rules, settings, skips, drafts and requests, numbered for trace_mix_request."),
		func(ctx context.Context, req *mcp.CallToolRequest, in MixIn) (*mcp.CallToolResult, MixOut, error) {
			out, err := s.getMix(ctx, in)
			return nil, out, mixError(err)
		})
	mcp.AddTool(s.mcp, add("make_mix", "Make a mix",
		"Makes a mix in the sandbox, marked as the assistant's: from the IDS's rules, empty, one CRS file's rules, or a copy of another mix. To change a person's mix, copy it.",
		mcp.ToolAnnotations{DestructiveHint: &no}),
		func(ctx context.Context, req *mcp.CallToolRequest, in MakeMixIn) (*mcp.CallToolResult, MixSummary, error) {
			var m map[string]any
			err := s.d.call(ctx, http.MethodPost, "/api/sandbox", nil, in, &m)
			if err != nil {
				return nil, MixSummary{}, mixError(err)
			}
			out := summaryOf(m)
			out.Next = "Add requests and rules with edit_mix, then run_mix."
			return nil, out, nil
		})
	mcp.AddTool(s.mcp, add("edit_mix", "Change a mix",
		"Changes a mix the assistant made: its name, rules, threshold, settings, skips, requests and drafts. A mix changed on the page since you read it is not overwritten: read it again. A person's mix can't be changed: copy it with make_mix.",
		mcp.ToolAnnotations{DestructiveHint: &no}),
		func(ctx context.Context, req *mcp.CallToolRequest, in EditMixIn) (*mcp.CallToolResult, MixSummary, error) {
			out, err := s.editMix(ctx, in)
			return nil, out, mixError(err)
		})
	mcp.AddTool(s.mcp, add("delete_mix", "Delete a mix", "Deletes a mix the assistant made. A person's mix can't be deleted with a token.",
		mcp.ToolAnnotations{DestructiveHint: &yes}),
		func(ctx context.Context, req *mcp.CallToolRequest, in MixIn) (*mcp.CallToolResult, Result, error) {
			if err := in.check(); err != nil {
				return nil, nil, mixError(err)
			}
			var raw json.RawMessage
			if err := s.d.call(ctx, http.MethodDelete, mixPath(in.Mix), nil, nil, &raw); err != nil {
				return nil, nil, mixError(err)
			}
			return nil, Result{"deleted": in.Mix}, nil
		})
	mcp.AddTool(s.mcp, roTool("mix_catalogue", "List the rules a mix can hold",
		"Lists the rules of a mix's configuration, 50 a page: the detection rules a mix may hold (mixable) and those that always run, with their file and level; the mix's drafts; and the own-rule form's places, tests and severities."),
		func(ctx context.Context, req *mcp.CallToolRequest, in CatalogueIn) (*mcp.CallToolResult, Result, error) {
			res, err := s.mixCatalogue(ctx, in)
			return nil, res, mixError(err)
		})
	mcp.AddTool(s.mcp, roTool("run_mix", "Run a mix",
		"Runs every request of a mix with its rules and, beside it, as the IDS runs it now; says whether each gave what it should, and how often each rule matched (alone: no other rule of the mix matched), the rules that matched first. Changes nothing. Counts as heavy: 60 runs, traces and drafts an hour."),
		func(ctx context.Context, req *mcp.CallToolRequest, in MixIn) (*mcp.CallToolResult, Result, error) {
			res, err := s.runMix(ctx, in)
			return nil, res, mixError(err)
		})
	mcp.AddTool(s.mcp, roTool("trace_mix_request", "Trace a request of a mix",
		"Runs one request of a mix with a trace: what each rule of the mix did, the score it added, and what matched. Give rule to see the values that rule tested. Counts as heavy."),
		func(ctx context.Context, req *mcp.CallToolRequest, in TraceIn) (*mcp.CallToolResult, Result, error) {
			res, err := s.traceMixRequest(ctx, in)
			return nil, res, mixError(err)
		})
	mcp.AddTool(s.mcp, add("draft_rule", "Write a draft rule in a mix",
		"Writes a rule into a mix, where it runs with the mix's rules: with the own-rule form, which can later be proposed, or as SecLang text, which stays in the sandbox. Checks it first and says why it can't be kept, if it can't. Counts as heavy.",
		mcp.ToolAnnotations{DestructiveHint: &no}),
		func(ctx context.Context, req *mcp.CallToolRequest, in DraftIn) (*mcp.CallToolResult, Result, error) {
			res, err := s.draftRule(ctx, in)
			return nil, res, mixError(err)
		})
	mcp.AddTool(s.mcp, roTool("mix_changes", "List the changes a mix gives",
		"Lists the changes that would make an application (or every application) run as the mix does: rules off or on, skips, settings, and the mix's drafts as own rules, 50 a page, skips, settings and drafts first. A mix of a few rules gives a rule off for every rule it leaves out: propose only the changes you mean. Each has a key for propose_mix_changes; cannot says why you may not propose it. Counts as heavy."),
		func(ctx context.Context, req *mcp.CallToolRequest, in MixChangesIn) (*mcp.CallToolResult, Result, error) {
			res, err := s.mixChanges(ctx, in)
			return nil, res, mixError(err)
		})
	mcp.AddTool(s.mcp, add("propose_mix_changes", "Propose a mix's changes",
		"Proposes chosen changes of mix_changes, with a reason. Each waits as a proposal for a person, who sees the IDS's preview and applies it or turns it down (ask_to_apply gives them the page). Broad changes need broad: true. Check them with preview_change first where you can.",
		mcp.ToolAnnotations{DestructiveHint: &no}),
		func(ctx context.Context, req *mcp.CallToolRequest, in ProposeMixIn) (*mcp.CallToolResult, Result, error) {
			if err := (MixIn{in.Mix}).check(); err != nil {
				return nil, nil, mixError(err)
			}
			to, err := mixTarget(in.To)
			if err != nil {
				return nil, nil, mixError(err)
			}
			if strings.TrimSpace(in.Reason) == "" {
				return nil, nil, mixError(fmt.Errorf("reason: say what the mix showed; the person who applies reads it"))
			}
			res, err := s.shaped(ctx, http.MethodPost, mixPath(in.Mix, "propose"), nil,
				map[string]any{"to": to, "keys": in.Keys, "reason": in.Reason, "broad": in.Broad}, shape{}, 0)
			if err == nil {
				res["next"] = "These wait as proposals. A person applies them or turns them down on the dashboard; ask_to_apply gives them the page."
			}
			return nil, res, mixError(err)
		})
}

// maxMixName is the longest name of a mix or a request.
const maxMixName = 80

// mixError is toolError with the sandbox's own advice: a person's mix is
// copied, and a mix changed since it was read is read again.
func mixError(err error) error {
	var e *Error
	if errors.As(err, &e) {
		switch {
		case e.Status == http.StatusForbidden && strings.Contains(e.Message, "is a person's"):
			return errors.New(e.Error())
		case e.Status == http.StatusConflict:
			return errors.New(e.Error() + ". Read the mix again with get_mix, or list_mixes, then make your change.")
		}
	}
	return toolError(err)
}

func mixTarget(to string) (string, error) {
	if to == "" || to == "global" {
		return "global", nil
	}
	if to == "none" || checkApp(to) != nil {
		return "", fmt.Errorf("to %q: give an application as list_applications names it, or global", to)
	}
	return "app:" + to, nil
}

func (s *Server) getMix(ctx context.Context, in MixIn) (MixOut, error) {
	if err := in.check(); err != nil {
		return MixOut{}, err
	}
	var d dashMix
	if err := s.get(ctx, mixPath(in.Mix), nil, &d); err != nil {
		return MixOut{}, err
	}
	var c cuts
	out := MixOut{ID: d.ID, Name: d.Name, Config: d.Config, Pending: d.Pending, Mine: d.Via != "", Via: d.Via, ChangedVia: d.ChangedVia,
		Updated: d.Updated, Threshold: d.Threshold, Settings: d.Settings, Skips: d.Skips, Rules: nonNil(d.Rules), Drafts: []MixDraft{}, Requests: []MixRequestOut{}}
	for _, x := range d.Drafts {
		out.Drafts = append(out.Drafts, MixDraft{ID: x.ID, Text: c.text(x.Text, cutDraft)})
	}
	for i, x := range d.Requests {
		r := MixRequestOut{Number: i + 1, Client: x.Client, Expect: x.Expect, ExpectIDs: x.ExpectIDs, NoExpectIDs: x.NoExpectIDs}
		r.FromRequest.Name = c.text(x.Name, maxMixName)
		r.FromRequest.Text = c.text(x.Text, cutMixText)
		r.FromRequest.Response = c.text(x.Response, cutMixText)
		out.Requests = append(out.Requests, r)
	}
	fit(&c, func() int { return jsonSize(out) }, func() bool {
		if len(out.Requests) == 0 {
			return false
		}
		out.Requests = out.Requests[:len(out.Requests)-1]
		return true
	})
	out.Cut = c.list()
	if c.texts {
		out.Cut = append(out.Cut, fmt.Sprintf("a request's text and response at %d bytes, a draft at %d", cutMixText, cutDraft))
	}
	return out, nil
}

// editMix changes the rules through the Rules route, which checks them
// against the catalogue, then the rest of the mix with one save that is
// refused when the mix changed since it was read.
func (s *Server) editMix(ctx context.Context, in EditMixIn) (MixSummary, error) {
	if err := (MixIn{in.Mix}).check(); err != nil {
		return MixSummary{}, err
	}
	var changed []string
	var last map[string]any
	if len(in.AddRules) > 0 || len(in.RemoveRules) > 0 || in.AddFile != "" {
		var a struct {
			Mix   map[string]any `json:"mix"`
			Added int            `json:"added"`
		}
		if err := s.d.call(ctx, http.MethodPost, mixPath(in.Mix, "rules"), nil, map[string]any{"add": in.AddRules, "remove": in.RemoveRules, "file": in.AddFile}, &a); err != nil {
			return MixSummary{}, err
		}
		last = a.Mix
		changed = append(changed, fmt.Sprintf("rules: %d added, %d asked to be taken out", a.Added, len(in.RemoveRules)))
	}
	rest := in.Name != "" || in.Threshold != nil || in.Pending != nil || len(in.Settings) > 0 || len(in.Skips) > 0 ||
		len(in.AddRequests) > 0 || len(in.RemoveRequests) > 0 || len(in.RemoveDrafts) > 0
	if rest {
		m, err := s.rawMix(ctx, in.Mix)
		if err != nil {
			return MixSummary{}, err
		}
		if in.Name != "" {
			m["name"] = in.Name
			changed = append(changed, "name")
		}
		if in.Threshold != nil {
			m["threshold"] = *in.Threshold
			changed = append(changed, "threshold")
		}
		if in.Pending != nil {
			m["pending"] = *in.Pending
			changed = append(changed, "pending")
		}
		if len(in.Settings) > 0 {
			set, _ := m["settings"].(map[string]any)
			if set == nil {
				set = map[string]any{}
			}
			for _, k := range slices.Sorted(maps.Keys(in.Settings)) {
				if in.Settings[k] == "" {
					delete(set, k)
				} else {
					set[k] = in.Settings[k]
				}
			}
			m["settings"] = set
			changed = append(changed, "settings")
		}
		if len(in.Skips) > 0 {
			sk, _ := m["skips"].(map[string]any)
			if sk == nil {
				sk = map[string]any{}
			}
			for k, v := range in.Skips {
				if len(v) == 0 {
					delete(sk, k)
				} else {
					sk[k] = v
				}
			}
			m["skips"] = sk
			changed = append(changed, "skips")
		}
		reqs, _ := m["requests"].([]any)
		if len(in.RemoveRequests) > 0 {
			before := len(reqs)
			reqs = slices.DeleteFunc(reqs, func(x any) bool {
				r, _ := x.(map[string]any)
				name, _ := r["name"].(string)
				return slices.Contains(in.RemoveRequests, name)
			})
			if before-len(reqs) != len(in.RemoveRequests) {
				return MixSummary{}, fmt.Errorf("remove_requests: %d of the %d names are not requests of the mix; get_mix lists them", len(in.RemoveRequests)-(before-len(reqs)), len(in.RemoveRequests))
			}
			changed = append(changed, fmt.Sprintf("%d requests taken out", before-len(reqs)))
		}
		for _, q := range in.AddRequests {
			reqs = append(reqs, map[string]any{"name": q.Name, "text": q.Text, "client": q.Client, "response": q.Response,
				"expect": q.Expect, "expect_ids": q.ExpectIDs, "no_expect_ids": q.NoExpectIDs})
		}
		if len(in.AddRequests) > 0 {
			changed = append(changed, fmt.Sprintf("%d requests added", len(in.AddRequests)))
		}
		m["requests"] = reqs
		if len(in.RemoveDrafts) > 0 {
			drafts, _ := m["drafts"].([]any)
			before := len(drafts)
			drafts = slices.DeleteFunc(drafts, func(x any) bool {
				d, _ := x.(map[string]any)
				n, _ := d["id"].(json.Number)
				id, _ := n.Int64()
				return slices.Contains(in.RemoveDrafts, int(id))
			})
			m["drafts"] = drafts
			changed = append(changed, fmt.Sprintf("%d drafts taken out", before-len(drafts)))
		}
		if last, err = s.saveMix(ctx, in.Mix, m); err != nil {
			return MixSummary{}, err
		}
	}
	if last == nil {
		return MixSummary{}, fmt.Errorf("give something to change")
	}
	out := summaryOf(last)
	out.Changed = changed
	out.Next = "run_mix runs it."
	return out, nil
}

// rawMix reads a mix as it is, every field kept, to save it back.
func (s *Server) rawMix(ctx context.Context, id string) (map[string]any, error) {
	var raw json.RawMessage
	if err := s.get(ctx, mixPath(id), nil, &raw); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("the dashboard's answer is not what ids-mcp expects: %v", err)
	}
	return m, nil
}

// saveMix saves a mix with the time it was read, so that a change made
// since is not overwritten (the dashboard answers 409).
func (s *Server) saveMix(ctx context.Context, id string, m map[string]any) (map[string]any, error) {
	var saved map[string]any
	if err := s.d.call(ctx, http.MethodPut, mixPath(id), nil, m, &saved); err != nil {
		return nil, err
	}
	return saved, nil
}

func (s *Server) mixCatalogue(ctx context.Context, in CatalogueIn) (Result, error) {
	if err := (MixIn{in.Mix}).check(); err != nil {
		return nil, err
	}
	var raw json.RawMessage
	if err := s.get(ctx, mixPath(in.Mix, "catalogue"), nil, &raw); err != nil {
		return nil, err
	}
	if in.Kind != "" && !slices.Contains([]string{"mixable", "always", "not loaded"}, in.Kind) {
		return nil, fmt.Errorf("kind %q: give mixable, always or not loaded", in.Kind)
	}
	if in.Group != "" || in.Kind != "" {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, fmt.Errorf("the dashboard's answer is not what ids-mcp expects: %v", err)
		}
		var rules []map[string]any
		json.Unmarshal(m["rules"], &rules)
		rules = slices.DeleteFunc(rules, func(r map[string]any) bool {
			return in.Group != "" && r["group"] != in.Group || in.Kind != "" && r["kind"] != in.Kind
		})
		m["rules"], _ = json.Marshal(nonNil(rules))
		raw, _ = json.Marshal(m)
	}
	return reshape(raw, shape{rows: "rules", long: []place{{"drafts.*.text", cutDraft}}, fromRequest: []place{{"drafts.*.request", cutMixText}}}, in.Page)
}

func (s *Server) runMix(ctx context.Context, in MixIn) (Result, error) {
	if err := in.check(); err != nil {
		return nil, err
	}
	var raw json.RawMessage
	if err := s.d.call(ctx, http.MethodPost, mixPath(in.Mix, "run"), nil, struct{}{}, &raw); err != nil {
		return nil, err
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("the dashboard's answer is not what ids-mcp expects: %v", err)
	}
	// The rules that matched first, most often first, so that the cut
	// of a long list drops rules that never matched.
	dec := json.NewDecoder(bytes.NewReader(m["counts"]))
	dec.UseNumber()
	var counts []map[string]any
	dec.Decode(&counts)
	matched := func(c map[string]any) int64 {
		n, _ := c["matched"].(json.Number).Int64()
		return n
	}
	slices.SortStableFunc(counts, func(a, b map[string]any) int { return cmp.Compare(matched(b), matched(a)) })
	m["counts"], _ = json.Marshal(nonNil(counts))
	raw, _ = json.Marshal(m)
	return reshape(raw, shape{fromRequest: []place{{"rows.*.name", maxMixName}, {"rows.*.error", cutText}}}, 0)
}

func (s *Server) mixChanges(ctx context.Context, in MixChangesIn) (Result, error) {
	if err := (MixIn{in.Mix}).check(); err != nil {
		return nil, err
	}
	to, err := mixTarget(in.To)
	if err != nil {
		return nil, err
	}
	if in.Group != "" && !slices.Contains(mixGroups, in.Group) {
		return nil, fmt.Errorf("group %q: give off, on, skip, setting or draft", in.Group)
	}
	var raw json.RawMessage
	if err := s.get(ctx, mixPath(in.Mix, "proposal"), query("to", to), &raw); err != nil {
		return nil, err
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("the dashboard's answer is not what ids-mcp expects: %v", err)
	}
	var changes []map[string]any
	json.Unmarshal(m["changes"], &changes)
	groups := map[string]int{}
	for _, c := range changes {
		g, _ := c["group"].(string)
		groups[g]++
	}
	changes = slices.DeleteFunc(changes, func(c map[string]any) bool { return in.Group != "" && c["group"] != in.Group })
	// Skips, settings and drafts first: the rules off and on are rules a
	// mix leaves out or adds, which are seldom all meant.
	offOn := func(c map[string]any) bool { return c["group"] == "off" || c["group"] == "on" }
	slices.SortStableFunc(changes, func(a, b map[string]any) int {
		switch oa, ob := offOn(a), offOn(b); {
		case oa == ob:
			return 0
		case ob:
			return -1
		}
		return 1
	})
	m["changes"], _ = json.Marshal(nonNil(changes))
	m["groups"], _ = json.Marshal(groups)
	raw, _ = json.Marshal(m)
	return reshape(raw, shape{rows: "changes", long: []place{{"changes.*.change.text", cutDraft}},
		drop: []string{"changes.*.change.id", "changes.*.change.time", "changes.*.change.user", "changes.*.change.what"}}, in.Page)
}

func (s *Server) traceMixRequest(ctx context.Context, in TraceIn) (Result, error) {
	if err := (MixIn{in.Mix}).check(); err != nil {
		return nil, err
	}
	if in.Request < 1 {
		return nil, fmt.Errorf("request: give its number, from 1, as get_mix gives it")
	}
	var d struct {
		Row      json.RawMessage `json:"row"`
		Findings []dashFinding   `json:"findings"`
		BuildUp  json.RawMessage `json:"build_up"`
		Trace    []struct {
			ID      int    `json:"id"`
			Phase   int    `json:"phase"`
			Outcome string `json:"outcome"`
			By      int    `json:"by"`
			Score   int    `json:"score"`
			Links   []struct {
				Operator   string   `json:"operator"`
				Transforms []string `json:"transforms"`
				More       int      `json:"more"`
				Matched    bool     `json:"matched"`
				Values     []struct {
					Variable string `json:"variable"`
					Value    string `json:"value"`
					Cut      bool   `json:"cut"`
					Matched  bool   `json:"matched"`
				} `json:"values"`
			} `json:"links"`
		} `json:"trace"`
		Millis float64 `json:"millis"`
	}
	if err := s.d.call(ctx, http.MethodPost, mixPath(in.Mix, "trace"), nil, map[string]int{"request": in.Request - 1}, &d); err != nil {
		return nil, err
	}
	var c cuts
	var row map[string]any
	json.Unmarshal(d.Row, &row)
	if name, ok := row["name"].(string); ok {
		delete(row, "name")
		row["from_request"] = map[string]any{"name": c.text(name, maxMixName)}
	}
	var buildUp any
	json.Unmarshal(d.BuildUp, &buildUp)
	findings := []map[string]any{}
	for _, f := range d.Findings {
		findings = append(findings, map[string]any{"rule": f.RuleID, "severity": f.Severity, "message": c.text(f.Message, cutText), "side": f.Side,
			"from_request": map[string]any{"location": c.text(f.Location, cutText), "matched": c.text(f.Matched, cutText), "data": c.text(f.Data, cutText)}})
	}
	outcomes := map[string]int{}
	matched := []map[string]any{}
	var rule map[string]any
	for _, r := range d.Trace {
		outcomes[r.Outcome]++
		if r.Outcome == "matched" {
			matched = append(matched, map[string]any{"rule": r.ID, "phase": r.Phase, "score": r.Score})
		}
		if r.ID != in.Rule {
			continue
		}
		links := []map[string]any{}
		for _, l := range r.Links {
			values := []map[string]any{}
			for i, v := range l.Values {
				if i == maxTraceVal {
					c.notes = append(c.notes, fmt.Sprintf("only the first %d values a link tested", maxTraceVal))
					break
				}
				values = append(values, map[string]any{"matched": v.Matched, "from_request": map[string]any{"variable": c.text(v.Variable, cutText), "value": c.text(v.Value, cutValue)}})
			}
			links = append(links, map[string]any{"operator": c.text(l.Operator, cutText), "transforms": nonNil(l.Transforms), "matched": l.Matched, "more_values": l.More, "values": values})
		}
		rule = map[string]any{"rule": r.ID, "phase": r.Phase, "outcome": r.Outcome, "by": r.By, "score": r.Score, "links": links}
	}
	res := Result{"request": in.Request, "row": row, "build_up": buildUp, "findings": findings, "outcomes": outcomes, "matched": matched, "ms": d.Millis}
	switch {
	case rule != nil:
		res["rule"] = rule
	case in.Rule != 0:
		res["rule_note"] = fmt.Sprintf("rule %d is not in the mix's trace: it is not in the mix, or it never ran", in.Rule)
	default:
		res["next"] = "Give rule to see the values one rule tested."
	}
	if len(matched) > maxRows {
		res["matched"] = matched[:maxRows]
		c.notes = append(c.notes, fmt.Sprintf("only the first %d rules that matched", maxRows))
	}
	if len(findings) > maxRows {
		res["findings"] = findings[:maxRows]
		c.notes = append(c.notes, fmt.Sprintf("only the first %d findings", maxRows))
	}
	if l := c.list(); len(l) > 0 {
		res["cut"] = l
	}
	if jsonSize(res) > maxResult {
		return nil, fmt.Errorf("the trace is larger than 64 KB; give a rule with fewer values")
	}
	return res, nil
}

// draftRule checks a draft with the dashboard, then keeps it in the mix.
func (s *Server) draftRule(ctx context.Context, in DraftIn) (Result, error) {
	if err := (MixIn{in.Mix}).check(); err != nil {
		return nil, err
	}
	if (in.Own == nil) == (in.Text == "") {
		return nil, fmt.Errorf("give the rule either with the form (own) or as text")
	}
	var d struct {
		Rule  int             `json:"rule"`
		Text  string          `json:"text"`
		What  string          `json:"what"`
		Error string          `json:"error"`
		Form  json.RawMessage `json:"form"`
	}
	if err := s.d.call(ctx, http.MethodPost, mixPath(in.Mix, "draft"), nil, map[string]any{"rule": in.Rule, "own": in.Own, "text": in.Text}, &d); err != nil {
		return nil, err
	}
	if d.Error != "" {
		return nil, fmt.Errorf("the draft can't be kept: %s", d.Error)
	}
	m, err := s.rawMix(ctx, in.Mix)
	if err != nil {
		return nil, err
	}
	drafts, _ := m["drafts"].([]any)
	drafts = slices.DeleteFunc(drafts, func(x any) bool {
		dr, _ := x.(map[string]any)
		n, _ := dr["id"].(json.Number)
		id, _ := n.Int64()
		return int(id) == d.Rule || in.Rule != 0 && int(id) == in.Rule
	})
	m["drafts"] = append(drafts, map[string]any{"id": d.Rule, "text": d.Text})
	saved, err := s.saveMix(ctx, in.Mix, m)
	if err != nil {
		return nil, err
	}
	var c cuts
	res := Result{"rule": d.Rule, "what": d.What, "text": c.text(d.Text, cutDraft), "by_form": len(d.Form) > 0 && string(d.Form) != "null", "mix": summaryOf(saved),
		"next": "run_mix runs it with the mix. A rule written with the form can be proposed through mix_changes; one written as text stays in the sandbox."}
	return res, nil
}
