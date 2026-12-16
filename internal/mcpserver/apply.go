package mcpserver

// ask_to_apply (MA2 of docs/mcp/development-plan-mcp-2.md): no token applies
// a change. The tool gives the person the dashboard's page where the
// waiting changes are previewed and applied, and asks the client to open
// it: a URL elicitation, sent as an input request of the tool's result, as
// protocol 2026-07-28 wants (note 1 of the plan). The client calls the
// tool again with the person's answer; the tool then waits a while for a
// new version, and says whether the changes were applied.

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// How long ask_to_apply waits, after the person opened the page, for the
// changes to be applied, and how often it looks.
const (
	applyWait = 2 * time.Minute
	applyPoll = 2 * time.Second
)

// AskApplyIn are the arguments of ask_to_apply.
type AskApplyIn struct {
	App string `json:"app" jsonschema:"the application whose waiting changes a person should apply, or global for the settings for every application"`
}

// AskApplyOut is the result of ask_to_apply.
type AskApplyOut struct {
	Object  string          `json:"object"`
	Page    string          `json:"page" jsonschema:"the dashboard's page where a person previews and applies the waiting changes"`
	Waiting []PendingChange `json:"waiting" jsonschema:"the changes waiting, which are applied together"`
	Preview *ApplyPreview   `json:"preview,omitempty" jsonschema:"what the waiting changes do to the records, as the page shows it"`
	Asked   string          `json:"asked" jsonschema:"opened: the person opened the page; declined or cancelled: not opened; not supported: the client can't open pages, so give the person the link; nothing waits: no change to apply"`
	State   string          `json:"state" jsonschema:"applied, not applied yet, or nothing waits"`
	Version string          `json:"version,omitempty" jsonschema:"the version the person applied"`
	Next    string          `json:"next"`
}

// ApplyPreview is the preview of every waiting change of an object.
type ApplyPreview struct {
	AlertsRemoved  int      `json:"alerts_removed"`
	AlertsAdded    int      `json:"alerts_added"`
	RealAttacks    int      `json:"real_attacks" jsonschema:"of the alerts removed, those a person marked real attack"`
	FalsePositives int      `json:"false_positives"`
	NotReviewed    int      `json:"not_reviewed"`
	Untested       []string `json:"untested"`
}

func (s *Server) addApplyTool() {
	closed := false
	t := &mcp.Tool{Name: "ask_to_apply", Annotations: &mcp.ToolAnnotations{Title: "Ask a person to apply", ReadOnlyHint: true, OpenWorldHint: &closed},
		Description: "Asks a person to apply the changes waiting for an application (or for every application): gives the dashboard's page, where they see the IDS's preview and apply or turn the changes down, and asks the AI client to open it for them. No token applies a change. If they apply within two minutes, says the new version; otherwise list_changes shows later whether they did."}
	s.names = append(s.names, t.Name)
	mcp.AddTool(s.mcp, t, func(ctx context.Context, req *mcp.CallToolRequest, in AskApplyIn) (*mcp.CallToolResult, AskApplyOut, error) {
		out, ask, err := s.askToApply(ctx, req, in)
		if err != nil {
			return nil, AskApplyOut{}, toolError(err)
		}
		return ask, out, nil
	})
}

// applyState is the RequestState of ask_to_apply's input request: the
// object and the newest version when the person was asked.
var applyState = regexp.MustCompile(`^(global|app:[A-Za-z0-9._-]{1,128})\|([A-Za-z0-9._-]{0,64})$`)

func (s *Server) askToApply(ctx context.Context, req *mcp.CallToolRequest, in AskApplyIn) (AskApplyOut, *mcp.CallToolResult, error) {
	if in.App != "global" && (in.App == "" || checkApp(in.App) != nil || in.App == "none") {
		return AskApplyOut{}, nil, fmt.Errorf("app %q: give an application as list_applications names it, or global", in.App)
	}
	obj := object(in.App)
	page := strings.TrimSuffix(s.d.URL(), "/") + "/settings"
	if obj != "global" {
		page = strings.TrimSuffix(s.d.URL(), "/") + pathOf("/applications", in.App, "settings")
	}
	out := AskApplyOut{Object: obj, Page: page, Waiting: []PendingChange{}}
	ch, err := s.listChanges(ctx, ListChangesIn{App: in.App})
	if err != nil {
		return out, nil, err
	}
	out.Waiting = ch.Pending
	newest := ""
	if len(ch.Versions) > 0 {
		newest = ch.Versions[0].ID
	}
	if len(ch.Pending) > 0 {
		var p dashPreview
		if err := s.get(ctx, "/api/changes/preview", query("object", obj), &p); err == nil && p.Error == "" {
			out.Preview = &ApplyPreview{AlertsRemoved: p.AlertsRemoved, AlertsAdded: p.AlertsAdded, RealAttacks: p.RealAttacks,
				FalsePositives: p.FalsePositives, NotReviewed: p.NotReviewed, Untested: nonNil(p.Untested)}
		}
	}

	// The second call: the person's answer.
	if req != nil && req.Params != nil && req.Params.RequestState != "" {
		m := applyState.FindStringSubmatch(req.Params.RequestState)
		if m == nil || m[1] != obj {
			return out, nil, fmt.Errorf("the client sent back a state that is not this tool's; call ask_to_apply again")
		}
		out.Asked = "cancelled"
		if r, ok := req.Params.InputResponses["open"].(*mcp.ElicitResult); ok {
			out.Asked = map[string]string{"accept": "opened", "decline": "declined", "cancel": "cancelled"}[r.Action]
		}
		if out.Asked != "opened" {
			out.State, out.Next = "not applied yet", "The person did not open the page. Give them the link; they apply the changes there, or not. list_changes shows later whether they did."
			return out, nil, nil
		}
		if v, err := s.waitForVersion(ctx, in.App, m[2]); err != nil {
			return out, nil, err
		} else if v != "" {
			out.State, out.Version, out.Waiting, out.Preview = "applied", v, []PendingChange{}, nil
			out.Next = "The person applied the changes as version " + v + "; ids-live runs them within seconds."
			return out, nil, nil
		}
		out.State, out.Next = "not applied yet", "The page is open; the person decides there. list_changes shows later whether they applied the changes."
		return out, nil, nil
	}

	if len(ch.Pending) == 0 {
		out.Asked, out.State, out.Next = "nothing waits", "nothing waits", "No change waits for "+obj+"; propose one first."
		return out, nil, nil
	}
	out.State = "not applied yet"
	if !clientOpensPages(req) {
		out.Asked = "not supported"
		out.Next = "Give the person this link: " + page + ". They see the IDS's preview there and apply the changes, or turn them down."
		return out, nil, nil
	}
	msg := fmt.Sprintf("%d %s %s for %s. Open the IDS's dashboard to see the preview and apply or turn %s down.",
		len(ch.Pending), plural(len(ch.Pending), "change", "changes"), plural(len(ch.Pending), "waits", "wait"), obj, plural(len(ch.Pending), "it", "them"))
	if out.Preview != nil && out.Preview.RealAttacks > 0 {
		msg += fmt.Sprintf(" The preview removes %d %s marked real attack.", out.Preview.RealAttacks, plural(out.Preview.RealAttacks, "alert", "alerts"))
	}
	return out, &mcp.CallToolResult{
		InputRequests: mcp.InputRequestMap{"open": &mcp.ElicitParams{Mode: "url", Message: msg, URL: page, ElicitationID: "ids-apply-" + strings.ToLower(rand.Text()[:12])}},
		RequestState:  obj + "|" + newest,
	}, nil
}

// clientOpensPages reports whether the client said it can open a page for
// the person (URL elicitation).
func clientOpensPages(req *mcp.CallToolRequest) bool {
	if req == nil || req.Session == nil {
		return false
	}
	p := req.Session.InitializeParams()
	return p != nil && p.Capabilities != nil && p.Capabilities.Elicitation != nil && p.Capabilities.Elicitation.URL != nil
}

// waitForVersion waits up to applyWait for a version of the application
// newer than was, and returns it, or "" when none came.
func (s *Server) waitForVersion(ctx context.Context, app, was string) (string, error) {
	wait, poll := applyWait, applyPoll
	if s.applyWait > 0 {
		wait, poll = s.applyWait, min(s.applyWait/20, 250*time.Millisecond)
	}
	end := time.Now().Add(wait)
	for {
		var v struct {
			Versions []struct {
				ID string `json:"id"`
			} `json:"versions"`
		}
		if err := s.d.call(ctx, http.MethodGet, "/api/versions", query("object", object(app)), nil, &v); err != nil {
			return "", err
		}
		if len(v.Versions) > 0 && v.Versions[0].ID != was {
			return v.Versions[0].ID, nil
		}
		if time.Now().After(end) {
			return "", nil
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(poll):
		}
	}
}
