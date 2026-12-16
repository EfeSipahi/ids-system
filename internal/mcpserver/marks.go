package mcpserver

// mark_alerts (MA4 of docs/mcp/development-plan-mcp-2.md): the assistant
// marks alerts. Its marks are kept apart from people's: the dashboard
// shows them beside a person's review and counts none of them as one,
// in a preview or anywhere else, until a person confirms them.

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// The dashboard's limits of a mark made with a token.
const (
	maxMarkIDs  = 1000
	maxMarkNote = 1000
)

var markVerdicts = []string{"real_attack", "expected", "false_positive", "undetermined", "not_reviewed"}

// MarkIn are the arguments of mark_alerts.
type MarkIn struct {
	Verdict string      `json:"verdict" jsonschema:"real_attack, expected (real but allowed, such as one's own scanner), false_positive, undetermined (looked at, can't be told), or not_reviewed to take back your mark"`
	Note    string      `json:"note" jsonschema:"why: what you checked, at most 1,000 characters; a person reads it when they confirm the mark"`
	IDs     []string    `json:"ids,omitempty" jsonschema:"the records, as list_alerts gives their ids; at most 1,000"`
	Filter  *MarkFilter `json:"filter,omitempty" jsonschema:"instead of ids: every record that list_alerts lists with these arguments, at most 1,000"`
}

// MarkFilter is list_alerts' arguments, without the page and the order.
type MarkFilter struct {
	App      string `json:"app,omitempty"`
	Range    string `json:"range,omitempty" jsonschema:"1h, 24h (the default), 7d or all"`
	Rule     int    `json:"rule,omitempty"`
	Group    string `json:"group,omitempty"`
	Client   string `json:"client,omitempty"`
	Location string `json:"location,omitempty"`
	Review   string `json:"review,omitempty" jsonschema:"as list_alerts: not_reviewed keeps away from what a person marked"`
	Kind     string `json:"kind,omitempty" jsonschema:"alerts (the default), all or incomplete"`
	MinScore int    `json:"min_score,omitempty"`
}

// Marked is the result of mark_alerts.
type Marked struct {
	Marked int    `json:"marked" jsonschema:"the records marked"`
	Change string `json:"change" jsonschema:"the change log's entry of the marks"`
	Next   string `json:"next"`
}

func (s *Server) addMarkTool() {
	no, closed := false, false
	t := &mcp.Tool{Name: "mark_alerts", Annotations: &mcp.ToolAnnotations{Title: "Mark alerts", DestructiveHint: &no, OpenWorldHint: &closed},
		Description: "Marks records with a verdict, as the assistant: real attack, expected, false positive or undetermined, with a note saying what you checked. " +
			"The dashboard shows your marks apart from people's and counts none of them as a review (not in previews, nor anywhere) until a person confirms them. " +
			"Mark only what you checked; at most 1,000 records and 20 marks an hour."}
	s.names = append(s.names, t.Name)
	mcp.AddTool(s.mcp, t, func(ctx context.Context, req *mcp.CallToolRequest, in MarkIn) (*mcp.CallToolResult, Marked, error) {
		out, err := s.markAlerts(ctx, in)
		if err != nil {
			return nil, Marked{}, toolError(err)
		}
		return nil, out, nil
	})
}

func (s *Server) markAlerts(ctx context.Context, in MarkIn) (Marked, error) {
	switch {
	case !slices.Contains(markVerdicts, in.Verdict):
		return Marked{}, fmt.Errorf("verdict %q: give %s", in.Verdict, strings.Join(markVerdicts, ", "))
	case strings.TrimSpace(in.Note) == "":
		return Marked{}, fmt.Errorf("note: say what you checked; a person reads it when they confirm the mark")
	case utf8.RuneCountInString(in.Note) > maxMarkNote:
		return Marked{}, fmt.Errorf("note: at most %d characters", maxMarkNote)
	case (len(in.IDs) == 0) == (in.Filter == nil):
		return Marked{}, fmt.Errorf("give either ids or filter")
	case len(in.IDs) > maxMarkIDs:
		return Marked{}, fmt.Errorf("%d ids: at most %d at once", len(in.IDs), maxMarkIDs)
	}
	for _, id := range in.IDs {
		if !validID.MatchString(id) {
			return Marked{}, fmt.Errorf("id %q: give a record's id, as list_alerts gives it", id)
		}
	}
	body := map[string]any{"verdict": in.Verdict, "note": in.Note}
	if in.Filter != nil {
		f := in.Filter
		if err := checkRange(f.Range); err != nil {
			return Marked{}, err
		}
		if err := checkApp(f.App); err != nil {
			return Marked{}, err
		}
		body["filter"] = query("app", f.App, "range", f.Range, "rule", f.Rule, "group", f.Group, "ip", f.Client, "location", f.Location,
			"review", f.Review, "kind", f.Kind, "min_score", f.MinScore).Encode()
	} else {
		body["ids"] = in.IDs
	}
	var d struct {
		Marked int    `json:"marked"`
		Change string `json:"change"`
	}
	if err := s.d.call(ctx, http.MethodPost, "/api/marks", nil, body, &d); err != nil {
		return Marked{}, err
	}
	return Marked{Marked: d.Marked, Change: d.Change,
		Next: "These are the assistant's marks: the dashboard shows them apart, and they count as a review only when a person confirms them (the Alerts page, review: marked by the assistant). Tell the person what you marked and why."}, nil
}
