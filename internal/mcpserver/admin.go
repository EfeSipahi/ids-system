package mcpserver

// The admin tools (MA1 of docs/mcp/development-plan-mcp-2.md), for an
// admin's token: the proposals of every application, the change log, the
// users, and proposing to undo an applied version. Like every token, an
// admin's proposes and never applies.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func (s *Server) addAdminTools() {
	addTool(s, &mcp.Tool{Name: "list_proposals", Annotations: readOnly("List proposals"),
		Description: "Every change waiting to be applied, of every application and of the settings for every application, as the dashboard's Proposals page shows them: what each does, who proposed it, with which token, its reason, whether it is broad, and the alert it came from.",
	}, s.listProposals)
	addTool(s, &mcp.Tool{Name: "read_log", Annotations: readOnly("Read the change log"),
		Description: "The dashboard's change log and logins, newest first, 50 a page: changes proposed, applied, dropped and turned down, marks, users and tokens made or removed, and logins, each with who and, for a login, from which client (a pseudonym unless the token shows addresses).",
	}, s.readLog)
	addTool(s, &mcp.Tool{Name: "list_users", Annotations: readOnly("List users"),
		Description: "The dashboard's users with their roles and when each was added. Adding, removing or changing users is a person's, on the Users page.",
	}, s.listUsers)
	closed, notDestructive := false, false
	addTool(s, &mcp.Tool{Name: "propose_undo", Annotations: &mcp.ToolAnnotations{Title: "Propose an undo", DestructiveHint: &notDestructive, OpenWorldHint: &closed},
		Description: "Proposes to undo an applied version, as list_changes lists them: the files go back to how they were before it, which also takes back the later versions of those files. It changes nothing: it waits as a proposal, which an admin previews and applies on the dashboard, as any change. An undo that would change where alerts are sent, or what the records or the live input keep, is refused: a person undoes those.",
	}, s.proposeUndo)
}

func (s *Server) listProposals(ctx context.Context, _ NoArgs) (Result, error) {
	return s.shaped(ctx, http.MethodGet, "/api/proposals", nil, nil, shape{
		drop: []string{"objects.*.*.token_id", "objects.*.*.secrets", "objects.*.*.secret_notes"},
		long: []place{{"objects.*.*.text", cutProfile}},
	}, 0)
}

// ReadLogIn are the arguments of read_log.
type ReadLogIn struct {
	User string `json:"user,omitempty" jsonschema:"only this user's entries"`
	Kind string `json:"kind,omitempty" jsonschema:"change, login, or one action: mark, user_added, user_removed, role_changed, password_reset, password_changed, changes_applied, change_added, change_proposed, change_dropped, change_turned_down, token_created, token_revoked"`
	Page int    `json:"page,omitempty" jsonschema:"page number, from 1"`
}

func (s *Server) readLog(ctx context.Context, in ReadLogIn) (Result, error) {
	if in.User != "" && !validName.MatchString(in.User) {
		return nil, fmt.Errorf("user %q: give a user's name, as list_users gives it", in.User)
	}
	if in.Kind != "" && !validName.MatchString(in.Kind) {
		return nil, fmt.Errorf("kind %q: give change, login or an action", in.Kind)
	}
	if in.Page < 1 {
		in.Page = 1
	}
	// The dashboard's pages hold 100 entries; read_log's 50.
	res, err := s.shaped(ctx, http.MethodGet, "/api/log", query("user", in.User, "kind", in.Kind, "page", (in.Page+1)/2), nil, shape{
		rows: "entries", drop: []string{"unreadable"},
		long: []place{{"entries.*.change.note", cutText}, {"entries.*.change.reason", cutText}},
	}, 2-in.Page%2)
	if err != nil {
		return nil, err
	}
	// The pages of 50 in all, from the dashboard's count of entries.
	if t, ok := res["total"].(jsonNumber); ok {
		if n, err := t.Int64(); err == nil {
			res["pages"] = max((n+maxRows-1)/maxRows, 1)
		}
	}
	res["page"] = in.Page
	delete(res, "rows_in_all")
	return res, nil
}

func (s *Server) listUsers(ctx context.Context, _ NoArgs) (Result, error) {
	return s.shaped(ctx, http.MethodGet, "/api/users", nil, nil, shape{drop: []string{"roles"}}, 0)
}

// UndoIn are the arguments of propose_undo.
type UndoIn struct {
	Version string `json:"version" jsonschema:"the version to undo, as list_changes gives it"`
	Reason  string `json:"reason" jsonschema:"why it should be undone, for the person who decides, at most 1,000 characters"`
}

func (s *Server) proposeUndo(ctx context.Context, in UndoIn) (Proposed, error) {
	if !validID.MatchString(in.Version) {
		return Proposed{}, fmt.Errorf("version %q: give a version as list_changes gives it", in.Version)
	}
	if strings.TrimSpace(in.Reason) == "" {
		return Proposed{}, errors.New("reason: say why the version should be undone; the person who decides reads it")
	}
	var d struct {
		ID       string `json:"id"`
		What     string `json:"what"`
		Broad    bool   `json:"broad"`
		Proposal bool   `json:"proposal"`
		Via      string `json:"via"`
	}
	if err := s.post(ctx, "/api/changes", map[string]any{"action": "undo", "version": in.Version, "reason": in.Reason}, &d); err != nil {
		return Proposed{}, err
	}
	return Proposed{ID: d.ID, What: d.What, Broad: d.Broad, Proposal: d.Proposal, Via: d.Via,
		Next: "The undo waits as a proposal; an admin sees its preview on the dashboard and applies it or turns it down. ask_to_apply gives them the page."}, nil
}
