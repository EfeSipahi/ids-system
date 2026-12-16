package mcpserver

// The read tools of part 2 (docs/mcp/development-plan-mcp-2.md, stage 2):
// the rest of what a viewer reads on the dashboard. Each gives the
// dashboard's answer through the shared reshaper (shape.go).

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func (s *Server) addMoreReadTools() {
	addTool(s, &mcp.Tool{Name: "list_clients", Annotations: readOnly("List clients"),
		Description: "The clients that sent requests in a period, most records first, 50 a page: their records, alerts, applications, attack groups and how many of their alerts were marked real attack or false positive. A client is a pseudonym c-… unless the token shows addresses.",
	}, s.listClients)
	addTool(s, &mcp.Tool{Name: "get_client", Annotations: readOnly("Get a client"),
		Description: "One client in a period: its records and alerts, first and last time seen, the rules and attack groups that fired on its requests, its most requested paths and its User-Agents, and its records by review." + fromRequestNote,
	}, s.getClient)
	addTool(s, &mcp.Tool{Name: "list_endpoints", Annotations: readOnly("List endpoints"),
		Description: "Every method and path requested in a period, most records first, 50 a page: records, alerts, clients, attack groups and alerts marked false positive." + fromRequestNote,
	}, s.listEndpoints)
	addTool(s, &mcp.Tool{Name: "list_record_runs", Annotations: readOnly("List record runs"),
		Description: "The record files and the runs of the IDS they hold (live, offline or replay), with each run's records, alerts and times, and how many marks are kept.",
	}, s.listRecordRuns)
	addTool(s, &mcp.Tool{Name: "global_settings", Annotations: readOnly("Settings for every application"),
		Description: "The settings for every application: the rule files and rule set, the default paranoia level and rules per level, rules excluded, exceptions for every application, the body limit, whether a profile is required, the records and live input settings, and the CRS settings an application may change.",
	}, s.globalSettings)
	addTool(s, &mcp.Tool{Name: "list_own_rules", Annotations: readOnly("List own rules"),
		Description: "The IDS's own rules, written by people: each with its number, text and, when written with the form, its form. Also the places, tests and severities the form offers, which draft_own_rule takes.",
	}, s.listOwnRules)
	addTool(s, &mcp.Tool{Name: "alerts_out_status", Annotations: readOnly("Alerts sent out"),
		Description: "Where alerts are sent out (syslog and webhook destinations), whether each can send, its last result, and problems open. Never shows a secret.",
	}, s.alertsOutStatus)
	addTool(s, &mcp.Tool{Name: "check_profile", Annotations: readOnly("Check a profile"),
		Description: "Reads a profile's text as the IDS would, without keeping it: says whether it can be read and why not, or its mode, paranoia level, endpoints and number of exceptions. A profile is changed with propose_change (an admin's token).",
	}, s.checkProfile)
}

// RangeAppPage are the arguments of a list over a period.
type RangeAppPage struct {
	Range string `json:"range,omitempty" jsonschema:"1h, 24h (the default), 7d or all"`
	App   string `json:"app,omitempty" jsonschema:"an application's name; leave it out for every application"`
	Page  int    `json:"page,omitempty" jsonschema:"page number, from 1"`
}

func (in RangeAppPage) check() error {
	if err := checkRange(in.Range); err != nil {
		return err
	}
	return checkApp(in.App)
}

func (s *Server) listClients(ctx context.Context, in RangeAppPage) (Result, error) {
	if err := in.check(); err != nil {
		return nil, err
	}
	return s.shaped(ctx, http.MethodGet, "/api/clients", query("range", in.Range, "app", in.App), nil, shape{rows: "rows"}, in.Page)
}

// GetClientIn names one client.
type GetClientIn struct {
	Client string `json:"client" jsonschema:"the client as the other results name it: a pseudonym c-… or, for a token that shows addresses, an address"`
	Range  string `json:"range,omitempty" jsonschema:"1h, 24h (the default), 7d or all"`
}

var validPseudonym = regexp.MustCompile(`^c-[0-9a-f]{10}$`)

func checkClient(c string) error {
	if validPseudonym.MatchString(c) {
		return nil
	}
	if _, err := netip.ParseAddr(c); err == nil {
		return nil
	}
	return fmt.Errorf("client %q: give a pseudonym c-… or an address, as the other results name it", c)
}

func (s *Server) getClient(ctx context.Context, in GetClientIn) (Result, error) {
	if err := checkClient(in.Client); err != nil {
		return nil, err
	}
	if err := checkRange(in.Range); err != nil {
		return nil, err
	}
	return s.shaped(ctx, http.MethodGet, pathOf("/api/clients", in.Client), query("range", in.Range), nil, shape{
		drop:        []string{"series", "bucket_seconds"},
		fromRequest: []place{{"top_paths", cutPath}, {"user_agents", cutAgent}},
	}, 0)
}

func (s *Server) listEndpoints(ctx context.Context, in RangeAppPage) (Result, error) {
	if err := in.check(); err != nil {
		return nil, err
	}
	return s.shaped(ctx, http.MethodGet, "/api/endpoints", query("range", in.Range, "app", in.App), nil, shape{
		rows:        "rows",
		fromRequest: []place{{"rows.*.path", cutPath}, {"rows.*.method", cutText}},
	}, in.Page)
}

// NoArgs is the argument of a tool that takes none.
type NoArgs struct{}

func (s *Server) listRecordRuns(ctx context.Context, _ NoArgs) (Result, error) {
	return s.shaped(ctx, http.MethodGet, "/api/records-page", nil, nil, shape{drop: []string{"busy", "dir"}}, 0)
}

func (s *Server) globalSettings(ctx context.Context, _ NoArgs) (Result, error) {
	return s.shaped(ctx, http.MethodGet, "/api/settings", nil, nil, shape{drop: []string{"rule_files.*.path"}}, 0)
}

func (s *Server) listOwnRules(ctx context.Context, _ NoArgs) (Result, error) {
	return s.shaped(ctx, http.MethodGet, "/api/own-rules", nil, nil, shape{}, 0)
}

func (s *Server) alertsOutStatus(ctx context.Context, _ NoArgs) (Result, error) {
	return s.shaped(ctx, http.MethodGet, "/api/alerts-out", nil, nil, shape{drop: []string{"admin", "running", "state_dir"}}, 0)
}

// CheckProfileIn is a profile's text to read.
type CheckProfileIn struct {
	App  string `json:"app" jsonschema:"the application the profile is for"`
	Text string `json:"text" jsonschema:"the profile's JSON text, at most 1 MB"`
}

func (s *Server) checkProfile(ctx context.Context, in CheckProfileIn) (Result, error) {
	if in.App == "" {
		return nil, fmt.Errorf("give the application")
	}
	if err := checkApp(in.App); err != nil {
		return nil, err
	}
	if len(in.Text) > maxTestRequest {
		return nil, fmt.Errorf("the profile is longer than 1 MB")
	}
	return s.shaped(ctx, http.MethodPost, pathOf("/api/applications", in.App, "profile", "check"), nil, map[string]string{"text": in.Text}, shape{}, 0)
}
