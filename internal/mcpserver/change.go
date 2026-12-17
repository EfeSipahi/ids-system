package mcpserver

// The change tools (section 7 of docs/mcp/development-plan-mcp.md), for an
// analyst's token only: try a change on the records, run a request, propose
// a change to a person, and take a proposal back. Nothing here changes the
// IDS; an admin applies a proposal on the dashboard, after its preview.

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func (s *Server) addChangeTools() {
	addTool(s, &mcp.Tool{Name: "preview_change", Annotations: readOnly("Preview a change"),
		Description: "Tries one change of an application against the IDS's records, without proposing it: how many alerts it would remove, how many of those a person marked real attack, false positive or not reviewed, and examples, real attacks first. Nothing is kept. Use it before propose_change, and try narrower forms (a path, a place in the request) first. An own rule is previewed only once it is added, as the Proposals page shows it; try one in a mix with draft_rule first." + fromRequestNote,
	}, s.previewChange)
	addTool(s, &mcp.Tool{Name: "test_request", Annotations: readOnly("Test a request"),
		Description: "Runs one raw HTTP/1.1 request through the IDS's rules and the application's profile, as the configuration is now or with the application's pending changes, and says what matched and whether it would be an alert. Nothing is kept. Use it to check that a known attack still alerts with a proposed change." + fromRequestNote,
	}, s.testRequest)
	closed, notDestructive := false, false
	addTool(s, &mcp.Tool{Name: "propose_change", Annotations: &mcp.ToolAnnotations{Title: "Propose a change", DestructiveHint: &notDestructive, OpenWorldHint: &closed},
		Description: "Proposes one change to the IDS's people. It changes nothing: an admin sees it on the dashboard's Proposals page, with the IDS's own preview, and applies or turns it down; ask_to_apply gives them the page. A change for the whole application (no paths), a rule off for it, a setting, and a change of the application's mode, level, hosts, paths or profile, or of the settings for every application, is broad, and needs broad: true; so are the ML layer's mode, threshold and model, and an ML exception without paths. Give the reason and, when there is one, the alert it came from.",
	}, s.proposeChange)
	addTool(s, &mcp.Tool{Name: "withdraw_proposal", Annotations: &mcp.ToolAnnotations{Title: "Withdraw a proposal", OpenWorldHint: &closed},
		Description: "Takes back a proposal made with this token that is still waiting, by its id from propose_change or list_changes (mine: true).",
	}, s.withdrawProposal)
}

// ---- The change ----

// The kinds of change, as the tools name them (the dashboard's names). An
// analyst's token proposes exception and rule_on for an application, and
// own rules with the form; an admin's token every kind here (MA1, MA3 of
// docs/mcp/development-plan-mcp-2.md). Where alerts are sent and what the
// records and the live input keep are never proposed with a token.
const (
	kindException       = "exception"
	kindExceptionRemove = "exception_remove"
	kindRuleOn          = "rule_on"
	kindSettingRemove   = "setting_remove"
	kindMode            = "mode"
	kindLevel           = "level"
	kindHosts           = "hosts"
	kindPaths           = "paths"
	kindRemoveApp       = "remove_app"
	kindProfile         = "profile"
	kindDefaultLevel    = "default_level"
	kindExclude         = "exclude"
	kindInclude         = "include"
	kindRuleSet         = "rule_set"
	kindFiles           = "files"
	kindBodyLimit       = "body_limit"
	kindRequireProfile  = "require_profile"
	kindAddApp          = "add_app"
	kindOwnRuleAdd      = "own_rule_add"
	kindOwnRuleEdit     = "own_rule_edit"
	kindOwnRuleRemove   = "own_rule_remove"
	// The ML layer's kinds (section 6.4 of docs/ml/build-plan-ml-layer.md):
	// an analyst's token proposes an application's ML threshold and ML
	// exceptions; the rest are an admin's.
	kindMLMode            = "ml_mode"
	kindMLThreshold       = "ml_threshold"
	kindMLException       = "ml_exception"
	kindMLExceptionRemove = "ml_exception_remove"
	kindMLModel           = "ml_model"
	kindMLTry             = "ml_try"
	kindMLDefaultMode     = "ml_default_mode"
)

// changeKinds are the kinds of each reach, with the arguments each takes
// besides app, kind and reason.
var (
	appChangeKinds = map[string][]string{
		kindException: {"rule", "group", "tag", "off", "skip", "try_out", "setting", "value", "paths"}, kindExceptionRemove: {"rule", "group", "tag", "setting", "paths"},
		kindRuleOn: {"rule"}, kindSettingRemove: {"setting"}, kindMode: {"mode"}, kindLevel: {"level"}, kindHosts: {"hosts"}, kindPaths: {"paths"},
		kindRemoveApp: {}, kindProfile: {"text"},
		kindMLMode: {"mode"}, kindMLThreshold: {"ml_threshold"}, kindMLException: {"location", "field_name", "paths"}, kindMLExceptionRemove: {"location", "field_name", "paths"},
	}
	globalChangeKinds = map[string][]string{
		kindException: {"rule", "group", "tag", "off", "skip", "try_out", "setting", "value", "paths"}, kindExceptionRemove: {"rule", "group", "tag", "setting", "paths"},
		kindDefaultLevel: {"level"}, kindExclude: {"rule"}, kindInclude: {"rule"}, kindRuleSet: {"rule_set"}, kindFiles: {"files"},
		kindBodyLimit: {"bytes"}, kindRequireProfile: {"on"}, kindAddApp: {"name", "hosts"},
		kindOwnRuleAdd: {"own"}, kindOwnRuleEdit: {"rule", "own"}, kindOwnRuleRemove: {"rule"},
		kindMLModel: {"name", "version"}, kindMLTry: {"name", "version"}, kindMLDefaultMode: {"mode"},
	}
)

// ChangeIn is one change, for preview_change and propose_change.
type ChangeIn struct {
	App     string   `json:"app" jsonschema:"the application, as list_applications names it; global for the settings for every application"`
	Kind    string   `json:"kind,omitempty" jsonschema:"exception (the default): a rule, a CRS file's rules or a tag off, skipping places, or tried out, or a CRS setting, perhaps on some paths only. rule_on: take back the exception of a rule for the whole application. With an admin's token also, for an application: exception_remove, setting_remove, mode, level, hosts, paths, remove_app, profile; for global: exception, exception_remove, default_level, exclude, include, rule_set, files, body_limit, require_profile, add_app. own_rule_add, own_rule_edit, own_rule_remove (global) with an analyst's token too. The ML layer's: ml_threshold and ml_exception for an application with an analyst's token too; ml_mode and ml_exception_remove for an application, ml_model, ml_try and ml_default_mode for global with an admin's"`
	Rule    int      `json:"rule,omitempty" jsonschema:"the rule's number, such as 942100; for exclude and include, the rule off or back on for every application; for own_rule_edit and own_rule_remove, the own rule's number"`
	Group   int      `json:"group,omitempty" jsonschema:"a CRS file's number, for every rule of it, such as 942 for SQL injection; a group is off or tried out, never skips"`
	Tag     string   `json:"tag,omitempty" jsonschema:"a CRS tag, for every rule with it, such as attack-sqli"`
	Off     bool     `json:"off,omitempty" jsonschema:"the rule does not run"`
	Skip    []string `json:"skip,omitempty" jsonschema:"places in the request the rule no longer looks at, as findings name them, such as ARGS:q or REQUEST_COOKIES:session; the narrowest change"`
	TryOut  bool     `json:"try_out,omitempty" jsonschema:"the rule still runs and records what it finds, but adds nothing to the score: for when you are unsure"`
	Setting string   `json:"setting,omitempty" jsonschema:"a CRS setting, as get_application lists them, with value; for setting_remove, the setting back to its default"`
	Value   *string  `json:"value,omitempty" jsonschema:"the setting's value, as text"`
	Paths   []string `json:"paths,omitempty" jsonschema:"for an exception, only requests whose path fits one of these: /upload exactly, or /static/* for everything below /static/ (* only as the whole last part; {name} parts are for endpoints, not here); leave out for the whole application, which makes the change broad. For kind paths, the application's paths (none: every path)"`
	Mode    string   `json:"mode,omitempty" jsonschema:"kind mode: monitor or alert; kind ml_mode: off, monitor or alert, or left out for the policy's; kind ml_default_mode: off, monitor or alert"`
	Level   *int     `json:"level,omitempty" jsonschema:"kind level: the application's paranoia level, 1 to 4, or 0 for the default; kind default_level: 1 to 4"`
	Hosts   []string `json:"hosts,omitempty" jsonschema:"kinds hosts and add_app: the hosts, such as shop.example.com or shop.example.com:8080"`
	Name    string   `json:"name,omitempty" jsonschema:"kind add_app: the new application's name; it starts in monitor mode. Kinds ml_model and ml_try: the model's name, such as lorica, with version; both left out turn the layer off or end the try"`
	Version string   `json:"version,omitempty" jsonschema:"kinds ml_model and ml_try: the model's version, such as 6, as global_settings lists the models"`
	// The ML layer's threshold and exceptions.
	MLThreshold *float64 `json:"ml_threshold,omitempty" jsonschema:"kind ml_threshold: the application's ML threshold, -1000 to 1000, such as 2.5; a request whose score is over it is the model's finding. Left out: the model's own threshold. Higher flags fewer requests"`
	Location    string   `json:"location,omitempty" jsonschema:"kinds ml_exception and ml_exception_remove: where the model reads the field, as get_alert's ml.location gives it: query, body-form, body-json, body-raw, cookie, header, path, and the others it lists"`
	FieldName   string   `json:"field_name,omitempty" jsonschema:"kinds ml_exception and ml_exception_remove: the parameter's, cookie's or header's name, as get_alert's ml.from_request.field_name gives it; not for path and body-raw"`
	Text        string   `json:"text,omitempty" jsonschema:"kind profile: the profile's whole JSON text, as check_profile reads it"`
	Files       []string `json:"files,omitempty" jsonschema:"kind files: the rule files to load, as global_settings names them"`
	Bytes       *int     `json:"bytes,omitempty" jsonschema:"kind body_limit: the most body bytes inspected, 0 for the default"`
	On          *bool    `json:"on,omitempty" jsonschema:"kind require_profile: whether requests of no application get a no_profile finding"`
	RuleSet     string   `json:"rule_set,omitempty" jsonschema:"kind rule_set: the rule set's version, such as 4.30.0"`
	Own         *OwnForm `json:"own,omitempty" jsonschema:"kinds own_rule_add and own_rule_edit: the rule as the form gives it; draft_own_rule shows its text first"`
	Reason      string   `json:"reason,omitempty" jsonschema:"for the person who decides: what the alerts are and why the change is right, at most 1,000 characters. Required to propose"`
}

// OwnForm is an own rule as the dashboard's form gives it: conditions that
// must all match, a message, a severity, and the applications it is for.
type OwnForm struct {
	Msg          string         `json:"msg" jsonschema:"what the rule finds, shown with each finding"`
	Severity     string         `json:"severity" jsonschema:"CRITICAL, ERROR, WARNING or NOTICE, as list_own_rules gives them with their points"`
	Applications []string       `json:"applications,omitempty" jsonschema:"the applications it is for; none for every application"`
	Conditions   []OwnCondition `json:"conditions" jsonschema:"1 to 10 conditions, all of which must match"`
}

// OwnCondition is one condition of an own rule.
type OwnCondition struct {
	Place      string `json:"place" jsonschema:"a place of the request, as list_own_rules names them, such as REQUEST_FILENAME or ARGS"`
	Key        string `json:"key,omitempty" jsonschema:"for a place with names, one name, such as id for ARGS"`
	Test       string `json:"test" jsonschema:"a test, as list_own_rules names them, such as contains"`
	Not        bool   `json:"not,omitempty" jsonschema:"the condition matches when the test fails"`
	Value      string `json:"value"`
	IgnoreCase bool   `json:"ignore_case,omitempty"`
}

// dashChange is the change as the dashboard takes it.
type dashChange struct {
	Kind      string         `json:"kind"`
	Rule      int            `json:"rule,omitempty"`
	Exception *dashException `json:"exception,omitempty"`
	Setting   string         `json:"setting,omitempty"`
	Mode      string         `json:"mode,omitempty"`
	Level     *int           `json:"level,omitempty"`
	Hosts     []string       `json:"hosts,omitempty"`
	Paths     []string       `json:"paths,omitempty"`
	Name      string         `json:"name,omitempty"`
	Text      string         `json:"text,omitempty"`
	Files     []string       `json:"files,omitempty"`
	Number    *int           `json:"number,omitempty"`
	On        *bool          `json:"on,omitempty"`
	RuleSet   string         `json:"rule_set,omitempty"`
	Own       *OwnForm       `json:"own,omitempty"`
	Version   string         `json:"version,omitempty"`
	// MLThreshold nil is the model's own threshold.
	MLThreshold *float64         `json:"ml_threshold,omitempty"`
	MLException *dashMLException `json:"ml_exception,omitempty"`
	Reason      string           `json:"reason,omitempty"`
	From        string           `json:"from,omitempty"`
}

// dashMLException is a field the model skips; its reason is the change's.
type dashMLException struct {
	Location string   `json:"location"`
	Name     string   `json:"name,omitempty"`
	Paths    []string `json:"paths,omitempty"`
}

type dashException struct {
	Rule    int      `json:"rule,omitempty"`
	Group   int      `json:"group,omitempty"`
	Tag     string   `json:"tag,omitempty"`
	Off     bool     `json:"off,omitempty"`
	Skip    []string `json:"skip,omitempty"`
	TryOut  bool     `json:"try_out,omitempty"`
	Setting string   `json:"setting,omitempty"`
	Value   *string  `json:"value,omitempty"`
	Paths   []string `json:"paths,omitempty"`
	Reason  string   `json:"reason"`
}

// given lists the arguments of a change that are set, by their names.
func (in ChangeIn) given() []string {
	var out []string
	for _, f := range []struct {
		name string
		set  bool
	}{
		{"rule", in.Rule != 0}, {"group", in.Group != 0}, {"tag", in.Tag != ""}, {"off", in.Off}, {"skip", len(in.Skip) > 0},
		{"try_out", in.TryOut}, {"setting", in.Setting != ""}, {"value", in.Value != nil}, {"paths", len(in.Paths) > 0},
		{"mode", in.Mode != ""}, {"level", in.Level != nil}, {"hosts", len(in.Hosts) > 0}, {"name", in.Name != ""},
		{"text", in.Text != ""}, {"files", len(in.Files) > 0}, {"bytes", in.Bytes != nil}, {"on", in.On != nil},
		{"rule_set", in.RuleSet != ""}, {"own", in.Own != nil}, {"version", in.Version != ""},
		{"ml_threshold", in.MLThreshold != nil}, {"location", in.Location != ""}, {"field_name", in.FieldName != ""},
	} {
		if f.set {
			out = append(out, f.name)
		}
	}
	return out
}

// change checks what the dashboard would refuse with a less useful message
// and makes the dashboard's change. The dashboard checks the rest, and
// whether the token's role may propose it.
func (in ChangeIn) change() (obj string, ch dashChange, err error) {
	global := in.App == "global"
	kinds := appChangeKinds
	switch {
	case global:
		kinds = globalChangeKinds
	case in.App == "" || checkApp(in.App) != nil || in.App == "none":
		return "", ch, fmt.Errorf("app %q: give an application as list_applications names it, or global for the settings for every application; the requests of no application have no profile to change", in.App)
	}
	kind := in.Kind
	if kind == "" {
		kind = kindException
	}
	takes, ok := kinds[kind]
	if !ok {
		names := slices.Sorted(maps.Keys(kinds))
		if global {
			return "", ch, fmt.Errorf("kind %q: for global give one of %s; where alerts are sent and what the records and the live input keep are a person's settings", in.Kind, strings.Join(names, ", "))
		}
		return "", ch, fmt.Errorf("kind %q: for an application give one of %s", in.Kind, strings.Join(names, ", "))
	}
	for _, g := range in.given() {
		if !slices.Contains(takes, g) {
			return "", ch, fmt.Errorf("kind %s takes %s, not %s", kind, orNone(takes), g)
		}
	}
	ch = dashChange{Kind: kind, Reason: in.Reason}
	switch kind {
	case kindException, kindExceptionRemove:
		named := 0
		for _, set := range []bool{in.Rule != 0, in.Group != 0, in.Tag != "", in.Setting != ""} {
			if set {
				named++
			}
		}
		if named != 1 {
			return "", ch, errors.New("an exception names one thing: a rule, a group, a tag or a setting")
		}
		ch.Exception = &dashException{Rule: in.Rule, Group: in.Group, Tag: in.Tag, Off: in.Off, Skip: in.Skip,
			TryOut: in.TryOut, Setting: in.Setting, Value: in.Value, Paths: in.Paths}
	case kindRuleOn, kindExclude, kindInclude, kindOwnRuleRemove:
		if in.Rule < 1 {
			return "", ch, fmt.Errorf("%s takes the rule's number", kind)
		}
		ch.Rule = in.Rule
	case kindOwnRuleAdd, kindOwnRuleEdit:
		if in.Own == nil {
			return "", ch, fmt.Errorf("%s takes the rule as the form gives it, in own", kind)
		}
		ch.Rule, ch.Own = in.Rule, in.Own
	case kindMLThreshold:
		ch.MLThreshold = in.MLThreshold
	case kindMLException, kindMLExceptionRemove:
		if in.Location == "" {
			return "", ch, fmt.Errorf("%s takes the field's location, as get_alert's ml.location gives it, and its field_name", kind)
		}
		ch.MLException = &dashMLException{Location: in.Location, Name: in.FieldName, Paths: in.Paths}
	case kindMLModel, kindMLTry:
		ch.Name, ch.Version = in.Name, in.Version
	default:
		ch.Setting, ch.Mode, ch.Level, ch.Hosts, ch.Paths, ch.Name = in.Setting, in.Mode, in.Level, in.Hosts, in.Paths, in.Name
		ch.Text, ch.Files, ch.Number, ch.On, ch.RuleSet = in.Text, in.Files, in.Bytes, in.On, in.RuleSet
	}
	if global {
		return "global", ch, nil
	}
	return object(in.App), ch, nil
}

func orNone(list []string) string {
	if len(list) == 0 {
		return "nothing more"
	}
	return strings.Join(list, ", ")
}

// ---- preview_change ----

// Preview is the result of preview_change.
type Preview struct {
	What           string `json:"what" jsonschema:"the change as the IDS reads it"`
	Broad          bool   `json:"broad" jsonschema:"the change is for the whole application, or a rule off, or a setting: proposing it needs broad: true"`
	Application    string `json:"application"`
	Records        int    `json:"records" jsonschema:"the application's records the preview went through"`
	Alerts         int    `json:"alerts" jsonschema:"the alerts among them"`
	Since          string `json:"since,omitempty" jsonschema:"the oldest record looked at"`
	AlertsRemoved  int    `json:"alerts_removed" jsonschema:"alerts that would no longer be alerts"`
	RecordsRemoved int    `json:"records_removed" jsonschema:"records that would have no finding left"`
	AlertsAdded    int    `json:"alerts_added"`
	RealAttacks    int    `json:"real_attacks" jsonschema:"of the alerts removed, those a person marked real attack"`
	FalsePositives int    `json:"false_positives" jsonschema:"of the alerts removed, those a person marked false positive"`
	NotReviewed    int    `json:"not_reviewed" jsonschema:"of the alerts removed, those no person reviewed"`
	// ByAssistant (MA4): never part of the counts above.
	ByAssistant   map[string]int `json:"by_assistant,omitempty" jsonschema:"of the alerts removed, the verdicts of the assistant's marks no person has confirmed: not a review"`
	ByRule        []RuleCount    `json:"by_rule" jsonschema:"the alerts removed, by the rule that made them"`
	Examples      []AlertRow     `json:"examples" jsonschema:"alerts the change removes, real attacks first, at most 10"`
	Untested      []string       `json:"untested" jsonschema:"changes the records can't show the effect of, such as settings"`
	PendingOthers int            `json:"pending_others" jsonschema:"other changes waiting for the application, which a person sees with this one"`
	// The ML layer's part (section 6.4 of docs/ml/build-plan-ml-layer.md).
	AlertsRemovedByML int                 `json:"alerts_removed_by_ml,omitempty" jsonschema:"of the alerts removed, those only the ML layer made alerts"`
	AlertsAddedByML   int                 `json:"alerts_added_by_ml,omitempty" jsonschema:"alerts only the ML layer would add"`
	MLThreshold       *MLThresholdPreview `json:"ml_threshold,omitempty" jsonschema:"for kind ml_threshold: how many of the application's requests the model's score puts over the threshold now and with the change, in the last hour, day and week"`
	Advice            string              `json:"advice,omitempty"`
	Cut               []string            `json:"cut,omitempty"`
}

// MLThresholdPreview is the dashboard's preview of an application's new ML
// threshold, as it gives it.
type MLThresholdPreview struct {
	Application string     `json:"application"`
	Model       string     `json:"model"`
	From        float64    `json:"from" jsonschema:"the threshold in force"`
	To          float64    `json:"to" jsonschema:"the threshold after the change"`
	Periods     []MLPeriod `json:"periods"`
}

// MLPeriod is one period of the threshold preview.
type MLPeriod struct {
	Period string `json:"period" jsonschema:"1h, 24h or 7d"`
	Scored int    `json:"scored" jsonschema:"the application's requests the model scored"`
	Now    int    `json:"now" jsonschema:"those over the threshold in force"`
	Low    int    `json:"low" jsonschema:"those over the new threshold, at least"`
	High   int    `json:"high" jsonschema:"those over the new threshold, at most: below the threshold in force a request has a record only when something else found it, so the count comes from score bins 0.25 wide"`
	Exact  bool   `json:"exact" jsonschema:"low and high are equal: the new threshold is not lower"`
}

type dashPreview struct {
	Error          string         `json:"error"`
	Reach          string         `json:"reach"`
	Records        int            `json:"records"`
	Alerts         int            `json:"alerts"`
	Since          time.Time      `json:"since"`
	AlertsRemoved  int            `json:"alerts_removed"`
	RecordsRemoved int            `json:"records_removed"`
	AlertsAdded    int            `json:"alerts_added"`
	RealAttacks    int            `json:"real_attacks"`
	FalsePositives int            `json:"false_positives"`
	NotReviewed    int            `json:"not_reviewed"`
	ByAssistant    map[string]int `json:"by_assistant"`
	ByRule         []dashItem     `json:"by_rule"`
	Examples       []dashRow      `json:"examples"`
	Untested       []string       `json:"untested"`
	Change         struct {
		What  string `json:"what"`
		Broad bool   `json:"broad"`
	} `json:"change"`
	PendingOthers     int                 `json:"pending_others"`
	AlertsRemovedByML int                 `json:"alerts_removed_by_ml"`
	AlertsAddedByML   int                 `json:"alerts_added_by_ml"`
	MLThreshold       *MLThresholdPreview `json:"ml_threshold"`
}

func (s *Server) previewChange(ctx context.Context, in ChangeIn) (Preview, error) {
	obj, ch, err := in.change()
	if err != nil {
		return Preview{}, err
	}
	// The dashboard checks a change as it would add it, and an exception
	// needs its reason; a preview keeps nothing, the reason included.
	if strings.TrimSpace(ch.Reason) == "" {
		ch.Reason = "preview only"
	}
	var d dashPreview
	if err := s.post(ctx, "/api/changes/preview", map[string]any{"object": obj, "change": ch}, &d); err != nil {
		return Preview{}, err
	}
	if d.Error != "" {
		return Preview{}, fmt.Errorf("the IDS could not preview the change: %s", d.Error)
	}
	var c cuts
	p := Preview{What: d.Change.What, Broad: d.Change.Broad, Application: d.Reach, Records: d.Records, Alerts: d.Alerts, Since: when(d.Since),
		AlertsRemoved: d.AlertsRemoved, RecordsRemoved: d.RecordsRemoved, AlertsAdded: d.AlertsAdded, RealAttacks: d.RealAttacks,
		FalsePositives: d.FalsePositives, NotReviewed: d.NotReviewed, ByAssistant: d.ByAssistant, ByRule: ruleCounts(d.ByRule), Examples: []AlertRow{},
		Untested: nonNil(d.Untested), PendingOthers: d.PendingOthers,
		AlertsRemovedByML: d.AlertsRemovedByML, AlertsAddedByML: d.AlertsAddedByML, MLThreshold: d.MLThreshold}
	for _, r := range d.Examples {
		p.Examples = append(p.Examples, alertRow(r, &c))
	}
	switch {
	case p.RealAttacks > 0:
		p.Advice = fmt.Sprintf("Don't propose this: it removes %d %s a person marked real attack. Tell the person, and look for a narrower change.", p.RealAttacks, plural(p.RealAttacks, "alert", "alerts"))
	case p.ByAssistant["real_attack"] > 0:
		n := p.ByAssistant["real_attack"]
		p.Advice = fmt.Sprintf("Don't propose this: it removes %d %s the assistant marked real attack. Tell the person, and look for a narrower change.", n, plural(n, "alert", "alerts"))
	case p.Broad && ch.Kind == kindMLThreshold:
		p.Advice = "An ML threshold is for the whole application. When the false positives are in one field, try an ml_exception of that field on their paths first."
	case p.Broad:
		p.Advice = "This change is broad. Try a narrower one first: with paths, or skipping only the places where the false positives match."
	case p.AlertsRemoved == 0 && len(p.Untested) == 0:
		p.Advice = "This change removes no alert of the records."
	}
	p.Cut = c.list()
	return p, nil
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// ---- test_request ----

// TestRequestIn are the arguments of test_request.
type TestRequestIn struct {
	Request     string `json:"request" jsonschema:"the raw HTTP/1.1 request: the request line, the headers, an empty line and the body; lines may end in LF"`
	App         string `json:"app,omitempty" jsonschema:"test it as a request of this application; left out, the IDS picks the application by the Host header"`
	WithPending bool   `json:"with_pending,omitempty" jsonschema:"run it with the application's changes waiting to be applied, the proposals among them; needs app. Changes for every application (own rules, settings) are not included: they are applied apart"`
}

// Param is a parameter of a request as the IDS read it.
type Param struct {
	Name   string `json:"name"`
	Origin string `json:"origin" jsonschema:"where it came from, such as query or body"`
	Value  string `json:"value"`
}

// TestResult is the result of test_request.
type TestResult struct {
	Alert           bool             `json:"alert" jsonschema:"the request would be an alert"`
	Reasons         []string         `json:"reasons" jsonschema:"why it would be an alert: rule, profile, ml"`
	FoundBy         []string         `json:"found_by,omitempty" jsonschema:"with an ML layer: every layer that found something, whatever its mode: rule, profile, ml"`
	Score           int              `json:"score"`
	Threshold       int              `json:"threshold"`
	Application     string           `json:"application,omitempty"`
	Mode            string           `json:"mode,omitempty"`
	ParanoiaLevel   int              `json:"paranoia_level"`
	Config          string           `json:"config" jsonschema:"the configuration file it ran with"`
	PendingChanges  []string         `json:"pending_changes,omitempty" jsonschema:"the changes it ran with, not yet applied"`
	Complete        bool             `json:"complete" jsonschema:"the request was wholly inspected"`
	Findings        []Finding        `json:"findings"`
	ProfileFindings []ProfileFinding `json:"profile_findings"`
	ML              *AlertML         `json:"ml,omitempty" jsonschema:"what the ML layer found, when the configuration has one"`
	Millis          float64          `json:"ms"`
	FromRequest     struct {
		Method string  `json:"method"`
		Target string  `json:"target"`
		Params []Param `json:"params" jsonschema:"the parameters as the IDS read them"`
	} `json:"from_request"`
	Cut []string `json:"cut,omitempty"`
}

// maxTestRequest is the longest request test_request sends, as the
// dashboard's test tab takes.
const maxTestRequest = 1 << 20

func (s *Server) testRequest(ctx context.Context, in TestRequestIn) (TestResult, error) {
	if strings.TrimSpace(in.Request) == "" {
		return TestResult{}, errors.New("request: give the raw HTTP/1.1 request, such as \"GET /item?id=1 HTTP/1.1\\nHost: shop.example\\n\\n\"")
	}
	if len(in.Request) > maxTestRequest {
		return TestResult{}, fmt.Errorf("request: %d bytes, more than the test takes (1 MB)", len(in.Request))
	}
	if err := checkApp(in.App); err != nil {
		return TestResult{}, err
	}
	q := query("application", in.App)
	if in.WithPending {
		if in.App == "" {
			return TestResult{}, errors.New("with_pending needs app: the changes waiting are an application's")
		}
		q.Set("pending", object(in.App))
	}
	var d struct {
		Config struct {
			Name string `json:"name"`
		} `json:"config"`
		Level   int     `json:"paranoia_level"`
		Millis  float64 `json:"ms"`
		Pending *struct {
			Changes []string `json:"changes"`
		} `json:"pending"`
		Read struct {
			Method string `json:"method"`
			Target string `json:"target"`
			Params []struct {
				Name   string `json:"name"`
				Origin string `json:"origin"`
				Value  string `json:"value"`
			} `json:"params"`
		} `json:"read"`
		Result struct {
			AlertBy  []string `json:"alert_by"`
			FoundBy  []string `json:"found_by"`
			ML       *dashML  `json:"ml"`
			Analysis struct {
				Complete bool `json:"complete"`
			} `json:"analysis"`
			Application *struct {
				Name          string `json:"name"`
				Mode          string `json:"mode"`
				ParanoiaLevel int    `json:"paranoia_level"`
			} `json:"application"`
			Score struct {
				Total     int  `json:"total"`
				Threshold int  `json:"threshold"`
				Exceeded  bool `json:"exceeded"`
			} `json:"score"`
			Findings []dashFinding `json:"findings"`
			Profile  *struct {
				Findings []dashProfileFinding `json:"findings"`
			} `json:"profile"`
		} `json:"result"`
	}
	if err := s.d.call(ctx, http.MethodPost, "/api/test", q, rawBody(in.Request), &d); err != nil {
		return TestResult{}, err
	}
	var c cuts
	res := d.Result
	t := TestResult{Alert: len(res.AlertBy) > 0 || res.Score.Exceeded, Reasons: reasons(res.AlertBy), Score: res.Score.Total, Threshold: res.Score.Threshold,
		ParanoiaLevel: d.Level, Config: d.Config.Name, Complete: res.Analysis.Complete, Findings: findings(res.Findings, &c),
		ProfileFindings: []ProfileFinding{}, Millis: d.Millis}
	if len(t.Reasons) == 0 && res.Score.Exceeded {
		t.Reasons = []string{"rule"}
	}
	if a := res.Application; a != nil {
		t.Application, t.Mode, t.ParanoiaLevel = a.Name, a.Mode, a.ParanoiaLevel
	}
	if d.Pending != nil {
		t.PendingChanges = d.Pending.Changes
	}
	if res.Profile != nil {
		t.ProfileFindings = profileFindings(res.Profile.Findings, &c)
	}
	t.ML = mlView(res.ML, &c)
	if len(res.FoundBy) > 0 {
		t.FoundBy = reasons(res.FoundBy)
	}
	t.FromRequest.Method, t.FromRequest.Target = c.text(d.Read.Method, cutText), c.text(d.Read.Target, cutPath)
	t.FromRequest.Params = []Param{}
	for _, p := range d.Read.Params {
		if len(t.FromRequest.Params) == maxRows {
			c.notes = append(c.notes, fmt.Sprintf("only the first %d parameters", maxRows))
			break
		}
		t.FromRequest.Params = append(t.FromRequest.Params, Param{c.text(p.Name, cutText), p.Origin, c.text(p.Value, cutText)})
	}
	t.Cut = c.list()
	return t, nil
}

// ---- propose_change ----

// ProposeIn are the arguments of propose_change.
type ProposeIn struct {
	ChangeIn
	From  string `json:"from,omitempty" jsonschema:"the id of the alert the change came from, as list_alerts gives it; the person sees it with the proposal"`
	Broad bool   `json:"broad,omitempty" jsonschema:"say true to propose a broad change: for the whole application, a rule off, or a setting"`
}

// Proposed is the result of propose_change.
type Proposed struct {
	ID       string `json:"id" jsonschema:"give it to withdraw_proposal to take the proposal back"`
	What     string `json:"what"`
	Broad    bool   `json:"broad"`
	Proposal bool   `json:"proposal"`
	Via      string `json:"via" jsonschema:"the token the proposal shows it was made with"`
	Next     string `json:"next"`
}

func (s *Server) proposeChange(ctx context.Context, in ProposeIn) (Proposed, error) {
	obj, ch, err := in.change()
	if err != nil {
		return Proposed{}, err
	}
	if strings.TrimSpace(in.Reason) == "" {
		return Proposed{}, errors.New("reason: say what the alerts are and why they are false positives; the person who decides reads it")
	}
	if in.From != "" && !validID.MatchString(in.From) {
		return Proposed{}, fmt.Errorf("from %q: give an alert's id, as list_alerts gives it", in.From)
	}
	ch.From = in.From
	var d struct {
		ID       string `json:"id"`
		What     string `json:"what"`
		Broad    bool   `json:"broad"`
		Proposal bool   `json:"proposal"`
		Via      string `json:"via"`
	}
	if err := s.post(ctx, "/api/changes", map[string]any{"action": "add", "object": obj, "change": ch, "broad": in.Broad}, &d); err != nil {
		return Proposed{}, err
	}
	return Proposed{ID: d.ID, What: d.What, Broad: d.Broad, Proposal: d.Proposal, Via: d.Via,
		Next: "The proposal waits on the dashboard's Proposals page. An admin sees it with the IDS's preview and your reason, and applies it or turns it down; list_changes shows whether it is still waiting."}, nil
}

// ---- withdraw_proposal ----

// WithdrawIn are the arguments of withdraw_proposal.
type WithdrawIn struct {
	App string `json:"app" jsonschema:"the application the proposal is for, or global"`
	ID  string `json:"id" jsonschema:"the proposal's id"`
}

// Withdrawn is the result of withdraw_proposal.
type Withdrawn struct {
	Withdrawn string `json:"withdrawn" jsonschema:"the id of the proposal taken back"`
}

func (s *Server) withdrawProposal(ctx context.Context, in WithdrawIn) (Withdrawn, error) {
	if in.App != "global" && (in.App == "" || checkApp(in.App) != nil) {
		return Withdrawn{}, fmt.Errorf("app %q: give the application the proposal is for, or global", in.App)
	}
	if !validID.MatchString(in.ID) {
		return Withdrawn{}, fmt.Errorf("id %q: give the proposal's id, as propose_change or list_changes gives it", in.ID)
	}
	var d struct {
		Dropped string `json:"dropped"`
	}
	if err := s.post(ctx, "/api/changes", map[string]any{"action": "drop", "object": object(in.App), "id": in.ID}, &d); err != nil {
		return Withdrawn{}, err
	}
	return Withdrawn{Withdrawn: d.Dropped}, nil
}

// ---- Shared with the read tools ----

type dashFinding struct {
	RuleID   int    `json:"rule_id"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
	Location string `json:"location"`
	Side     string `json:"side"`
	Matched  string `json:"matched"`
	Data     string `json:"data"`
	Action   string `json:"action"`
	TryOut   bool   `json:"try_out"`
}

type dashProfileFinding struct {
	Kind     string `json:"kind"`
	Location string `json:"location"`
	Message  string `json:"message"`
}

func findings(list []dashFinding, c *cuts) []Finding {
	out := []Finding{}
	for _, f := range list {
		x := Finding{Rule: f.RuleID, Severity: f.Severity, Action: f.Action, Side: f.Side, TriedOut: f.TryOut}
		x.FromRequest.Location = c.text(f.Location, cutText)
		x.FromRequest.Message = c.text(f.Message, cutText)
		x.FromRequest.Matched = c.text(f.Matched, cutText)
		x.FromRequest.Data = c.text(f.Data, cutText)
		out = append(out, x)
	}
	return out
}

func profileFindings(list []dashProfileFinding, c *cuts) []ProfileFinding {
	out := []ProfileFinding{}
	for _, f := range list {
		var x ProfileFinding
		x.Kind = f.Kind
		x.FromRequest.Location = c.text(f.Location, cutText)
		x.FromRequest.Message = c.text(f.Message, cutText)
		out = append(out, x)
	}
	return out
}
