package dashboard

// From a mix to the IDS (X12 of docs/dashboard/development-plan-rule-sandbox.md): the
// differences between a mix and the rules the IDS runs, for every
// application or for one, become changes through the existing change path
// (W7–W11, N7): an analyst's are proposals, an admin's pending changes,
// applied after their preview as any change is. The sandbox applies
// nothing itself.

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/EfeSipahi/ids-system/internal/config"
	"github.com/EfeSipahi/ids-system/internal/engine"
	"github.com/EfeSipahi/ids-system/internal/profile"
)

// mixChange is one change a mix gives: what it does, to which object, and
// whether it is chosen at first.
type mixChange struct {
	// Key names it in the proposal: "off:942100", "skip:942100",
	// "setting:arg_length", "draft:99999".
	Key    string        `json:"key"`
	Group  string        `json:"group"`
	Object string        `json:"object"`
	Change pendingChange `json:"change"`
	What   string        `json:"what"`
	Chosen bool          `json:"chosen"`
	// Cannot says why this user can't propose it, if they can't.
	Cannot string `json:"cannot,omitempty"`
}

// The groups of a mix's changes, in their order.
const (
	groupOff     = "off"
	groupOn      = "on"
	groupSkip    = "skip"
	groupSetting = "setting"
	groupDraft   = "draft"
)

type mixProposal struct {
	Mix string `json:"mix"`
	// To is the object the rule and setting changes are for: "global"
	// (every application) or "app:NAME"; drafts are always own rules for
	// every application's object.
	To      string      `json:"to"`
	Changes []mixChange `json:"changes"`
	// Runs are the detection rules the IDS runs for To, Kept those of
	// them the mix holds.
	Runs  int      `json:"runs"`
	Kept  int      `json:"kept"`
	Notes []string `json:"notes"`
	// Applications are the IDS's applications, to choose one.
	Applications []string `json:"applications"`
}

// proposalBase is the IDS's configuration a mix is compared with: with the
// pending changes for every application when the mix runs with them, as
// those will be applied too.
func (s *Server) proposalBase(mix sandboxMix, notes *[]string) (*config.Product, *ruleSet, error) {
	t := s.test
	if t.ids < 0 || s.control.path == "" {
		return nil, nil, sandboxErr(http.StatusConflict, "%v", errNoConfig)
	}
	ci := t.configIndex(mix.Config)
	if ci != t.ids {
		return nil, nil, sandboxErr(http.StatusConflict, "only a mix of the IDS's configuration, %s, can become its changes; this one is of %s", filepath.Base(t.configs[t.ids]), mix.Config)
	}
	if mix.Pending {
		p, err := s.pendingProduct(notes)
		if err != nil {
			return nil, nil, err
		}
		if p != nil {
			rs, err := t.ruleSet(setKey{ci, 0, objectGlobal}, p)
			if err != nil {
				return nil, nil, sandboxErr(http.StatusUnprocessableEntity, "the configuration with the pending changes can't be loaded: %v", err)
			}
			return p, rs, nil
		}
	}
	p, err := config.Load(t.configs[ci])
	if err != nil {
		return nil, nil, sandboxErr(http.StatusInternalServerError, "the IDS's configuration can't be read: %v", err)
	}
	rs, err := t.ruleSet(setKey{ci, 0, ""}, nil)
	if err != nil {
		return nil, nil, sandboxErr(http.StatusInternalServerError, "the IDS's configuration can't be loaded: %v", err)
	}
	return p, rs, nil
}

// proposal works out the changes that make the IDS run, for to, what the
// mix runs. admin says whether the user may add every kind of change.
func (s *Server) proposal(mix sandboxMix, to string, admin bool) (mixProposal, error) {
	pr := mixProposal{Mix: mix.ID, To: to, Changes: []mixChange{}, Notes: []string{}, Applications: []string{}}
	base, rs, err := s.proposalBase(mix, &pr.Notes)
	if err != nil {
		return pr, err
	}
	for _, a := range base.Applications {
		pr.Applications = append(pr.Applications, a.Name)
	}
	if err := checkObject(to); err != nil {
		return pr, sandboxErr(http.StatusBadRequest, "%v", err)
	}
	var app *profile.AppConfig
	if to != objectGlobal {
		i := slices.IndexFunc(base.Applications, func(a profile.AppConfig) bool { return a.Name == objectApp(to) })
		if i < 0 {
			return pr, sandboxErr(http.StatusBadRequest, "the IDS has no application %q", objectApp(to))
		}
		app = &base.Applications[i]
	}
	who := "every application"
	level := base.Level()
	off, skips, settings := map[int]bool{}, map[int][]string{}, map[string]string{}
	if app != nil {
		who = app.Name
		if app.Loaded != nil {
			if app.Loaded.ParanoiaLevel > 0 {
				level = app.Loaded.ParanoiaLevel
			}
			// Groups and tags are their rules. An exception for some
			// paths, or a rule tried out, still runs the rule for the
			// rest: a mix holds rules, not paths.
			var list []profile.ExceptionStatus
			if set, err := profile.NewSet(rs.rules, []profile.AppConfig{*app}, false); err == nil {
				list = set.Apps()[0].Exceptions
			}
			for _, ex := range list {
				ids := ex.RuleIDs
				if ex.Rule != 0 {
					ids = []int{ex.Rule}
				}
				switch {
				case ex.Setting != "" && ex.Value != nil:
					settings[ex.Setting] = *ex.Value
				case len(ex.Paths) > 0 || ex.TryOut:
				case ex.Off:
					for _, id := range ids {
						off[id] = true
					}
				case len(ex.Skip) > 0:
					for _, id := range ids {
						skips[id] = slices.Sorted(slices.Values(append(skips[id], ex.Skip...)))
					}
				}
			}
		}
	}
	excluded := map[int]bool{}
	for _, ex := range base.Exclude {
		excluded[ex.ID] = true
	}
	inMix := map[int]bool{}
	for _, id := range mix.Rules {
		inMix[id] = true
	}
	statuses := map[int]engine.RuleStatus{}
	for _, st := range rs.rules.Statuses() {
		statuses[st.ID] = st
	}
	forApp := func(st engine.RuleStatus) bool {
		return app == nil || len(st.Applications) == 0 || slices.Contains(st.Applications, app.Name)
	}

	add := func(key, group, object string, ch pendingChange) {
		c := mixChange{Key: key, Group: group, Object: object, Change: ch, Chosen: group != groupOff && group != groupOn}
		if group == groupDraft {
			rule, _ := oneOwnRule(ch.Text)
			c.What = fmt.Sprintf("Draft rule %d as a new own rule, %s, for %s: %s", rule.ID, rule.Severity, forWhom(rule.Applications), rule.Msg)
			if ch.Own != nil {
				c.Change.Text = ""
			}
		} else {
			x := ch
			x.Reason = "-"
			if err := checkChange(object, &x); err == nil {
				c.What = x.What
			}
		}
		if !admin && !analystMay(object, c.Change) {
			switch {
			case group == groupDraft:
				c.Cannot = "it is written as text, which an admin proposes; write it with the form to propose it"
			default:
				c.Cannot = "switching a rule off or on for every application is an admin's change; choose an application to propose it for one"
			}
			c.Chosen = false
		}
		pr.Changes = append(pr.Changes, c)
	}

	// Rules the IDS runs for to that the mix leaves out: off. Switching a
	// rule off or back on is listed but not chosen at first: a mix holds
	// what it started from too, so the user says which they mean.
	var runs, kept int
	var ownOut []string
	for _, id := range slices.Sorted(maps.Keys(statuses)) {
		st := statuses[id]
		if !st.Active || st.ParanoiaLevel == 0 || st.ParanoiaLevel > level || !forApp(st) || off[id] {
			continue
		}
		runs++
		if inMix[id] {
			kept++
			continue
		}
		switch {
		case app != nil:
			add("off:"+strconv.Itoa(id), groupOff, to, pendingChange{Kind: kindRuleOff, Rule: id})
		case st.Own:
			ownOut = append(ownOut, strconv.Itoa(id))
		default:
			add("off:"+strconv.Itoa(id), groupOff, to, pendingChange{Kind: kindExclude, Rule: id})
		}
	}
	pr.Runs, pr.Kept = runs, kept
	if len(ownOut) > 0 {
		pr.Notes = append(pr.Notes, fmt.Sprintf("own rules the mix leaves out (%s) are not switched off for every application; remove one on its page if it should go", strings.Join(ownOut, ", ")))
	}

	// The mix's rules: back on, exceptions, and what can't be changed here.
	// An exception only adds the places the mix skips; the application's
	// own exceptions stay.
	var above, missing, stay []string
	for _, id := range mix.Rules {
		st, ok := statuses[id]
		if !ok {
			missing = append(missing, strconv.Itoa(id))
			continue
		}
		key := strconv.Itoa(id)
		if !st.Active {
			if excluded[id] && app == nil {
				add("on:"+key, groupOn, to, pendingChange{Kind: kindInclude, Rule: id})
			} else if excluded[id] {
				pr.Notes = append(pr.Notes, fmt.Sprintf("rule %d is switched off for every application (%s); only that change, for every application, takes it back", id, st.Reason))
			} else {
				pr.Notes = append(pr.Notes, fmt.Sprintf("rule %d is not loaded: %s", id, st.Reason))
			}
			continue
		}
		if st.ParanoiaLevel > level {
			above = append(above, key)
		}
		if !forApp(st) {
			pr.Notes = append(pr.Notes, fmt.Sprintf("own rule %d is for %s, not %s; its applications are changed on its page", id, forWhom(st.Applications), app.Name))
			continue
		}
		if app == nil {
			continue
		}
		want := slices.Sorted(slices.Values(mix.Skips[key]))
		have := skips[id]
		switch {
		case off[id] && len(want) == 0:
			add("on:"+key, groupOn, to, pendingChange{Kind: kindRuleOn, Rule: id})
			pr.Changes[len(pr.Changes)-1].Chosen = false
		case off[id]:
			// A skip takes the place of the rule's off.
			add("skip:"+key, groupSkip, to, pendingChange{Kind: kindRuleSkip, Rule: id, Targets: want})
		default:
			// A skip change adds its places to those the rule skips.
			if more := slices.DeleteFunc(slices.Clone(want), func(v string) bool { return slices.Contains(have, v) }); len(more) > 0 {
				add("skip:"+key, groupSkip, to, pendingChange{Kind: kindRuleSkip, Rule: id, Targets: more})
			}
			if slices.ContainsFunc(have, func(v string) bool { return !slices.Contains(want, v) }) {
				stay = append(stay, fmt.Sprintf("rule %d skips %s", id, strings.Join(have, ", ")))
			}
		}
	}
	if len(stay) > 0 {
		pr.Notes = append(pr.Notes, fmt.Sprintf("the exceptions of %s stay, which the mix ran without: %s", who, strings.Join(stay, "; ")))
	}
	if len(above) > 0 {
		pr.Notes = append(pr.Notes, fmt.Sprintf("%d %s above level %d, which the IDS runs for %s: the IDS runs them only at a higher level, which is a change of its own (%s)",
			len(above), plural(len(above), "rule of the mix is", "rules of the mix are"), level, who, strings.Join(above, ", ")))
	}
	if len(missing) > 0 {
		pr.Notes = append(pr.Notes, fmt.Sprintf("rules of the mix the configuration does not have are left out: %s", strings.Join(missing, ", ")))
	}

	// Exceptions and settings are an application's (W6).
	want := maps.Clone(mix.Settings)
	if want == nil {
		want = map[string]string{}
	}
	if mix.Threshold > 0 {
		// CRS's threshold is the same for every request: no profile and
		// no change of the dashboard sets it.
		pr.Notes = append(pr.Notes, fmt.Sprintf("the mix ran with a threshold of %d; the IDS's threshold is CRS's, the same for every application, and no change of the dashboard sets it", mix.Threshold))
	}
	if mix.ML && mix.MLThreshold != nil {
		// An application's ML threshold is a change of its own, with the
		// threshold preview (section 6.4 of docs/ml/build-plan-ml-layer.md).
		pr.Notes = append(pr.Notes, fmt.Sprintf("the mix ran the ML layer with a threshold of %s; an application's ML threshold is set on its Settings tab, whose preview counts the requests it would find", formatThreshold(*mix.MLThreshold)))
	}
	switch {
	case app == nil && (len(want) > 0 || len(mix.Skips) > 0):
		pr.Notes = append(pr.Notes, "exceptions and CRS settings are an application's: choose an application to propose them for it")
	case app != nil:
		for _, name := range slices.Sorted(maps.Keys(want)) {
			if v, ok := settings[name]; ok && v == want[name] {
				continue
			}
			value := want[name]
			add("setting:"+name, groupSetting, to, pendingChange{Kind: kindSetting, Setting: name, Value: &value})
		}
		var kept []string
		for _, name := range slices.Sorted(maps.Keys(settings)) {
			if _, ok := want[name]; !ok {
				kept = append(kept, fmt.Sprintf("%s = %q", name, settings[name]))
			}
		}
		if len(kept) > 0 {
			pr.Notes = append(pr.Notes, fmt.Sprintf("the CRS settings of %s stay, which the mix ran without: %s", app.Name, strings.Join(kept, ", ")))
		}
	}

	// Drafts become own rules, for every application's object.
	for _, d := range mix.Drafts {
		ch := pendingChange{Kind: kindOwnRuleAdd, Text: d.Text}
		if form, ok := formOf(d.ID, d.Text); ok {
			ch.Own = form
		}
		add("draft:"+strconv.Itoa(d.ID), groupDraft, objectGlobal, ch)
	}
	return pr, nil
}

// idAction finds a rule's id action in its text.
var idAction = regexp.MustCompile(`(\bid:\s*'?)(\d+)`)

// renumber gives the rule of text the number to in place of from.
func renumber(text string, from, to int) string {
	done := false
	return idAction.ReplaceAllStringFunc(text, func(m string) string {
		sub := idAction.FindStringSubmatch(m)
		if done || sub[2] != strconv.Itoa(from) {
			return m
		}
		done = true
		return sub[1] + strconv.Itoa(to)
	})
}

// apiSandboxProposal lists the changes a mix gives for ?to=.
func (s *Server) apiSandboxProposal(w http.ResponseWriter, r *http.Request) {
	mix, ok := s.mixOf(w, r)
	if !ok {
		return
	}
	q := s.who(r)
	if !s.tokenLimit(w, q, limitHeavy) {
		return
	}
	to := r.URL.Query().Get("to")
	if to == "" {
		to = objectGlobal
	}
	admin := allows(q.Role, RoleAdmin)
	pr, err := s.proposal(mix, to, admin)
	if err != nil {
		s.writeTestError(w, err)
		return
	}
	tokenCannot(q, &pr)
	writeJSON(w, http.StatusOK, pr)
}

// tokenCannot adds to a mix's changes why an access token may not propose
// them (MA3, MA5, MA7 of docs/mcp/development-plan-mcp-2.md): a draft
// written as text, for one.
func tokenCannot(q requester, pr *mixProposal) {
	if q.Token == nil {
		return
	}
	for i, c := range pr.Changes {
		if c.Cannot != "" {
			continue
		}
		if msg := tokenMay(q.Role, c.Object, c.Change); msg != "" {
			pr.Changes[i].Cannot = msg
			pr.Changes[i].Chosen = false
		}
	}
}

// mixProposed is what became of one chosen change.
type mixProposed struct {
	What     string `json:"what"`
	Object   string `json:"object"`
	Proposal bool   `json:"proposal,omitempty"`
	Error    string `json:"error,omitempty"`
}

// apiSandboxPropose adds the chosen changes of a mix's proposal, in its
// order, as the changes API adds one: an analyst's as proposals, an
// admin's as pending changes; each is logged. One that fails is said and
// the others still go. The list is worked out again here, so the keys
// must still name changes of it.
func (s *Server) apiSandboxPropose(w http.ResponseWriter, r *http.Request) {
	var in struct {
		To     string   `json:"to"`
		Keys   []string `json:"keys"`
		Reason string   `json:"reason"`
		// Broad, from an access token, says that the broad changes among
		// the chosen are meant (MC4).
		Broad bool `json:"broad"`
	}
	if err := readJSON(w, r, maxChangeBody, &in); err != nil {
		badRequest(w, err)
		return
	}
	mix, ok := s.mixOf(w, r)
	if !ok {
		return
	}
	q := s.who(r)
	user := q.User
	admin := allows(q.Role, RoleAdmin)
	pr, err := s.proposal(mix, in.To, admin)
	if err != nil {
		s.writeTestError(w, err)
		return
	}
	tokenCannot(q, &pr)
	chosen := map[string]bool{}
	for _, k := range in.Keys {
		if !slices.ContainsFunc(pr.Changes, func(c mixChange) bool { return c.Key == k }) {
			s.writeTestError(w, sandboxErr(http.StatusConflict, "the mix or the IDS changed since the changes were listed (%s is no longer one); list them again", k))
			return
		}
		chosen[k] = true
	}
	if len(chosen) == 0 {
		s.writeTestError(w, sandboxErr(http.StatusBadRequest, "choose the changes to propose"))
		return
	}
	in.Reason = strings.TrimSpace(in.Reason)
	for _, c := range pr.Changes {
		if chosen[c.Key] && c.Group != groupDraft && in.Reason == "" && c.Change.Kind != kindRuleOn && c.Change.Kind != kindInclude {
			s.writeTestError(w, sandboxErr(http.StatusBadRequest, "give a reason: the IDS shows it next to the exception"))
			return
		}
	}
	done := []mixProposed{}
	for _, c := range pr.Changes {
		if !chosen[c.Key] {
			continue
		}
		out := mixProposed{What: c.What, Object: c.Object}
		ch := c.Change
		// A token's change is always a proposal (MA1), with the token.
		ch.Reason, ch.User, ch.Proposal = in.Reason, user, !admin || q.Token != nil
		ch.Via, ch.Broad = q.via(), broadChange(c.Object, ch)
		if c.Cannot != "" {
			out.Error = c.Cannot
			done = append(done, out)
			continue
		}
		if q.Token != nil {
			ch.TokenID = q.Token.ID
			status, msg, err := s.tokenProposalCheck(q, c.Object, in.Broad, ch)
			if err == nil && status == 0 {
				if wait := s.tokens.take(q.Token.ID, limitProposals); wait > 0 {
					msg = "the token's limit of 20 proposals an hour is reached; try again in " + waitText(int(wait.Seconds())+1)
				}
			}
			if err != nil {
				msg = err.Error()
			}
			if msg != "" {
				out.Error = msg
				done = append(done, out)
				continue
			}
		}
		if c.Group == groupDraft && ch.Own == nil {
			// A draft written as text keeps its text, with the number
			// the next own rule gets in place of its draft number.
			id, _ := strconv.Atoi(strings.TrimPrefix(c.Key, "draft:"))
			next, err := s.control.nextOwn()
			if err != nil {
				out.Error = err.Error()
				done = append(done, out)
				continue
			}
			ch.Text = renumber(ch.Text, id, next)
		}
		got, err := s.control.add(c.Object, ch)
		if err != nil {
			if q.Token != nil {
				s.tokens.giveBack(q.Token.ID, limitProposals)
			}
			var te *testError
			if errors.As(err, &te) {
				out.Error = te.msg
			} else {
				out.Error = err.Error()
			}
			done = append(done, out)
			continue
		}
		action := actionChangeAdded
		if got.Proposal {
			action = actionChangeProposed
		}
		s.logChange(change{User: user, Action: action, Object: c.Object, What: []string{got.What}, Reason: got.Reason, Via: q.via()})
		out.What, out.Proposal = got.What, got.Proposal
		done = append(done, out)
	}
	writeJSON(w, http.StatusOK, map[string]any{"done": done})
}
