package dashboard

// Draft rules of a mix (X2, stage 5 of docs/dashboard/development-plan-rule-sandbox.md):
// own rules written only in the sandbox, with the own-rule form or as text,
// checked as own rules are (N4) and never applied. A mix runs its drafts
// after its configuration's own rules, in an own-rules file kept in memory.
// The configuration is the one on disk, or the one with the pending changes
// for every application when the mix asks for it.

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/EfeSipahi/ids-system/internal/config"
	"github.com/EfeSipahi/ids-system/internal/engine"
	"github.com/EfeSipahi/ids-system/internal/profile"
)

// maxMixDrafts is how many draft rules a mix may have.
const maxMixDrafts = 20

// sandboxDraft is a rule written only in a mix: its number and its
// SecLang text, which holds the same number.
type sandboxDraft struct {
	ID   int    `json:"id"`
	Text string `json:"text"`
}

// draftName names a draft's text in the check's messages ("draft:2: ...").
const draftName = "draft"

// draftPlace is where a message of the check says the problem is: the
// text's name and line, and the rule's number, which the draft's message
// starts with already.
var draftPlace = regexp.MustCompile(`(?:draft|rule):(\d+): (?:rule \d+: )?`)

// draftMessage turns a message of the check into one about a draft's
// text: "line 2: ..." for "draft:2: rule 99999: ...".
func draftMessage(err error) string {
	return draftPlace.ReplaceAllString(err.Error(), "line $1: ")
}

// pendingProduct builds the IDS's configuration with the pending changes
// for every application, or returns nil, with a note, when there are none.
func (s *Server) pendingProduct(notes *[]string) (*config.Product, error) {
	if s.control.path == "" {
		return nil, sandboxErr(http.StatusConflict, "%v", errNoConfig)
	}
	list, err := s.control.pending("global")
	if err != nil {
		return nil, sandboxErr(http.StatusInternalServerError, "the pending changes can't be read: %v", err)
	}
	if len(list) == 0 {
		*notes = append(*notes, "there are no pending changes for every application; the mix runs on the configuration as it is")
		return nil, nil
	}
	b, err := s.control.build("global", list)
	if err != nil {
		return nil, sandboxErr(http.StatusUnprocessableEntity, "the pending changes for every application can't be built: %v", err)
	}
	return b.product, nil
}

// mixBase is the configuration a mix's drafts are added to: with the
// pending changes when the mix runs with them, otherwise as on disk.
func (s *Server) mixBase(mix sandboxMix, ci int, notes *[]string) (*config.Product, error) {
	if mix.Pending {
		p, err := s.pendingProduct(notes)
		if err != nil || p != nil {
			return p, err
		}
	}
	p, err := config.Load(s.test.configs[ci])
	if err != nil {
		return nil, sandboxErr(http.StatusInternalServerError, "the configuration %s can't be read: %v", mix.Config, err)
	}
	return p, nil
}

// mixProduct builds the configuration a mix runs on when it is not the
// one on disk, or returns nil.
func (s *Server) mixProduct(mix sandboxMix, ms *mixSets) (*config.Product, error) {
	if len(mix.Drafts) == 0 {
		if !mix.Pending {
			return nil, nil
		}
		return s.pendingProduct(&ms.notes)
	}
	base, err := s.mixBase(mix, ms.ci, &ms.notes)
	if err != nil {
		return nil, err
	}
	// The configuration may have changed since the drafts were saved: an
	// own rule applied since may have taken a draft's number.
	if err := checkDraftsOn(base, mix.Config, mix.Drafts); err != nil {
		return nil, err
	}
	return withDrafts(base, mix.Drafts)
}

// withDrafts returns base with the drafts after its own rules, in an
// own-rules file read through ReadFile; a configuration without own rules
// gets one of the drafts only.
func withDrafts(base *config.Product, drafts []sandboxDraft) (*config.Product, error) {
	p := *base
	read := base.ReadFile
	if read == nil {
		read = os.ReadFile
	}
	var text bytes.Buffer
	path := base.OwnRules
	if path != "" {
		data, err := read(path)
		if err != nil {
			return nil, sandboxErr(http.StatusInternalServerError, "the own rules can't be read: %v", err)
		}
		text.Write(bytes.TrimRight(data, "\n"))
		text.WriteString("\n\n")
	} else {
		path = filepath.Join(filepath.Dir(base.Files[0]), "sandbox-drafts.conf")
	}
	text.WriteString("# The draft rules of a mix of the sandbox, never applied\n")
	for _, d := range drafts {
		text.WriteString("\n" + strings.TrimRight(d.Text, "\n") + "\n")
	}
	own := text.Bytes()
	p.OwnRules = path
	p.ReadFile = func(name string) ([]byte, error) {
		if name == path {
			return own, nil
		}
		return read(name)
	}
	return &p, nil
}

// ownOf returns what a draft must leave alone in a configuration: the
// numbers of its own rules; and the applications a draft may name, with
// "none" for requests of no application.
func ownOf(p *config.Product) (taken map[int]bool, apps map[string]bool, err error) {
	rules, err := engine.ReadOwnRules(p.Config)
	if err != nil {
		return nil, nil, sandboxErr(http.StatusInternalServerError, "the own rules can't be read: %v", err)
	}
	taken = map[int]bool{}
	for _, r := range rules {
		taken[r.ID] = true
	}
	apps = map[string]bool{profile.NoApplication: true}
	for _, a := range p.Applications {
		apps[a.Name] = true
	}
	return taken, apps, nil
}

// checkDraft checks one draft: one rule of its own number in the own
// rules' range, none of taken, for applications of the configuration, and
// checked and compiled as an own rule is (N4).
func checkDraft(d sandboxDraft, config string, taken map[int]bool, apps map[string]bool) error {
	bad := func(format string, args ...any) error {
		return sandboxErr(http.StatusBadRequest, "draft rule %d: "+format, append([]any{d.ID}, args...)...)
	}
	rule, err := oneOwnRule(d.Text)
	if err != nil {
		return bad("%s", draftMessage(err))
	}
	switch {
	case rule.ID != d.ID:
		return bad("its text is rule %d; a draft keeps its number", rule.ID)
	case d.ID < engine.OwnFirstID || d.ID > engine.OwnLastID:
		return bad("own rules use the numbers %d to %d", engine.OwnFirstID, engine.OwnLastID)
	case taken[d.ID]:
		return bad("%s has an own rule of this number; give the draft another", config)
	}
	for _, a := range rule.Applications {
		if !apps[a] {
			return bad("it is for the application %s, which %s does not have", a, config)
		}
	}
	if err := engine.CheckOwnText(draftName, []byte(d.Text)); err != nil {
		return bad("%s", draftMessage(err))
	}
	return nil
}

// checkDraftsOn checks a mix's drafts against the configuration they are
// added to: each one alone, and no number twice.
func checkDraftsOn(base *config.Product, config string, drafts []sandboxDraft) error {
	taken, apps, err := ownOf(base)
	if err != nil {
		return err
	}
	seen := map[int]bool{}
	for _, d := range drafts {
		if seen[d.ID] {
			return sandboxErr(http.StatusBadRequest, "two draft rules have the number %d", d.ID)
		}
		seen[d.ID] = true
		if err := checkDraft(d, config, taken, apps); err != nil {
			return err
		}
	}
	return nil
}

// checkDrafts checks a mix's drafts when it is saved. A draft is always in
// its mix, so its number is taken out of the mix's rules.
func (s *Server) checkDrafts(m *sandboxMix) error {
	if len(m.Drafts) > maxMixDrafts {
		return sandboxErr(http.StatusBadRequest, "a mix has at most %d draft rules", maxMixDrafts)
	}
	if len(m.Drafts) == 0 {
		return nil
	}
	var notes []string
	base, err := s.mixBase(*m, s.test.configIndex(m.Config), &notes)
	if err != nil {
		return err
	}
	if err := checkDraftsOn(base, m.Config, m.Drafts); err != nil {
		return err
	}
	m.Rules = slices.DeleteFunc(m.Rules, func(id int) bool {
		return slices.ContainsFunc(m.Drafts, func(d sandboxDraft) bool { return d.ID == id })
	})
	return nil
}

// nextDraftID is the highest number from 99,999 down that is not taken, so
// a draft's number keeps clear of the own rules, which count up from 1,000
// (N3).
func nextDraftID(taken map[int]bool) (int, error) {
	for id := engine.OwnLastID; id >= engine.OwnFirstID; id-- {
		if !taken[id] {
			return id, nil
		}
	}
	return 0, errors.New("every own-rule number is taken")
}

// draftRow is a draft as the page lists it: the rule read from its text,
// the form when the form writes it exactly so, and a request written from
// the form's conditions, which it should match (X8), or why there is none.
type draftRow struct {
	ownRuleRow
	Request *testExample `json:"request,omitempty"`
	Why     string       `json:"why,omitempty"`
}

// draftRows reads a mix's drafts for the page; apps are the applications
// of the mix's configuration, for the requests.
func draftRows(drafts []sandboxDraft, apps []profile.AppConfig) []draftRow {
	rows := []draftRow{}
	for _, d := range drafts {
		row := draftRow{ownRuleRow: ownRuleRow{OwnRule: engine.OwnRule{ID: d.ID, Text: d.Text}}}
		if rule, err := oneOwnRule(d.Text); err == nil {
			row.OwnRule = rule
			row.Text = d.Text
		}
		row.Form, _ = formOf(d.ID, d.Text)
		if row.Form == nil {
			row.Why = "it is written as text"
		} else if text, client, why := ownRequest(*row.Form, apps); why != "" {
			row.Why = why
		} else {
			row.Request = &testExample{Name: fmt.Sprintf("Draft rule %d: %s", d.ID, row.Msg), Text: text, Writable: true, Client: client, ExpectIDs: []int{d.ID}}
		}
		rows = append(rows, row)
	}
	return rows
}

// apiSandboxDraft answers with the draft rule a form or a text gives, as
// the New rule form's Show the rule does: its number (for a new rule of
// the form, the highest free from 99,999 down), its text, its form when
// the text is the form's, and why it can't be saved, if it can't. Nothing
// is saved; the page saves the mix with it. An analyst may write a draft
// as text: a draft is never applied.
func (s *Server) apiSandboxDraft(w http.ResponseWriter, r *http.Request) {
	var in ownDraft
	if err := readJSON(w, r, maxChangeBody, &in); err != nil {
		badRequest(w, err)
		return
	}
	mix, ok := s.mixOf(w, r)
	if !ok || !s.tokenLimit(w, s.who(r), limitHeavy) {
		return
	}
	if in.Rule != 0 && !slices.ContainsFunc(mix.Drafts, func(d sandboxDraft) bool { return d.ID == in.Rule }) {
		s.writeTestError(w, sandboxErr(http.StatusNotFound, "the mix has no draft rule %d", in.Rule))
		return
	}
	var notes []string
	base, err := s.mixBase(mix, s.test.configIndex(mix.Config), &notes)
	if err != nil {
		s.writeTestError(w, err)
		return
	}
	taken, apps, err := ownOf(base)
	if err != nil {
		s.writeTestError(w, err)
		return
	}
	for _, d := range mix.Drafts {
		if d.ID != in.Rule {
			taken[d.ID] = true
		}
	}
	answer := map[string]any{"rule": in.Rule, "text": in.Text}
	d := sandboxDraft{ID: in.Rule, Text: in.Text}
	switch {
	case in.Own != nil:
		if d.ID == 0 {
			if d.ID, err = nextDraftID(taken); err != nil {
				break
			}
		}
		d.Text, err = ownText(d.ID, *in.Own)
	case d.ID == 0:
		var rule engine.OwnRule
		if rule, err = oneOwnRule(d.Text); err == nil {
			d.ID = rule.ID
		}
	}
	if err == nil {
		err = checkDraft(d, mix.Config, taken, apps)
	}
	answer["rule"], answer["text"] = d.ID, d.Text
	if err != nil {
		var te *testError
		if errors.As(err, &te) {
			answer["error"] = te.msg
		} else {
			answer["error"] = err.Error()
		}
		writeJSON(w, http.StatusOK, answer)
		return
	}
	rule, _ := oneOwnRule(d.Text)
	answer["form"], _ = formOf(d.ID, d.Text)
	answer["what"] = fmt.Sprintf("Draft rule %d, %s, for %s: %s", d.ID, rule.Severity, forWhom(rule.Applications), rule.Msg)
	writeJSON(w, http.StatusOK, answer)
}
