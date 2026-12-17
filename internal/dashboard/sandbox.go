package dashboard

// The rule sandbox (docs/dashboard/development-plan-rule-sandbox.md, X1–X16): each
// analyst or admin keeps mixes of rules, each with requests, and runs them
// with nothing of the IDS changed. A mix is the rules of one configuration
// of the Test tab with every rule outside the mix switched off and the
// level at 4, so every chosen rule runs (X4); the rules that are not
// detection (setup, common exceptions, level gates, the score and the
// helper rules without a level) always run (X5). This file keeps the
// mixes; sandbox_run.go runs them.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/EfeSipahi/ids-system/internal/engine"
	"github.com/EfeSipahi/ids-system/internal/profile"
)

const (
	// sandboxFolder is the folder of the state folder that holds each
	// user's mixes, one file per user (X7).
	sandboxFolder = "sandboxes"
	// The limits of X7 and X8.
	maxMixes         = 20
	maxSandboxBytes  = 4 << 20
	maxMixRequests   = 50
	maxMixName       = 80
	maxMixRules      = 2000
	maxMixExpect     = 50
	maxMixSkips      = 200
	maxThreshold     = 10000
	maxSandboxUpdate = maxSandboxBytes + 64<<10
)

// sandboxFile is one user's mixes.
type sandboxFile struct {
	// Open is the mix the Rules tab adds to and the navigation names.
	Open  string       `json:"open,omitempty"`
	Mixes []sandboxMix `json:"mixes"`
}

// sandboxMix is a mix of rules with its requests and settings.
type sandboxMix struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Config is a configuration of the Test tab, by its file name.
	Config string `json:"config"`
	// Pending, with the IDS's configuration only, runs the mix on the
	// configuration with the pending changes for every application, so
	// own rules waiting there can be in the mix (X2).
	Pending bool `json:"pending,omitempty"`
	// Rules are the detection rules of the mix, CRS's and own.
	Rules []int `json:"rules"`
	// Drafts are rules written only in the sandbox (X2, stage 5).
	Drafts []sandboxDraft `json:"drafts,omitempty"`
	// Threshold replaces the configuration's inbound threshold; 0 keeps
	// it. Settings are CRS settings and Skips exceptions, by rule id
	// (X11).
	Threshold int `json:"threshold,omitempty"`
	// ML runs the configuration's ML layer on the mix's requests, its
	// finding counting as an alert, and MLThreshold replaces the model's
	// threshold (ML11); with ML off the mix is the rules alone.
	ML          bool                `json:"ml,omitempty"`
	MLThreshold *float64            `json:"ml_threshold,omitempty"`
	Settings    map[string]string   `json:"settings,omitempty"`
	Skips       map[string][]string `json:"skips,omitempty"`
	Requests    []sandboxRequest    `json:"requests"`
	Created     time.Time           `json:"created"`
	Updated     time.Time           `json:"updated"`
	// Via is the access token the mix was made with, and ChangedVia the
	// one of its latest change, empty when a person made it: the
	// assistant's work (MA5 of docs/mcp/development-plan-mcp-2.md). The
	// dashboard sets both; what a request says of them is not kept.
	Via        string `json:"via,omitempty"`
	ChangedVia string `json:"changed_via,omitempty"`
}

// sandboxRequest is one request of a mix, with what it should give.
type sandboxRequest struct {
	Name     string `json:"name"`
	Text     string `json:"text"`
	Client   string `json:"client,omitempty"`
	BodyCRLF bool   `json:"body_crlf,omitempty"`
	// Response is the request's response as raw text, or "" for none
	// (B10 of docs/engine/development-plan-response-rules.md).
	Response string `json:"response,omitempty"`
	// Expect is "alert", "no alert" or "" (nothing expected of the
	// score); ExpectIDs must match and NoExpectIDs must not.
	Expect      string `json:"expect,omitempty"`
	ExpectIDs   []int  `json:"expect_ids,omitempty"`
	NoExpectIDs []int  `json:"no_expect_ids,omitempty"`
}

// sandboxStore keeps the users' mixes in the state folder.
type sandboxStore struct {
	dir string
}

func (st sandboxStore) path(user string) string {
	return filepath.Join(st.dir, user+".json")
}

// read returns a user's mixes; none when the user has no file.
func (st sandboxStore) read(user string) (sandboxFile, error) {
	sf := sandboxFile{Mixes: []sandboxMix{}}
	if !validName.MatchString(user) {
		return sf, fmt.Errorf("%q is not a user name", user)
	}
	data, err := os.ReadFile(st.path(user))
	if errors.Is(err, os.ErrNotExist) {
		return sf, nil
	}
	if err != nil {
		return sf, err
	}
	if err := json.Unmarshal(data, &sf); err != nil {
		return sf, fmt.Errorf("%s can't be read: %v", st.path(user), err)
	}
	if sf.Mixes == nil {
		sf.Mixes = []sandboxMix{}
	}
	return sf, nil
}

// update changes a user's mixes under the user's lock and writes them.
func (st sandboxStore) update(user string, change func(*sandboxFile) error) (sandboxFile, error) {
	if !validName.MatchString(user) {
		return sandboxFile{}, fmt.Errorf("%q is not a user name", user)
	}
	if err := os.MkdirAll(st.dir, 0o700); err != nil {
		return sandboxFile{}, err
	}
	lock, err := lockFile(filepath.Join(st.dir, user+".lock"), true)
	if err != nil {
		return sandboxFile{}, err
	}
	defer lock.Close()
	sf, err := st.read(user)
	if err != nil {
		return sf, err
	}
	if err := change(&sf); err != nil {
		return sf, err
	}
	data, err := json.MarshalIndent(sf, "", "  ")
	if err != nil {
		return sf, err
	}
	if len(data) > maxSandboxBytes {
		return sf, &testError{status: http.StatusRequestEntityTooLarge, msg: fmt.Sprintf("your mixes would take more than %d MB; remove requests or mixes first", maxSandboxBytes>>20)}
	}
	return sf, writeFileAtomic(st.path(user), data, 0o600)
}

// navMix is the open mix as the navigation names it.
type navMix struct {
	ID    string
	Name  string
	Rules int
}

// openMix returns the user's open mix, or nil when there is none or the
// file can't be read (the page still shows).
func (st sandboxStore) openMix(user string) *navMix {
	var sf struct {
		Open  string `json:"open"`
		Mixes []struct {
			ID    string `json:"id"`
			Name  string `json:"name"`
			Rules []int  `json:"rules"`
		} `json:"mixes"`
	}
	if !validName.MatchString(user) {
		return nil
	}
	data, err := os.ReadFile(st.path(user))
	if err != nil || json.Unmarshal(data, &sf) != nil || sf.Open == "" {
		return nil
	}
	for _, m := range sf.Mixes {
		if m.ID == sf.Open {
			return &navMix{ID: m.ID, Name: m.Name, Rules: len(m.Rules)}
		}
	}
	return nil
}

// find returns the index of a mix, or -1.
func (sf *sandboxFile) find(id string) int {
	return slices.IndexFunc(sf.Mixes, func(m sandboxMix) bool { return m.ID == id })
}

func newMixID() string {
	b := make([]byte, 6)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func sandboxErr(status int, format string, args ...any) error {
	return &testError{status: status, msg: fmt.Sprintf(format, args...)}
}

// checkMix checks a mix as a user wrote it and puts it in order: names
// trimmed, rules sorted and each once.
func (s *Server) checkMix(m *sandboxMix) error {
	bad := func(format string, args ...any) error { return sandboxErr(http.StatusBadRequest, format, args...) }
	m.Name = strings.TrimSpace(m.Name)
	if err := checkLabel("the mix's name", m.Name); err != nil {
		return err
	}
	ci := s.test.configIndex(m.Config)
	if ci < 0 {
		return bad("the Test tab has no configuration %q", m.Config)
	}
	if m.Pending && ci != s.test.ids {
		return bad("only the IDS's own configuration has pending changes")
	}
	slices.Sort(m.Rules)
	m.Rules = slices.Compact(m.Rules)
	if len(m.Rules) > maxMixRules {
		return bad("a mix has at most %d rules", maxMixRules)
	}
	if len(m.Rules) > 0 && m.Rules[0] < 1 {
		return bad("rule %d is not a rule number", m.Rules[0])
	}
	if m.Rules == nil {
		m.Rules = []int{}
	}
	if m.Threshold < 0 || m.Threshold > maxThreshold {
		return bad("the threshold is 1 to %d, or 0 for the configuration's", maxThreshold)
	}
	if t := m.MLThreshold; t != nil && !(*t >= -maxMLThreshold && *t <= maxMLThreshold) {
		return bad("the ML threshold is a number of %d to %d, or none for the model's", -maxMLThreshold, maxMLThreshold)
	}
	for name, value := range m.Settings {
		switch kind := profile.SettingKind(name); {
		case kind == "":
			return bad("%q is not a CRS setting a mix may change; these are: %s", name, strings.Join(profile.SettingNames(), ", "))
		case kind == "flag" && value != "0" && value != "1":
			return bad("setting %s is 0 or 1", name)
		case kind == "number" && !isDigits(value):
			return bad("setting %s is a whole number", name)
		case value == "" || len(value) > 1000 || strings.ContainsFunc(value, unicode.IsControl):
			return bad("setting %s needs a value of one line, at most 1,000 bytes", name)
		}
	}
	n := 0
	for id, vars := range m.Skips {
		if rule, err := strconv.Atoi(id); err != nil || rule < 1 {
			return bad("exceptions: %q is not a rule number", id)
		}
		for _, v := range vars {
			if err := engine.CheckTarget(v); err != nil {
				return bad("exception of rule %s, %q: %v", id, v, err)
			}
		}
		if n += len(vars); n > maxMixSkips {
			return bad("a mix has at most %d exceptions", maxMixSkips)
		}
	}
	if len(m.Requests) > maxMixRequests {
		return bad("a mix has at most %d requests", maxMixRequests)
	}
	if m.Requests == nil {
		m.Requests = []sandboxRequest{}
	}
	for i := range m.Requests {
		q := &m.Requests[i]
		q.Name = strings.TrimSpace(q.Name)
		if err := checkLabel(fmt.Sprintf("request %d's name", i+1), q.Name); err != nil {
			return err
		}
		if len(q.Text)+len(q.Response) > maxTestText {
			return sandboxErr(http.StatusRequestEntityTooLarge, "request %q and its response are longer than %d bytes", q.Name, maxTestText)
		}
		if q.Client != "" {
			if addr, err := netip.ParseAddr(q.Client); err != nil || addr.Zone() != "" {
				return bad("request %q: client address %q is not an IP address", q.Name, q.Client)
			}
		}
		if q.Expect != "" && q.Expect != "alert" && q.Expect != "no alert" {
			return bad("request %q: expect \"alert\", \"no alert\" or nothing", q.Name)
		}
		if len(q.ExpectIDs)+len(q.NoExpectIDs) > maxMixExpect {
			return bad("request %q expects at most %d rules", q.Name, maxMixExpect)
		}
	}
	return s.checkDrafts(m)
}

// checkLabel checks a name a user gives: one line of at most 80
// characters.
func checkLabel(what, name string) error {
	switch {
	case name == "":
		return sandboxErr(http.StatusBadRequest, "%s is empty", what)
	case len([]rune(name)) > maxMixName:
		return sandboxErr(http.StatusBadRequest, "%s is longer than %d characters", what, maxMixName)
	case strings.ContainsFunc(name, unicode.IsControl):
		return sandboxErr(http.StatusBadRequest, "%s has a control character", what)
	}
	return nil
}

func isDigits(s string) bool {
	return s != "" && len(s) <= 12 && strings.Trim(s, "0123456789") == ""
}

// configIndex returns the index of a configuration of the list by its
// file name, or -1.
func (t *tester) configIndex(name string) int {
	return slices.IndexFunc(t.configs, func(c string) bool { return filepath.Base(c) == name })
}

// sandboxSummary is a mix as the list of mixes shows it.
type sandboxSummary struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Config     string    `json:"config"`
	Rules      int       `json:"rules"`
	Drafts     int       `json:"drafts"`
	Requests   int       `json:"requests"`
	Updated    time.Time `json:"updated"`
	Via        string    `json:"via,omitempty"`
	ChangedVia string    `json:"changed_via,omitempty"`
}

type sandboxPage struct {
	Open    string           `json:"open"`
	Mixes   []sandboxSummary `json:"mixes"`
	Configs []testConfig     `json:"configs"`
	// Settings are the CRS settings a mix may change, with their kinds.
	Settings []sandboxSetting `json:"settings"`
	// Limits, for the page to say.
	MaxMixes    int `json:"max_mixes"`
	MaxRequests int `json:"max_requests"`
	MaxDrafts   int `json:"max_drafts"`
}

type sandboxSetting struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
}

func mixSettings() []sandboxSetting {
	list := []sandboxSetting{}
	for _, name := range profile.SettingNames() {
		list = append(list, sandboxSetting{Name: name, Kind: profile.SettingKind(name)})
	}
	return list
}

func summaries(sf sandboxFile) []sandboxSummary {
	list := []sandboxSummary{}
	for _, m := range sf.Mixes {
		list = append(list, sandboxSummary{ID: m.ID, Name: m.Name, Config: m.Config, Rules: len(m.Rules), Drafts: len(m.Drafts), Requests: len(m.Requests), Updated: m.Updated,
			Via: m.Via, ChangedVia: m.ChangedVia})
	}
	return list
}

func (s *Server) sandboxUser(r *http.Request) string {
	return s.who(r).User
}

// apiSandbox lists the user's mixes and the configurations a mix can use.
func (s *Server) apiSandbox(w http.ResponseWriter, r *http.Request) {
	sf, err := s.sandbox.read(s.sandboxUser(r))
	if err != nil {
		s.writeTestError(w, sandboxErr(http.StatusInternalServerError, "your mixes can't be read: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, sandboxPage{Open: sf.Open, Mixes: summaries(sf), Configs: s.test.page(s.store.newestConfig()).Configs,
		Settings: mixSettings(), MaxMixes: maxMixes, MaxRequests: maxMixRequests, MaxDrafts: maxMixDrafts})
}

// apiSandboxNew makes a mix (X3): from the rules the IDS's configuration
// runs at its level, empty, from one attack file ("file:942"), or as a
// copy of another mix ("copy:ID").
func (s *Server) apiSandboxNew(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name   string `json:"name"`
		Config string `json:"config"`
		From   string `json:"from"`
	}
	if err := readJSON(w, r, maxAdminBody, &in); err != nil {
		badRequest(w, err)
		return
	}
	now := s.now().UTC()
	if in.Config == "" && len(s.test.configs) > 0 {
		in.Config = filepath.Base(s.test.configs[max(s.test.ids, 0)])
	}
	if in.From == "" {
		in.From = "ids"
	}
	q := s.who(r)
	mix := sandboxMix{ID: newMixID(), Name: in.Name, Config: in.Config, Rules: []int{}, Requests: []sandboxRequest{}, Created: now, Updated: now, Via: q.via()}
	user := s.sandboxUser(r)
	var copied *sandboxMix
	if id, ok := strings.CutPrefix(in.From, "copy:"); ok {
		sf, err := s.sandbox.read(user)
		if err != nil {
			s.writeTestError(w, err)
			return
		}
		i := sf.find(id)
		if i < 0 {
			s.writeTestError(w, sandboxErr(http.StatusNotFound, "you have no mix %q", id))
			return
		}
		c := sf.Mixes[i]
		c.ID, c.Name, c.Created, c.Updated, c.Via, c.ChangedVia = mix.ID, in.Name, now, now, q.via(), ""
		if c.Name == "" {
			c.Name = cutName(sf.Mixes[i].Name+" (copy)", maxMixName)
		}
		copied, mix = &c, c
	}
	if copied == nil && in.From != "empty" {
		if err := s.checkMix(&mix); err != nil {
			s.writeTestError(w, err)
			return
		}
		cat, err := s.sandboxCatalogue(mix)
		if err != nil {
			s.writeTestError(w, err)
			return
		}
		group, byFile := strings.CutPrefix(in.From, "file:")
		if !byFile && in.From != "ids" {
			badRequest(w, fmt.Errorf("start a mix from \"ids\", \"empty\", \"file:NNN\" or \"copy:ID\", not %q", in.From))
			return
		}
		for _, rule := range cat.Rules {
			if rule.Kind != ruleMixable || rule.Pending {
				continue
			}
			if (byFile && rule.Group == group) || (!byFile && rule.Level <= cat.Level) {
				mix.Rules = append(mix.Rules, rule.ID)
			}
		}
		if byFile && len(mix.Rules) == 0 {
			badRequest(w, fmt.Errorf("the configuration has no rules of file %q", group))
			return
		}
	}
	if err := s.checkMix(&mix); err != nil {
		s.writeTestError(w, err)
		return
	}
	sf, err := s.sandbox.update(user, func(sf *sandboxFile) error {
		if len(sf.Mixes) >= maxMixes {
			return sandboxErr(http.StatusConflict, "you have %d mixes, the most there can be; delete one first", maxMixes)
		}
		sf.Mixes = append(sf.Mixes, mix)
		// The open mix is where the person's Rules tab adds rules: an
		// access token leaves it as it is.
		if q.Token == nil {
			sf.Open = mix.ID
		}
		return nil
	})
	if err != nil {
		s.writeTestError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sf.Mixes[sf.find(mix.ID)])
}

// tokenMayChange refuses an access token a change of a person's mix: the
// assistant changes and deletes only the mixes made with a token, and
// copies a person's (MA5 of docs/mcp/development-plan-mcp-2.md), so that
// a text it was given can't make it undo a person's work.
func tokenMayChange(q requester, m sandboxMix) error {
	if q.Token != nil && m.Via == "" {
		return sandboxErr(http.StatusForbidden, "mix %q is a person's: an access token changes and deletes only the mixes made with a token. Copy it (from: copy:%s) and change the copy", m.Name, m.ID)
	}
	return nil
}

func cutName(name string, n int) string {
	if r := []rune(name); len(r) > n {
		return string(r[:n])
	}
	return name
}

// apiSandboxMix gives one mix.
func (s *Server) apiSandboxMix(w http.ResponseWriter, r *http.Request) {
	sf, err := s.sandbox.read(s.sandboxUser(r))
	if err != nil {
		s.writeTestError(w, err)
		return
	}
	i := sf.find(r.PathValue("id"))
	if i < 0 {
		s.writeTestError(w, sandboxErr(http.StatusNotFound, "you have no mix %q", r.PathValue("id")))
		return
	}
	writeJSON(w, http.StatusOK, sf.Mixes[i])
}

// apiSandboxSave replaces a mix with the one sent; it becomes the open
// mix. A mix sent with the time it was last changed is refused when it
// was changed since, in another tab or from the Rules tab.
func (s *Server) apiSandboxSave(w http.ResponseWriter, r *http.Request) {
	var mix sandboxMix
	if err := readJSON(w, r, maxSandboxUpdate, &mix); err != nil {
		badRequest(w, err)
		return
	}
	id := r.PathValue("id")
	mix.ID = id
	q := s.who(r)
	// A token that sees pseudonyms gets each request's client as one; it
	// sends the mix back with it, and it is turned back into the address.
	// An address it gives is kept as it is: refusing the records' own
	// would tell it which addresses they hold.
	var pseudonyms map[string]string
	if q.Token != nil && !q.Token.Addresses {
		if old, err := s.sandbox.read(s.sandboxUser(r)); err == nil {
			if i := old.find(id); i >= 0 {
				pseudonyms = map[string]string{}
				for _, x := range old.Mixes[i].Requests {
					if x.Client != "" {
						pseudonyms[s.pseudo.of(x.Client)] = x.Client
					}
				}
			}
		}
	}
	for i := range mix.Requests {
		c := mix.Requests[i].Client
		if q.Token == nil || !strings.HasPrefix(c, pseudonymPrefix) {
			continue
		}
		a := pseudonyms[c]
		if a == "" {
			a = s.addressOf(c)
		}
		if a == "" {
			badRequest(w, fmt.Errorf("request %q: no client of the mix or the records has the pseudonym %s; give an address of the documentation ranges, such as 192.0.2.10, or none", mix.Requests[i].Name, c))
			return
		}
		mix.Requests[i].Client = a
	}
	if err := s.checkMix(&mix); err != nil {
		s.writeTestError(w, err)
		return
	}
	sf, err := s.sandbox.update(s.sandboxUser(r), func(sf *sandboxFile) error {
		i := sf.find(id)
		if i < 0 {
			return sandboxErr(http.StatusNotFound, "you have no mix %q", id)
		}
		if err := tokenMayChange(q, sf.Mixes[i]); err != nil {
			return err
		}
		if !mix.Updated.IsZero() && !mix.Updated.Equal(sf.Mixes[i].Updated) {
			return sandboxErr(http.StatusConflict, "the mix was changed elsewhere (in another tab, or from the Rules tab) after you opened it; open it again to see that change, then make yours")
		}
		mix.Created, mix.Updated = sf.Mixes[i].Created, s.now().UTC()
		mix.Via, mix.ChangedVia = sf.Mixes[i].Via, q.via()
		sf.Mixes[i] = mix
		if q.Token == nil {
			sf.Open = id
		}
		return nil
	})
	if err != nil {
		s.writeTestError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sf.Mixes[sf.find(id)])
}

// apiSandboxDelete removes a mix.
func (s *Server) apiSandboxDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	q := s.who(r)
	sf, err := s.sandbox.update(s.sandboxUser(r), func(sf *sandboxFile) error {
		i := sf.find(id)
		if i < 0 {
			return sandboxErr(http.StatusNotFound, "you have no mix %q", id)
		}
		if err := tokenMayChange(q, sf.Mixes[i]); err != nil {
			return err
		}
		sf.Mixes = slices.Delete(sf.Mixes, i, i+1)
		if sf.Open == id {
			sf.Open = ""
		}
		return nil
	})
	if err != nil {
		s.writeTestError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sandboxPage{Open: sf.Open, Mixes: summaries(sf), Configs: []testConfig{}, Settings: mixSettings(), MaxMixes: maxMixes, MaxRequests: maxMixRequests})
}

// apiSandboxRules adds rules to a mix, or removes them, as the Rules tab
// does (X6): by number, or every mixable rule of an attack file. The mix
// becomes the open one.
func (s *Server) apiSandboxRules(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Add    []int  `json:"add"`
		Remove []int  `json:"remove"`
		File   string `json:"file"`
	}
	if err := readJSON(w, r, 64<<10, &in); err != nil {
		badRequest(w, err)
		return
	}
	id, user := r.PathValue("id"), s.sandboxUser(r)
	q := s.who(r)
	sf, err := s.sandbox.read(user)
	if err != nil {
		s.writeTestError(w, err)
		return
	}
	i := sf.find(id)
	if i < 0 {
		s.writeTestError(w, sandboxErr(http.StatusNotFound, "you have no mix %q", id))
		return
	}
	if err := tokenMayChange(q, sf.Mixes[i]); err != nil {
		s.writeTestError(w, err)
		return
	}
	cat, err := s.sandboxCatalogue(sf.Mixes[i])
	if err != nil {
		s.writeTestError(w, err)
		return
	}
	mixable := map[int]bool{}
	ofFile := 0
	for _, rule := range cat.Rules {
		// A draft is always in its mix.
		if rule.Kind == ruleMixable && !rule.Draft {
			mixable[rule.ID] = true
			if in.File != "" && rule.Group == in.File && !rule.Pending {
				in.Add = append(in.Add, rule.ID)
				ofFile++
			}
		}
	}
	if in.File != "" && ofFile == 0 {
		s.writeTestError(w, sandboxErr(http.StatusBadRequest, "%s has no detection rules of file %q", cat.Config, in.File))
		return
	}
	for _, rule := range in.Add {
		if slices.ContainsFunc(sf.Mixes[i].Drafts, func(d sandboxDraft) bool { return d.ID == rule }) {
			s.writeTestError(w, sandboxErr(http.StatusBadRequest, "rule %d is a draft of the mix, which is always in it", rule))
			return
		}
		if !mixable[rule] {
			s.writeTestError(w, sandboxErr(http.StatusBadRequest, "rule %d is not a detection rule of %s, so it can't be added; the rules that are not detection always run", rule, cat.Config))
			return
		}
	}
	added := 0
	sf, err = s.sandbox.update(user, func(sf *sandboxFile) error {
		i := sf.find(id)
		if i < 0 {
			return sandboxErr(http.StatusNotFound, "you have no mix %q", id)
		}
		m := &sf.Mixes[i]
		before := len(m.Rules)
		m.Rules = slices.DeleteFunc(append(m.Rules, in.Add...), func(rule int) bool { return slices.Contains(in.Remove, rule) })
		if err := s.checkMix(m); err != nil {
			return err
		}
		added = len(m.Rules) - before
		m.Updated, m.ChangedVia = s.now().UTC(), q.via()
		if q.Token == nil {
			sf.Open = id
		}
		return nil
	})
	if err != nil {
		s.writeTestError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"mix": sf.Mixes[sf.find(id)], "added": added})
}

// apiSandboxOpen makes a mix the open one.
func (s *Server) apiSandboxOpen(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID string `json:"id"`
	}
	if err := readJSON(w, r, maxAdminBody, &in); err != nil {
		badRequest(w, err)
		return
	}
	sf, err := s.sandbox.update(s.sandboxUser(r), func(sf *sandboxFile) error {
		if in.ID != "" && sf.find(in.ID) < 0 {
			return sandboxErr(http.StatusNotFound, "you have no mix %q", in.ID)
		}
		sf.Open = in.ID
		return nil
	})
	if err != nil {
		s.writeTestError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"open": sf.Open})
}
