package dashboard

// Changing the IDS from the dashboard (decisions W7–W13 of
// docs/dashboard/development-plan-dashboard-control.md).
//
// A change is first pending (W7): each object, an application or the
// settings for every application, collects its pending changes in the
// state folder. They are applied together, with one reason, as one
// version (W11): the files they change are checked by the same readers the
// IDS uses, the files they replace are kept, and only then are the IDS's
// own files written, in place (W12). ids-live sees the new files and
// takes them without stopping (W13).

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/EfeSipahi/ids-system/internal/alerts"
	"github.com/EfeSipahi/ids-system/internal/config"
	"github.com/EfeSipahi/ids-system/internal/engine"
	"github.com/EfeSipahi/ids-system/internal/httpmodel"
	"github.com/EfeSipahi/ids-system/internal/jsonedit"
	"github.com/EfeSipahi/ids-system/internal/profile"
	"github.com/EfeSipahi/ids-system/internal/result"
)

// Files and folders of the state folder.
const (
	// PendingFile holds the pending changes of every object (W7).
	PendingFile = "pending.json"
	// VersionsDir holds a folder per applied change, with the files it
	// replaced and wrote (W11).
	VersionsDir = "versions"
)

// The objects changes belong to.
const (
	objectGlobal = "global"
	appPrefix    = "app:"
)

// The kinds of change.
const (
	// For one application.
	kindRuleOff       = "rule_off"       // Rule; Reason
	kindRuleSkip      = "rule_skip"      // Rule, Targets; Reason
	kindRuleOn        = "rule_on"        // Rule: its exception goes
	kindSetting       = "setting"        // Setting, Value; Reason
	kindSettingRemove = "setting_remove" // Setting
	kindMode          = "mode"           // Mode
	kindLevel         = "level"          // Level, 0 for the default
	kindHosts         = "hosts"          // Hosts
	kindPaths         = "paths"          // Paths
	kindRemoveApp     = "remove_app"     //
	kindProfile       = "profile"        // Text: the whole profile
	// For every application.
	kindDefaultLevel   = "default_level"   // Level
	kindExclude        = "exclude"         // Rule; Reason
	kindInclude        = "include"         // Rule
	kindFiles          = "files"           // Files, as the configuration writes them
	kindBodyLimit      = "body_limit"      // Number, 0 for the default
	kindRequireProfile = "require_profile" // On
	kindRecords        = "records"         // Records
	kindLive           = "live"            // Live
	kindAddApp         = "add_app"         // Name, Hosts, Paths
	kindOwnRuleAdd     = "own_rule_add"    // Own or Text; Rule is given when it is added
	kindOwnRuleEdit    = "own_rule_edit"   // Rule; Own or Text
	kindOwnRuleRemove  = "own_rule_remove" // Rule
	// For either: the files of a version as they were before it (undo).
	kindRestore = "restore" // Version

	// An exception of any scope (Q4, Q5 of
	// docs/engine/development-plan-config-format.md): a rule, group or tag
	// off, skipping places or tried out, perhaps on some paths only, or a
	// setting. For an application it goes into its profile; for every
	// application into a format-1 policy.
	kindException       = "exception"        // Exception; Reason
	kindExceptionRemove = "exception_remove" // Exception: what it names, and its paths

	// kindRuleSet changes the version of a format-1 policy's rule set
	// (Q6): its preview has the upgrade report.
	kindRuleSet = "rule_set" // RuleSet: the version
)

// appKinds are the kinds of an application's change; analystKinds those an
// analyst may propose (W9).
var (
	appKinds    = []string{kindRuleOff, kindRuleSkip, kindRuleOn, kindSetting, kindSettingRemove, kindException, kindExceptionRemove, kindMode, kindLevel, kindHosts, kindPaths, kindRemoveApp, kindProfile, kindMLMode, kindMLThreshold, kindMLException, kindMLExceptionRemove, kindRestore}
	globalKinds = []string{kindDefaultLevel, kindExclude, kindInclude, kindException, kindExceptionRemove, kindRuleSet, kindFiles, kindBodyLimit, kindRequireProfile, kindRecords, kindLive, kindAddApp, kindOwnRuleAdd, kindOwnRuleEdit, kindOwnRuleRemove, kindAlertsDestination, kindAlertsRemove, kindAlertsSection, kindMLModel, kindMLTry, kindMLDefaultMode, kindRestore}
	// An analyst may propose an application's ML threshold and exceptions,
	// as rule exceptions and settings; the ML mode and the model are an
	// admin's (section 5, item 2 of docs/ml/build-plan-ml-layer.md).
	analystKinds = []string{kindRuleOff, kindRuleSkip, kindRuleOn, kindSetting, kindException, kindMLThreshold, kindMLException}
	ownKinds     = []string{kindOwnRuleAdd, kindOwnRuleEdit, kindOwnRuleRemove}
)

// analystMay reports whether an analyst may propose ch (W9, N7 of
// docs/engine/development-plan-own-rules.md): a rule exception for an
// application, or an own rule as the form writes it, or its removal. The
// text of an own rule is an admin's (N1).
func analystMay(object string, ch pendingChange) bool {
	if object != objectGlobal {
		return slices.Contains(analystKinds, ch.Kind)
	}
	switch ch.Kind {
	case kindOwnRuleAdd, kindOwnRuleEdit:
		return ch.Own != nil && ch.Text == ""
	case kindOwnRuleRemove:
		return true
	}
	return false
}

// recordSettings are the "records" settings a change may set; the folder
// is not one of them (W4).
type recordSettings struct {
	MaxFileMB    int      `json:"max_file_mb"`
	KeepFiles    int      `json:"keep_files"`
	FullRequests bool     `json:"full_requests"`
	SecretNames  []string `json:"secret_names"`
	MaxAgeDays   int      `json:"max_age_days"`
}

// liveSettings are the "live" settings a change may set; the socket is not
// one of them, as Caddy's side names it too (W4).
type liveSettings struct {
	Workers     int `json:"workers"`
	QueueCopies int `json:"queue_copies"`
	QueueMB     int `json:"queue_mb"`
	MaxFrameMB  int `json:"max_frame_mb"`
}

// pendingChange is one change that waits to be applied (W7).
type pendingChange struct {
	ID      string          `json:"id"`
	Kind    string          `json:"kind"`
	Rule    int             `json:"rule,omitempty"`
	Targets []string        `json:"targets,omitempty"`
	Setting string          `json:"setting,omitempty"`
	Value   *string         `json:"value,omitempty"`
	Mode    string          `json:"mode,omitempty"`
	Level   *int            `json:"level,omitempty"`
	Hosts   []string        `json:"hosts,omitempty"`
	Paths   []string        `json:"paths,omitempty"`
	Text    string          `json:"text,omitempty"`
	Number  *int            `json:"number,omitempty"`
	On      *bool           `json:"on,omitempty"`
	Files   []string        `json:"files,omitempty"`
	Records *recordSettings `json:"records,omitempty"`
	Live    *liveSettings   `json:"live,omitempty"`
	Own     *ownForm        `json:"own,omitempty"`
	// Exception is the exception of kindException, its reason taken
	// from Reason, and what kindExceptionRemove takes back.
	Exception *profile.Exception `json:"exception,omitempty"`
	// RuleSet is the version of kindRuleSet.
	RuleSet string `json:"rule_set,omitempty"`
	// MLThreshold is the threshold of kindMLThreshold, nil for the
	// model's; MLException the field of kindMLException, its reason taken
	// from Reason, and what kindMLExceptionRemove takes back. The model of
	// kindMLModel and kindMLTry is in Name and Version.
	MLThreshold *float64             `json:"ml_threshold,omitempty"`
	MLException *profile.MLException `json:"ml_exception,omitempty"`
	// Destination is an alerts destination as the form gives it, without
	// its secrets (alerts_out.go). Secrets come with the change, and are
	// kept apart from it before it is written; SecretNotes say what it
	// does to them, without them.
	Destination   *alerts.Destination `json:"destination,omitempty"`
	Secrets       *secretsChange      `json:"secrets,omitempty"`
	SecretNotes   []string            `json:"secret_notes,omitempty"`
	AlertsSection *alertsSection      `json:"alerts_section,omitempty"`

	Name     string    `json:"name,omitempty"`
	Version  string    `json:"version,omitempty"`
	Reason   string    `json:"reason,omitempty"`
	User     string    `json:"user"`
	Time     time.Time `json:"time"`
	Proposal bool      `json:"proposal,omitempty"`
	// What is a sentence that says what the change does, with its reach
	// (W5): "Rule 942100 off for csic-shop".
	What string `json:"what"`
	// From names the record a change was proposed from, if any.
	From string `json:"from,omitempty"`
	// Via is the name of the access token a proposal was made with, and
	// TokenID the token's id, by which only that token takes it back
	// (tokens.go). The server sets both, never the request.
	Via     string `json:"via,omitempty"`
	TokenID string `json:"token_id,omitempty"`
	// Broad marks a change that reaches a whole application: a rule off,
	// a setting, or an exception without paths (MC4).
	Broad bool `json:"broad,omitempty"`
}

// pendingFile is the pending changes of every object.
type pendingFile struct {
	Objects map[string][]pendingChange `json:"objects"`
}

// versionFile is one file a version changed.
type versionFile struct {
	// Path is the file's path as the dashboard writes it.
	Path string `json:"path"`
	// Created is true when the version made the file; Before is then
	// empty.
	Created bool   `json:"created,omitempty"`
	Before  string `json:"before_sha256,omitempty"`
	After   string `json:"after_sha256"`
}

// version is one applied change (W11). Its folder holds meta.json and the
// files before and after it, as before-N and after-N.
type version struct {
	ID     string          `json:"id"`
	Seq    int             `json:"seq"`
	Object string          `json:"object"`
	Time   time.Time       `json:"time"`
	User   string          `json:"user"`
	Reason string          `json:"reason"`
	Items  []pendingChange `json:"changes"`
	Files  []versionFile   `json:"files"`
	// Fingerprint is the configuration's fingerprint after the change:
	// ids-live runs it once a run of this fingerprint starts.
	Fingerprint string `json:"fingerprint"`
	// Undoes names the version this one took back, if it is an undo.
	Undoes string `json:"undoes,omitempty"`
}

// control changes the IDS's configuration. It is safe for use by many
// requests; one change is applied at a time.
type control struct {
	// path is the product configuration ids-live runs (W12), or "".
	path     string
	stateDir string
	now      func() time.Time

	mu sync.Mutex
	// loadRules prepares the rules of a configuration; a test may swap it.
	loadRules func(engine.Config) (*engine.RuleSet, error)
	// previewed keeps the rules the preview loaded, by fingerprint: the
	// changes panel asks for a preview every few seconds.
	previewMu sync.Mutex
	previewed map[string]*engine.RuleSet
	// ownUsed returns the own rules' numbers the records know, which a
	// new rule does not take again (N3); nil for none.
	ownUsed func() []int
}

func newControl(path, stateDir string, now func() time.Time) *control {
	return &control{path: path, stateDir: stateDir, now: now, loadRules: engine.Load}
}

// errNoConfig is the answer when the dashboard does not know the IDS's
// configuration.
var errNoConfig = errors.New("the dashboard does not know the IDS's configuration; name it as ids_config in the dashboard's configuration file")

// objectApp returns the application of an object, or "" for the settings
// for every application.
func objectApp(object string) string {
	return strings.TrimPrefix(object, appPrefix)
}

// checkObject checks an object's name.
func checkObject(object string) error {
	if object == objectGlobal {
		return nil
	}
	if name, ok := strings.CutPrefix(object, appPrefix); ok && validAppName(name) && name != profile.NoApplication {
		return nil
	}
	return fmt.Errorf("object %q is not %s or %s and an application's name", object, objectGlobal, appPrefix)
}

// reach says in words whom an object's changes concern (W5).
func reach(object string) string {
	if object == objectGlobal {
		return "every application"
	}
	return objectApp(object)
}

// ---- Pending changes (W7) ----

func (c *control) readPending() (pendingFile, error) {
	p := pendingFile{Objects: map[string][]pendingChange{}}
	data, err := os.ReadFile(filepath.Join(c.stateDir, PendingFile))
	if errors.Is(err, os.ErrNotExist) {
		return p, nil
	}
	if err != nil {
		return p, err
	}
	if err := json.Unmarshal(data, &p); err != nil {
		return p, fmt.Errorf("%s: %w", PendingFile, err)
	}
	if p.Objects == nil {
		p.Objects = map[string][]pendingChange{}
	}
	return p, nil
}

func (c *control) writePending(p pendingFile) error {
	for k, list := range p.Objects {
		if len(list) == 0 {
			delete(p.Objects, k)
		}
	}
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(c.stateDir, PendingFile), append(data, '\n'), 0o600)
}

// pending returns an object's pending changes, oldest first.
func (c *control) pending(object string) ([]pendingChange, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p, err := c.readPending()
	if err != nil {
		return nil, err
	}
	list := p.Objects[object]
	if list == nil {
		list = []pendingChange{}
	}
	return list, nil
}

// allPending returns the pending changes of every object.
func (c *control) allPending() (map[string][]pendingChange, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p, err := c.readPending()
	return p.Objects, err
}

// maxPending is the most pending changes one object may have.
const maxPending = 200

// add checks a change and adds it to its object's pending changes. The
// change is tried on the files as they are now together with the object's
// other pending changes, so a change that can't be applied is refused at
// once.
func (c *control) add(object string, ch pendingChange) (pendingChange, error) {
	return c.addOrTry(object, ch, true)
}

// try is add without adding: it returns the change as add would add it,
// or why it can't be. The New rule form shows a rule's text this way.
func (c *control) try(object string, ch pendingChange) (pendingChange, error) {
	return c.addOrTry(object, ch, false)
}

// addOrTry adds or tries a change. The change it returns never has the
// secrets it came with.
func (c *control) addOrTry(object string, ch pendingChange, write bool) (pendingChange, error) {
	out, err := c.addOrTrySecrets(object, ch, write)
	out.Secrets = nil
	return out, err
}

func (c *control) addOrTrySecrets(object string, ch pendingChange, write bool) (pendingChange, error) {
	if c.path == "" {
		return ch, errNoConfig
	}
	if err := checkObject(object); err != nil {
		return ch, err
	}
	if err := checkChange(object, &ch); err != nil {
		return ch, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	p, err := c.readPending()
	if err != nil {
		return ch, err
	}
	if len(p.Objects[object]) >= maxPending {
		return ch, fmt.Errorf("%s has %d pending changes already; apply or drop some first", reach(object), maxPending)
	}
	ch.ID = strings.ToLower(rand.Text()[:12])
	ch.Time = c.now().UTC()
	if slices.Contains(ownKinds, ch.Kind) {
		if err := c.prepareOwn(object, p.Objects[object], &ch); err != nil {
			return ch, err
		}
	}
	// The alerts' secrets after the pending changes and this one.
	var secrets *alerts.Secrets
	if slices.Contains(alertsKinds, ch.Kind) {
		if secrets, err = c.prepareAlerts(p.Objects[object], &ch); err != nil {
			return ch, err
		}
	}
	list := append(slices.Clone(p.Objects[object]), ch)
	b, err := c.build(object, list)
	if err != nil {
		return ch, err
	}
	if ch.Kind == kindAlertsDestination {
		if err := finishAlerts(&ch, b, secrets); err != nil {
			return ch, err
		}
		list[len(list)-1] = ch
	}
	// A change of the rule set's version is added even when the rules would
	// not load with it: its preview's upgrade report says why. Applying
	// checks it, as every change.
	if !slices.ContainsFunc(list, func(x pendingChange) bool { return x.Kind == kindRuleSet }) {
		if err := c.check(b); err != nil {
			return ch, err
		}
	}
	if !write {
		return ch, nil
	}
	// The secrets go to their own file; the pending changes never hold
	// them.
	list[len(list)-1].Secrets = nil
	p.Objects[object] = list
	if ch.Secrets != nil {
		values, err := c.readPendingSecrets()
		if err != nil {
			return ch, err
		}
		values[ch.ID] = *ch.Secrets
		if err := c.writePendingSecrets(values, p); err != nil {
			return ch, err
		}
	}
	return ch, c.writePending(p)
}

// drop takes a pending change out. It returns the change.
func (c *control) drop(object, id string) (pendingChange, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p, err := c.readPending()
	if err != nil {
		return pendingChange{}, err
	}
	list := p.Objects[object]
	i := slices.IndexFunc(list, func(x pendingChange) bool { return x.ID == id })
	if i < 0 {
		return pendingChange{}, errNoPending
	}
	ch := list[i]
	p.Objects[object] = slices.Delete(slices.Clone(list), i, i+1)
	if err := c.writePending(p); err != nil {
		return ch, err
	}
	return ch, c.forgetSecrets(p)
}

var errNoPending = errors.New("no such pending change")

// maxReason is the longest reason or exception text, in characters.
const maxReason = 1000

// checkChange checks the form of a change and writes its What.
func checkChange(object string, ch *pendingChange) error {
	app := objectApp(object)
	kinds := globalKinds
	if object != objectGlobal {
		kinds = appKinds
	}
	if !slices.Contains(kinds, ch.Kind) {
		return fmt.Errorf("kind %q is not a change for %s", ch.Kind, reach(object))
	}
	ch.Reason = strings.TrimSpace(ch.Reason)
	if !utf8.ValidString(ch.Reason) || utf8.RuneCountInString(ch.Reason) > maxReason {
		return fmt.Errorf("the reason is not text of at most %d characters", maxReason)
	}
	needReason := func() error {
		if ch.Reason == "" {
			return errors.New("give a reason: the IDS shows it next to the exception")
		}
		return nil
	}
	needRule := func() error {
		if ch.Rule < 1 {
			return errors.New("give the rule's number")
		}
		return nil
	}
	switch ch.Kind {
	case kindRuleOff:
		if err := errors.Join(needRule(), needReason()); err != nil {
			return err
		}
		ch.What = fmt.Sprintf("Rule %d off for %s", ch.Rule, app)
	case kindRuleSkip:
		if err := errors.Join(needRule(), needReason()); err != nil {
			return err
		}
		if len(ch.Targets) == 0 || len(ch.Targets) > 20 {
			return errors.New("give 1 to 20 places for the rule to skip, such as ARGS:search")
		}
		for i, t := range ch.Targets {
			ch.Targets[i] = strings.TrimSpace(t)
			if err := engine.CheckTarget(ch.Targets[i]); err != nil {
				return fmt.Errorf("place %q: %v", t, err)
			}
		}
		ch.What = fmt.Sprintf("Rule %d skips %s for %s", ch.Rule, strings.Join(ch.Targets, ", "), app)
	case kindRuleOn:
		if err := needRule(); err != nil {
			return err
		}
		ch.What = fmt.Sprintf("Rule %d back on for %s, without exception", ch.Rule, app)
	case kindSetting:
		if err := needReason(); err != nil {
			return err
		}
		if ch.Setting == "" || ch.Value == nil {
			return errors.New("give the setting and its value")
		}
		ch.What = fmt.Sprintf("CRS setting %s = %q for %s", ch.Setting, *ch.Value, app)
	case kindSettingRemove:
		if ch.Setting == "" {
			return errors.New("give the setting")
		}
		ch.What = fmt.Sprintf("CRS setting %s as the default for %s", ch.Setting, app)
	case kindException, kindExceptionRemove:
		if err := checkException(object, ch); err != nil {
			return err
		}
	case kindRuleSet:
		if !config.ValidVersion(ch.RuleSet) {
			return fmt.Errorf("%q is not a version such as 4.30.0", ch.RuleSet)
		}
		ch.What = fmt.Sprintf("Rule set version %s for every application", ch.RuleSet)
	case kindMode:
		if ch.Mode != profile.ModeMonitor && ch.Mode != profile.ModeAlert {
			return fmt.Errorf("mode %q is not monitor or alert", ch.Mode)
		}
		ch.What = fmt.Sprintf("Mode %s for %s", ch.Mode, app)
	case kindLevel, kindDefaultLevel:
		if ch.Level == nil || *ch.Level < 0 || *ch.Level > engine.MaxParanoiaLevel || ch.Kind == kindDefaultLevel && *ch.Level == 0 {
			return errors.New("give a paranoia level of 1 to 4 (0 for an application: the default)")
		}
		switch {
		case ch.Kind == kindDefaultLevel:
			ch.What = fmt.Sprintf("Default paranoia level %d (for requests of no application, and applications without their own)", *ch.Level)
		case *ch.Level == 0:
			ch.What = fmt.Sprintf("Paranoia level of %s: the default", app)
		default:
			ch.What = fmt.Sprintf("Paranoia level %d for %s", *ch.Level, app)
		}
	case kindHosts:
		if len(ch.Hosts) == 0 || len(ch.Hosts) > 50 {
			return errors.New("give 1 to 50 hosts")
		}
		ch.What = fmt.Sprintf("Hosts of %s: %s", app, strings.Join(ch.Hosts, ", "))
	case kindPaths:
		if len(ch.Paths) > 50 {
			return errors.New("give at most 50 paths")
		}
		ch.What = fmt.Sprintf("Paths of %s: %s", app, orText(strings.Join(ch.Paths, ", "), "every path"))
	case kindRemoveApp:
		ch.What = fmt.Sprintf("Remove the application %s (its profile file is kept)", app)
	case kindProfile:
		if len(ch.Text) == 0 || len(ch.Text) > maxProfileText {
			return fmt.Errorf("the profile must be 1 to %d bytes", maxProfileText)
		}
		ch.What = fmt.Sprintf("The profile of %s, written as a whole", app)
	case kindExclude:
		if err := errors.Join(needRule(), needReason()); err != nil {
			return err
		}
		ch.What = fmt.Sprintf("Rule %d off for every application", ch.Rule)
	case kindInclude:
		if err := needRule(); err != nil {
			return err
		}
		ch.What = fmt.Sprintf("Rule %d back on for every application", ch.Rule)
	case kindFiles:
		if len(ch.Files) == 0 || len(ch.Files) > 100 {
			return errors.New("give 1 to 100 rule files")
		}
		ch.What = fmt.Sprintf("Rule files for every application: %d files", len(ch.Files))
	case kindBodyLimit:
		if ch.Number == nil || *ch.Number < 0 || *ch.Number > httpmodel.MaxBodyLimit {
			return fmt.Errorf("give a body limit of 1 to %d bytes, or 0 for the default", httpmodel.MaxBodyLimit)
		}
		ch.What = fmt.Sprintf("Body limit for every application: %s", orText(bytesText(*ch.Number), "the default"))
	case kindRequireProfile:
		if ch.On == nil {
			return errors.New("say on or off")
		}
		ch.What = "Requests of no application get a no_profile finding: " + onOff(*ch.On)
	case kindRecords:
		if ch.Records == nil {
			return errors.New("give the records settings")
		}
		ch.What = fmt.Sprintf("Records: files of %d MB, %d kept, full requests %s, %d extra secret names", ch.Records.MaxFileMB, ch.Records.KeepFiles, onOff(ch.Records.FullRequests), len(ch.Records.SecretNames))
		if ch.Records.MaxAgeDays > 0 {
			ch.What += fmt.Sprintf(", full files deleted after %d days", ch.Records.MaxAgeDays)
		}
	case kindLive:
		if ch.Live == nil {
			return errors.New("give the live input settings")
		}
		ch.What = fmt.Sprintf("Live input: %d workers, a queue of %d copies or %d MB, copies up to %d MB", ch.Live.Workers, ch.Live.QueueCopies, ch.Live.QueueMB, ch.Live.MaxFrameMB)
	case kindAddApp:
		if !validAppName(ch.Name) || ch.Name == profile.NoApplication {
			return fmt.Errorf("name %q: use 1 to 64 letters, digits, ., - and _", ch.Name)
		}
		if len(ch.Hosts) == 0 || len(ch.Hosts) > 50 {
			return errors.New("give 1 to 50 hosts")
		}
		ch.What = fmt.Sprintf("Add the application %s for %s, in monitor mode", ch.Name, strings.Join(ch.Hosts, ", "))
	case kindOwnRuleAdd, kindOwnRuleEdit:
		if ch.Kind == kindOwnRuleEdit && (ch.Rule < engine.OwnFirstID || ch.Rule > engine.OwnLastID) {
			return errors.New("give the number of the own rule")
		}
		switch {
		case ch.Own != nil && ch.Text != "":
			return errors.New("give the rule either with the form or as text, not both")
		case ch.Own != nil:
			if err := ch.Own.check(); err != nil {
				return err
			}
		case ch.Text != "":
			if _, err := oneOwnRule(ch.Text); err != nil {
				return err
			}
		default:
			return errors.New("give the rule, with the form or as text")
		}
	case kindOwnRuleRemove:
		if ch.Rule < engine.OwnFirstID || ch.Rule > engine.OwnLastID {
			return errors.New("give the number of the own rule")
		}
	case kindAlertsDestination, kindAlertsRemove, kindAlertsSection:
		return checkAlertsChange(ch)
	case kindMLMode, kindMLThreshold, kindMLException, kindMLExceptionRemove, kindMLModel, kindMLTry, kindMLDefaultMode:
		return checkMLChange(object, ch)
	case kindRestore:
		if !validVersionID(ch.Version) {
			return errors.New("give the version to undo")
		}
		ch.What = "Undo version " + ch.Version
	}
	return nil
}

// ownNumbers returns the own rules of the object's files with the changes
// of list made, and the numbers own rules have had: on disk, in list, in
// those files, and those the records and the versions know, so that a
// removed rule's number is not given again.
func (c *control) ownNumbers(object string, list []pendingChange) (now []engine.OwnRule, onDisk, pending, have, known []int, err error) {
	b, err := c.build(object, list)
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	if now, err = engine.ReadOwnRules(b.product.Config); err != nil {
		return nil, nil, nil, nil, nil, fmt.Errorf("the own rules can't be read: %w", err)
	}
	if p, err := config.Load(c.path); err == nil {
		rules, _ := engine.ReadOwnRules(p.Config)
		for _, r := range rules {
			onDisk = append(onDisk, r.ID)
		}
	}
	for _, x := range list {
		if slices.Contains(ownKinds, x.Kind) {
			pending = append(pending, x.Rule)
		}
	}
	for _, r := range now {
		have = append(have, r.ID)
	}
	if c.ownUsed != nil {
		known = c.ownUsed()
	}
	if vs, err := c.versions(objectGlobal); err == nil {
		for _, v := range vs {
			for _, x := range v.Items {
				if slices.Contains(ownKinds, x.Kind) {
					known = append(known, x.Rule)
				}
			}
		}
	}
	return now, onDisk, pending, have, known, nil
}

// nextOwn is the number the next new own rule gets (N3), with the pending
// changes for every application as they are now.
func (c *control) nextOwn() (int, error) {
	if c.path == "" {
		return 0, errNoConfig
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	p, err := c.readPending()
	if err != nil {
		return 0, err
	}
	_, onDisk, pending, have, known, err := c.ownNumbers(objectGlobal, p.Objects[objectGlobal])
	if err != nil {
		return 0, err
	}
	return nextOwnID(onDisk, pending, have, known)
}

// prepareOwn gives an own-rule change what it needs from the files and the
// object's other pending changes (list): a new rule its number (N3), a
// rule of the form its text, and each its What. The rule must be there
// to be changed or removed, and a new one's number free.
func (c *control) prepareOwn(object string, list []pendingChange, ch *pendingChange) error {
	now, onDisk, pending, have, known, err := c.ownNumbers(object, list)
	if err != nil {
		return err
	}
	next, err := nextOwnID(onDisk, pending, have, known)
	if err != nil && ch.Kind == kindOwnRuleAdd && ch.Own != nil {
		return err
	}
	if ch.Kind == kindOwnRuleAdd && ch.Own != nil {
		ch.Rule = next
	}
	if ch.Own != nil {
		if ch.Text, err = ownText(ch.Rule, *ch.Own); err != nil {
			return err
		}
	}
	i := slices.IndexFunc(now, func(r engine.OwnRule) bool { return r.ID == ch.Rule })
	var rule engine.OwnRule
	if ch.Kind != kindOwnRuleRemove {
		if rule, err = oneOwnRule(ch.Text); err != nil {
			return err
		}
	}
	switch ch.Kind {
	case kindOwnRuleAdd:
		if ch.Own == nil {
			ch.Rule = rule.ID
			if slices.Contains(onDisk, rule.ID) || slices.Contains(pending, rule.ID) || slices.Contains(have, rule.ID) || slices.Contains(known, rule.ID) {
				return fmt.Errorf("rule %d: an own rule has had this number; give the new rule %d", rule.ID, next)
			}
		}
		ch.What = fmt.Sprintf("Own rule %d, %s, for %s: %s", ch.Rule, rule.Severity, forWhom(rule.Applications), rule.Msg)
	case kindOwnRuleEdit:
		if i < 0 {
			return fmt.Errorf("the own rules have no rule %d", ch.Rule)
		}
		if rule.ID != ch.Rule {
			return fmt.Errorf("the text is rule %d, not %d; a rule keeps its number", rule.ID, ch.Rule)
		}
		ch.What = fmt.Sprintf("Own rule %d changed: %s, for %s: %s", ch.Rule, rule.Severity, forWhom(rule.Applications), rule.Msg)
	case kindOwnRuleRemove:
		if i < 0 {
			return fmt.Errorf("the own rules have no rule %d", ch.Rule)
		}
		ch.What = fmt.Sprintf("Own rule %d removed: %s", ch.Rule, now[i].Msg)
	}
	return nil
}

const maxProfileText = 1 << 20

func orText(s, empty string) string {
	if s == "" {
		return empty
	}
	return s
}

func onOff(on bool) string {
	if on {
		return "on"
	}
	return "off"
}

func bytesText(n int) string {
	switch {
	case n == 0:
		return ""
	case n%(1<<20) == 0:
		return fmt.Sprintf("%d MB", n>>20)
	case n%(1<<10) == 0:
		return fmt.Sprintf("%d kB", n>>10)
	}
	return fmt.Sprintf("%d bytes", n)
}

// ---- Building the files of a change ----

// workFile is one file a change reads or writes.
type workFile struct {
	path    string
	before  []byte // nil when the file does not exist
	value   *jsonedit.Value
	created bool
	// raw, when set, is the file's new content as given (a restore, or a
	// profile written as a whole).
	raw []byte
}

func (f *workFile) after() []byte {
	if f.raw != nil {
		return f.raw
	}
	return f.value.Marshal()
}

// changed reports whether the change writes the file.
func (f *workFile) changed() bool {
	return f.created || !bytes.Equal(f.before, f.after())
}

// work is a change being built: the configuration and the profiles it
// touches.
type work struct {
	c *control
	// policy is the configuration's policy: in format 0 the one file,
	// which has the records and live settings too (machine is the same
	// file). In format 1 machine is the machine file the dashboard's
	// ids_config names, or nil when it names the policy alone
	// (docs/engine/development-plan-config-format.md, Q1).
	policy  *workFile
	machine *workFile
	format  int
	files   map[string]*workFile // by path
	order   []string
	undoing string
}

func (c *control) newWork() (*work, error) {
	if c.path == "" {
		return nil, errNoConfig
	}
	w := &work{c: c, files: map[string]*workFile{}}
	f, err := w.file(c.path)
	if err != nil {
		return nil, err
	}
	w.policy, w.machine = f, f
	if config.IsMachine(f.before) {
		var m struct {
			Policy string `json:"policy"`
		}
		if f.value.Decode(&m) != nil || m.Policy == "" {
			return nil, fmt.Errorf("%s names no policy", filepath.Base(c.path))
		}
		path := m.Policy
		if !filepath.IsAbs(path) {
			path = filepath.Join(filepath.Dir(c.path), path)
		}
		if w.policy, err = w.file(path); err != nil {
			return nil, err
		}
	}
	var format struct {
		Format int `json:"format"`
	}
	w.policy.value.Decode(&format)
	w.format = format.Format
	if w.format >= 1 && w.machine == w.policy {
		w.machine = nil
	}
	return w, nil
}

// dir is the policy's folder, which its paths are relative to.
func (w *work) dir() string {
	return filepath.Dir(w.policy.path)
}

// after lists the policy's keys after which one goes that has no place
// of its own: in format 1 its exceptions and rule set, in format 0 the
// rules left out and the files.
func (w *work) after(keys ...string) []string {
	if w.format >= 1 {
		return append(keys, "exceptions", "rule_set", "format")
	}
	return append(keys, "exclude", "files")
}

// file reads a file once.
func (w *work) file(path string) (*workFile, error) {
	if f := w.files[path]; f != nil {
		return f, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	v, err := jsonedit.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	f := &workFile{path: path, before: data, value: v}
	w.files[path] = f
	w.order = append(w.order, path)
	return f, nil
}

// value returns a file's value, read again from its raw content when it
// was given as a whole.
func (f *workFile) current() (*jsonedit.Value, error) {
	if f.raw != nil {
		v, err := jsonedit.Parse(f.raw)
		if err != nil {
			return nil, err
		}
		f.value, f.raw = v, nil
	}
	return f.value, nil
}

// apps returns the configuration's application entries.
func (w *work) apps() (*jsonedit.Value, error) {
	cfg, err := w.policy.current()
	if err != nil {
		return nil, err
	}
	a := cfg.Get("applications")
	if a == nil {
		return &jsonedit.Value{Kind: jsonedit.Array, Items: []*jsonedit.Value{}}, nil
	}
	if a.Kind != jsonedit.Array {
		return nil, errors.New("the configuration's applications is not a list")
	}
	return a, nil
}

// appEntry returns an application's entry of the configuration.
func (w *work) appEntry(name string) (*jsonedit.Value, error) {
	apps, err := w.apps()
	if err != nil {
		return nil, err
	}
	for _, a := range apps.Items {
		var n string
		if v := a.Get("name"); v != nil && v.Decode(&n) == nil && n == name {
			return a, nil
		}
	}
	return nil, fmt.Errorf("the configuration has no application %s", name)
}

// profilePath returns the path of an application's profile file.
func (w *work) profilePath(name string) (string, error) {
	a, err := w.appEntry(name)
	if err != nil {
		return "", err
	}
	var p string
	if v := a.Get("profile"); v == nil || v.Decode(&p) != nil || p == "" {
		return "", fmt.Errorf("application %s has no profile file", name)
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(w.dir(), p)
	}
	return p, nil
}

// profile returns an application's profile file.
func (w *work) profile(name string) (*workFile, error) {
	p, err := w.profilePath(name)
	if err != nil {
		return nil, err
	}
	return w.file(p)
}

// apply makes one change to the files.
func (w *work) apply(object string, ch pendingChange) error {
	app := objectApp(object)
	switch ch.Kind {
	case kindRestore:
		return w.restore(ch.Version)
	case kindRuleOff, kindRuleSkip, kindRuleOn, kindSetting, kindSettingRemove, kindException, kindExceptionRemove:
		if object == objectGlobal {
			return w.applyGlobal(ch)
		}
		f, err := w.profile(app)
		if err != nil {
			return err
		}
		p, err := f.current()
		if err != nil {
			return err
		}
		return editExceptions(p, ch, "headers", "cookies", "endpoints", "paranoia_level", "mode", "note")
	case kindMode:
		f, err := w.profile(app)
		if err != nil {
			return err
		}
		p, err := f.current()
		if err != nil {
			return err
		}
		p.SetAfter("mode", jsonedit.Must(ch.Mode), "note")
	case kindLevel:
		f, err := w.profile(app)
		if err != nil {
			return err
		}
		p, err := f.current()
		if err != nil {
			return err
		}
		if *ch.Level == 0 {
			p.Delete("paranoia_level")
		} else {
			p.SetAfter("paranoia_level", jsonedit.Must(*ch.Level), "mode", "note")
		}
	case kindProfile:
		f, err := w.profile(app)
		if err != nil {
			return err
		}
		if _, err := jsonedit.Parse([]byte(ch.Text)); err != nil {
			return fmt.Errorf("the profile is not JSON: %v", err)
		}
		f.raw = []byte(ch.Text)
		if !bytes.HasSuffix(f.raw, []byte("\n")) {
			f.raw = append(f.raw, '\n')
		}
	case kindHosts, kindPaths:
		a, err := w.appEntry(app)
		if err != nil {
			return err
		}
		if ch.Kind == kindHosts {
			a.Set("hosts", jsonedit.Must(ch.Hosts))
		} else if len(ch.Paths) == 0 {
			a.Delete("paths")
		} else {
			a.SetAfter("paths", jsonedit.Must(ch.Paths), "hosts")
		}
	case kindMLMode, kindMLThreshold, kindMLException, kindMLExceptionRemove:
		f, err := w.profile(app)
		if err != nil {
			return err
		}
		p, err := f.current()
		if err != nil {
			return err
		}
		return editML(p, ch)
	case kindRemoveApp:
		if _, err := w.appEntry(app); err != nil {
			return err
		}
		apps, _ := w.apps()
		cfg, _ := w.policy.current()
		apps.Items = slices.DeleteFunc(apps.Items, func(a *jsonedit.Value) bool {
			var n string
			return a.Get("name").Decode(&n) == nil && n == app
		})
		if len(apps.Items) == 0 {
			cfg.Delete("applications")
		}
	default:
		return w.applyGlobal(ch)
	}
	return nil
}

// editExceptions changes the exceptions of a profile (F5), or of a
// format-1 policy: one exception for each rule, group, tag or setting and
// set of paths (exceptionKey). The changes of one rule (rule_off,
// rule_skip, rule_on) are those of its exception without paths. A new list
// goes after the keys named.
func editExceptions(p *jsonedit.Value, ch pendingChange, after ...string) error {
	list := p.Get("exceptions")
	if list == nil {
		list = &jsonedit.Value{Kind: jsonedit.Array, Items: []*jsonedit.Value{}}
		p.SetAfter("exceptions", list, after...)
	}
	if list.Kind != jsonedit.Array {
		return errors.New("the exceptions are not a list")
	}
	var key string
	switch {
	case ch.Exception != nil:
		key = exceptionKey(*ch.Exception)
	case ch.Setting != "":
		key = exceptionKey(profile.Exception{Setting: ch.Setting})
	default:
		key = exceptionKey(profile.Exception{Rule: ch.Rule})
	}
	i := slices.IndexFunc(list.Items, func(e *jsonedit.Value) bool {
		var ex profile.Exception
		return e.Decode(&ex) == nil && exceptionKey(ex) == key
	})
	put := func(e *jsonedit.Value) {
		if i >= 0 {
			list.Items[i] = e
		} else {
			list.Items = append(list.Items, e)
		}
	}
	switch ch.Kind {
	case kindRuleOff:
		put(exceptionValue(profile.Exception{Rule: ch.Rule, Off: true, Reason: ch.Reason}))
	case kindRuleSkip:
		targets := slices.Clone(ch.Targets)
		if i >= 0 && list.Items[i].Get("skip") != nil {
			var old []string
			list.Items[i].Get("skip").Decode(&old)
			targets = append(old, targets...)
		}
		slices.Sort(targets)
		targets = slices.Compact(targets)
		put(exceptionValue(profile.Exception{Rule: ch.Rule, Skip: targets, Reason: ch.Reason}))
	case kindSetting:
		put(exceptionValue(profile.Exception{Setting: ch.Setting, Value: ch.Value, Reason: ch.Reason}))
	case kindException:
		ex := *ch.Exception
		ex.Reason = ch.Reason
		if i >= 0 {
			// The author's note stays with the exception it was written
			// for, when it has one.
			if note := list.Items[i].Get("note"); note != nil {
				note.Decode(&ex.Note)
			}
		}
		put(exceptionValue(ex))
	case kindRuleOn, kindSettingRemove, kindExceptionRemove:
		if i < 0 {
			switch ch.Kind {
			case kindRuleOn:
				return fmt.Errorf("rule %d has no exception to take back", ch.Rule)
			case kindSettingRemove:
				return fmt.Errorf("the setting %s has no exception to take back", ch.Setting)
			}
			return fmt.Errorf("%s has no exception to take back", exceptionName(*ch.Exception))
		}
		list.Items = slices.Delete(list.Items, i, i+1)
	}
	if len(list.Items) == 0 {
		p.Delete("exceptions")
	}
	return nil
}

// exceptionKey is what makes exceptions the same one: what they name and
// their paths, as the profile layer refuses two of these.
func exceptionKey(ex profile.Exception) string {
	return profile.Target(ex) + "\x00" + strings.Join(ex.Paths, "\x00")
}

// exceptionName names an exception for a sentence: "rule 942100",
// "tag attack-sqli on /search".
func exceptionName(ex profile.Exception) string {
	if len(ex.Paths) > 0 {
		return profile.Target(ex) + " on " + strings.Join(ex.Paths, ", ")
	}
	return profile.Target(ex)
}

// exceptionValue writes an exception with its keys in the order of the
// format documents: what it names, the change, the paths, the reason.
func exceptionValue(ex profile.Exception) *jsonedit.Value {
	e := &jsonedit.Value{Kind: jsonedit.Object}
	if ex.Note != "" {
		e.Set("note", jsonedit.Must(ex.Note))
	}
	switch {
	case ex.Setting != "":
		e.Set("setting", jsonedit.Must(ex.Setting))
		e.Set("value", jsonedit.Must(*ex.Value))
	case ex.Group != 0:
		e.Set("group", jsonedit.Must(ex.Group))
	case ex.Tag != "":
		e.Set("tag", jsonedit.Must(ex.Tag))
	default:
		e.Set("rule", jsonedit.Must(ex.Rule))
	}
	switch {
	case ex.Off:
		e.Set("off", jsonedit.Must(true))
	case ex.TryOut:
		e.Set("try_out", jsonedit.Must(true))
	case len(ex.Skip) > 0:
		e.Set("skip", jsonedit.Must(ex.Skip))
	}
	if len(ex.Paths) > 0 {
		e.Set("paths", jsonedit.Must(ex.Paths))
	}
	e.Set("reason", jsonedit.Must(ex.Reason))
	return e
}

// checkException checks a change of kind exception or exception_remove,
// and says what it does.
func checkException(object string, ch *pendingChange) error {
	if ch.Exception == nil {
		return errors.New("give the exception")
	}
	ex := ch.Exception
	ex.Reason, ex.Note = "", ""
	ex.Tag = strings.TrimSpace(ex.Tag)
	for i := range ex.Skip {
		ex.Skip[i] = strings.TrimSpace(ex.Skip[i])
	}
	for i := range ex.Paths {
		ex.Paths[i] = strings.TrimSpace(ex.Paths[i])
	}
	switch {
	case len(ex.Skip) > 20:
		return errors.New("give at most 20 places to skip")
	case len(ex.Paths) > 20:
		return errors.New("give at most 20 paths")
	case object == objectGlobal && len(ex.Paths) > 0:
		return errors.New("paths are for an application's exceptions; an exception for every application applies to every request")
	}
	who := "every application"
	if object != objectGlobal {
		who = objectApp(object)
	}
	if ch.Kind == kindExceptionRemove {
		if profile.Target(*ex) == "rule 0" {
			return errors.New("name the rule, group, tag or setting whose exception goes")
		}
		ch.What = fmt.Sprintf("%s: its exception taken back for %s", exceptionName(*ex), who)
		return nil
	}
	if ch.Reason == "" {
		return errors.New("give a reason: the IDS shows it next to the exception")
	}
	check := *ex
	check.Reason = ch.Reason
	if err := profile.CheckException(check); err != nil {
		return err
	}
	if ex.Setting != "" {
		if err := profile.CheckSetting(ex.Setting, *ex.Value); err != nil {
			return err
		}
	}
	ch.What = fmt.Sprintf("%s for %s", strings.ToUpper(result.ExceptionText(check)[:1])+result.ExceptionText(check)[1:], who)
	return nil
}

// applyGlobal makes a change for every application.
func (w *work) applyGlobal(ch pendingChange) error {
	cfg, err := w.policy.current()
	if err != nil {
		return err
	}
	switch ch.Kind {
	case kindDefaultLevel:
		cfg.SetAfter("paranoia_level", jsonedit.Must(*ch.Level), w.after()...)
	case kindException, kindExceptionRemove:
		if w.format < 1 {
			return errors.New("a configuration of format 0 has only rules off for every application; other exceptions for every application need format 1 (ids-config convert)")
		}
		return editExceptions(cfg, ch, w.after("paranoia_level")...)
	case kindExclude, kindInclude:
		if w.format >= 1 {
			// In format 1 a rule off for every application is an
			// exception of the policy.
			if ch.Kind == kindExclude {
				ch.Kind = kindRuleOff
			} else {
				ch.Kind = kindRuleOn
				var off bool
				for _, e := range listItems(cfg.Get("exceptions")) {
					var ex profile.Exception
					if e.Decode(&ex) == nil && ex.Rule == ch.Rule && len(ex.Paths) == 0 {
						off = ex.Off
					}
				}
				if !off {
					return fmt.Errorf("rule %d is not off for every application", ch.Rule)
				}
			}
			return editExceptions(cfg, ch, w.after("paranoia_level")...)
		}
		list := cfg.Get("exclude")
		if list == nil {
			list = &jsonedit.Value{Kind: jsonedit.Array, Items: []*jsonedit.Value{}}
			cfg.SetAfter("exclude", list, "files")
		}
		i := slices.IndexFunc(list.Items, func(e *jsonedit.Value) bool {
			var n int
			return e.Get("id") != nil && e.Get("id").Decode(&n) == nil && n == ch.Rule
		})
		if ch.Kind == kindInclude {
			if i < 0 {
				return fmt.Errorf("rule %d is not off for every application", ch.Rule)
			}
			list.Items = slices.Delete(list.Items, i, i+1)
			if len(list.Items) == 0 {
				cfg.Delete("exclude")
			}
			return nil
		}
		e := &jsonedit.Value{Kind: jsonedit.Object}
		e.Set("id", jsonedit.Must(ch.Rule))
		e.Set("reason", jsonedit.Must(ch.Reason))
		if i >= 0 {
			list.Items[i] = e
		} else {
			list.Items = append(list.Items, e)
		}
	case kindRuleSet:
		rs := cfg.Get("rule_set")
		if w.format < 1 || rs == nil {
			return errors.New("only a policy of format 1 names its rule set by version (ids-config convert)")
		}
		rs.Set("version", jsonedit.Must(ch.RuleSet))
	case kindFiles:
		if w.format >= 1 {
			return errors.New("a policy of format 1 names its rule set by version (rule_set), not by files")
		}
		cfg.Set("files", jsonedit.Must(ch.Files))
	case kindBodyLimit:
		if *ch.Number == 0 {
			cfg.Delete("request_body_limit")
		} else {
			cfg.SetAfter("request_body_limit", jsonedit.Must(*ch.Number), w.after("paranoia_level")...)
		}
	case kindRequireProfile:
		if *ch.On {
			cfg.SetAfter("require_profile", jsonedit.Must(true), "applications")
		} else {
			cfg.Delete("require_profile")
		}
	case kindRecords:
		if w.machine == nil {
			return errNoMachine
		}
		m, err := w.machine.current()
		if err != nil {
			return err
		}
		rec := m.Get("records")
		if rec == nil {
			return errors.New("the configuration has no records section, so it has no records folder; add one by hand first")
		}
		rec.Set("max_file_mb", jsonedit.Must(ch.Records.MaxFileMB))
		rec.Set("keep_files", jsonedit.Must(ch.Records.KeepFiles))
		rec.Set("full_requests", jsonedit.Must(ch.Records.FullRequests))
		names := ch.Records.SecretNames
		if names == nil {
			names = []string{}
		}
		rec.Set("secret_names", jsonedit.Must(names))
		if ch.Records.MaxAgeDays > 0 {
			rec.Set("max_age_days", jsonedit.Must(ch.Records.MaxAgeDays))
		} else {
			rec.Delete("max_age_days")
		}
	case kindLive:
		if w.machine == nil {
			return errNoMachine
		}
		m, err := w.machine.current()
		if err != nil {
			return err
		}
		live := m.Get("live")
		if live == nil {
			live = &jsonedit.Value{Kind: jsonedit.Object}
			m.Set("live", live)
		}
		live.Set("workers", jsonedit.Must(ch.Live.Workers))
		live.Set("queue_copies", jsonedit.Must(ch.Live.QueueCopies))
		live.Set("queue_mb", jsonedit.Must(ch.Live.QueueMB))
		live.Set("max_frame_mb", jsonedit.Must(ch.Live.MaxFrameMB))
	case kindAddApp:
		return w.addApp(ch)
	case kindOwnRuleAdd, kindOwnRuleEdit, kindOwnRuleRemove:
		return w.applyOwn(ch)
	case kindAlertsDestination, kindAlertsRemove, kindAlertsSection:
		return w.applyAlerts(ch)
	case kindMLModel, kindMLTry, kindMLDefaultMode:
		return w.applyMLGlobal(ch)
	default:
		return fmt.Errorf("kind %q is not a change for every application", ch.Kind)
	}
	return nil
}

// errNoMachine is the answer to a change of the records or live settings
// when the dashboard's ids_config names a format-1 policy alone.
var errNoMachine = errors.New("the dashboard's ids_config names a policy of format 1, which has no records or live settings; name its machine file instead (docs/engine/development-plan-config-format.md)")

// listItems returns the items of a list, or none.
func listItems(v *jsonedit.Value) []*jsonedit.Value {
	if v == nil || v.Kind != jsonedit.Array {
		return nil
	}
	return v.Items
}

// newProfile is the profile of an application added in the dashboard: it
// allows every path, in monitor mode, until its profile is written.
func newProfile(name string, at time.Time) []byte {
	v := &jsonedit.Value{Kind: jsonedit.Object}
	v.Set("note", jsonedit.Must(fmt.Sprintf("The profile of %s, made by the dashboard on %s. It allows every path and parameter until its endpoints are written; in monitor mode its findings are recorded, not alerts.", name, at.Format("2 January 2006"))))
	v.Set("mode", jsonedit.Must(profile.ModeMonitor))
	ep := &jsonedit.Value{Kind: jsonedit.Object}
	ep.Set("note", jsonedit.Must("Every path, until the endpoints are written"))
	ep.Set("methods", jsonedit.Must([]string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}))
	ep.Set("path", jsonedit.Must("/*"))
	ep.Set("other_params", jsonedit.Must("allow"))
	v.Set("endpoints", &jsonedit.Value{Kind: jsonedit.Array, Items: []*jsonedit.Value{ep}})
	return v.Marshal()
}

// addApp adds an application with a new profile file, in the folder of the
// other profiles, or a "profiles" folder beside the configuration's.
func (w *work) addApp(ch pendingChange) error {
	if _, err := w.appEntry(ch.Name); err == nil {
		return fmt.Errorf("the application %s exists already", ch.Name)
	}
	apps, err := w.apps()
	if err != nil {
		return err
	}
	dir := filepath.Join(filepath.Dir(w.dir()), "profiles")
	for _, a := range apps.Items {
		var n string
		if a.Get("name").Decode(&n) == nil {
			if p, err := w.profilePath(n); err == nil {
				dir = filepath.Dir(p)
				break
			}
		}
	}
	path := filepath.Join(dir, ch.Name+".json")
	rel, err := filepath.Rel(w.dir(), path)
	if err != nil {
		rel = path
	}
	if _, err := os.Stat(path); err == nil {
		// A profile of this name is there already, perhaps from an
		// application removed earlier: it is used as it is.
		if _, err := w.file(path); err != nil {
			return err
		}
	} else {
		f := &workFile{path: path, created: true, raw: newProfile(ch.Name, w.c.now())}
		w.files[path] = f
		w.order = append(w.order, path)
	}
	e := &jsonedit.Value{Kind: jsonedit.Object}
	e.Set("name", jsonedit.Must(ch.Name))
	e.Set("hosts", jsonedit.Must(ch.Hosts))
	if len(ch.Paths) > 0 {
		e.Set("paths", jsonedit.Must(ch.Paths))
	}
	e.Set("profile", jsonedit.Must(filepath.ToSlash(rel)))
	cfg, _ := w.policy.current()
	if cfg.Get("applications") == nil {
		apps = &jsonedit.Value{Kind: jsonedit.Array, Items: []*jsonedit.Value{}}
		cfg.SetAfter("applications", apps, w.after("records", "request_body_limit", "paranoia_level")...)
	}
	apps.Items = append(apps.Items, e)
	return nil
}

// restore gives each file of a version its content from before it.
func (w *work) restore(id string) error {
	v, err := w.c.readVersion(id)
	if err != nil {
		return err
	}
	w.undoing = id
	for i, vf := range v.Files {
		if vf.Created {
			// A file the version made stays; the configuration that
			// named it is restored, so nothing reads it.
			continue
		}
		before, err := os.ReadFile(filepath.Join(w.c.stateDir, VersionsDir, id, "before-"+strconv.Itoa(i)))
		if err != nil {
			return fmt.Errorf("version %s: %w", id, err)
		}
		f := w.files[vf.Path]
		if f == nil {
			data, err := os.ReadFile(vf.Path)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			f = &workFile{path: vf.Path, before: data, created: data == nil}
			w.files[vf.Path] = f
			w.order = append(w.order, vf.Path)
		}
		f.raw = before
	}
	return nil
}

// built is the outcome of a change: the files it writes, checked.
type built struct {
	files   []*workFile
	product *config.Product
	undoing string
}

// build makes the changes of list on the files as they are now and reads
// the outcome with the IDS's own configuration reader, which also reads
// the profiles. check does the rest.
func (c *control) build(object string, list []pendingChange) (*built, error) {
	w, err := c.newWork()
	if err != nil {
		return nil, err
	}
	for _, ch := range list {
		if err := w.apply(object, ch); err != nil {
			return nil, fmt.Errorf("%s: %w", ch.What, err)
		}
	}
	b := &built{undoing: w.undoing}
	contents := map[string][]byte{}
	for _, p := range w.order {
		f := w.files[p]
		contents[p] = f.after()
		if f.changed() {
			b.files = append(b.files, f)
		}
	}
	read := func(path string) ([]byte, error) {
		if data, ok := contents[path]; ok {
			return data, nil
		}
		return os.ReadFile(path)
	}
	product, err := config.Parse(c.path, contents[c.path], read)
	if err != nil {
		return nil, fmt.Errorf("the configuration would not load: %w", err)
	}
	b.product = product
	return b, nil
}

// check loads the rules of a built change and prepares its applications,
// as ids-live will: what the configuration reader can't see, such as an
// exception of a rule that is in no loaded file, is found here.
func (c *control) check(b *built) error {
	rules, err := c.loadRules(b.product.Config)
	if err != nil {
		return fmt.Errorf("the rules would not load: %w", err)
	}
	if _, err := profile.NewSet(rules, b.product.Applications, b.product.RequireProfile); err != nil {
		return fmt.Errorf("the applications would not load: %w", err)
	}
	// The model packages are checked against their vectors, once per
	// process, so a missing or changed package is found here.
	if _, err := b.product.OpenML(); err != nil {
		return fmt.Errorf("the ML layer would not open: %w", err)
	}
	return nil
}

// ---- Applying (W11, W12) ----

// applied is what apply did.
type applied struct {
	Version version `json:"version"`
	// Unchanged is true when the changes left every file as it was.
	Unchanged bool `json:"unchanged,omitempty"`
	// Notes say more of what was done, or what could not be.
	Notes []string `json:"notes,omitempty"`
}

// apply applies an object's pending changes together, as one version.
func (c *control) apply(object, user, reason string) (applied, error) {
	if c.path == "" {
		return applied{}, errNoConfig
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	lock, err := lockFile(c.lockPath(), true)
	if err != nil {
		return applied{}, fmt.Errorf("the configuration is being changed by another program: %w", err)
	}
	defer unlockFile(lock)

	p, err := c.readPending()
	if err != nil {
		return applied{}, err
	}
	list := p.Objects[object]
	if len(list) == 0 {
		return applied{}, fmt.Errorf("%s has no pending changes", reach(object))
	}
	b, err := c.build(object, list)
	if err != nil {
		return applied{}, err
	}
	if err := c.check(b); err != nil {
		return applied{}, err
	}
	// The alerts' secrets are not in the versions (section 11 of
	// docs/alerts/development-plan-alerts-out.md): those added are written
	// before the machine file, so that ids-alerts finds a new
	// destination's secrets with it, and those of destinations removed
	// after it.
	var plan *secretsPlan
	var notes []string
	if object == objectGlobal {
		if plan, notes, err = c.planSecrets(list, b.product); err != nil {
			return applied{}, err
		}
	}
	v := version{Object: object, Time: c.now().UTC(), User: user, Reason: reason, Items: list, Undoes: b.undoing}
	if len(b.files) == 0 && plan == nil {
		delete(p.Objects, object)
		if err := c.writePending(p); err != nil {
			return applied{}, err
		}
		return applied{Version: v, Unchanged: true, Notes: notes}, c.forgetSecrets(p)
	}
	if plan != nil && !sameSecrets(plan.union, plan.base) {
		if err := writeSecrets(plan.path, plan.union); err != nil {
			return applied{}, fmt.Errorf("the alerts' secrets file %s could not be written, so nothing was changed: %w", plan.path, err)
		}
	}
	if err := c.saveVersion(&v, b.files); err != nil {
		return applied{}, err
	}
	// The IDS's files last, each in one rename: a reader sees the old file
	// or the new one, never half of one.
	for _, f := range b.files {
		mode := os.FileMode(0o644)
		if info, err := os.Stat(f.path); err == nil {
			mode = info.Mode().Perm()
		}
		if f.created {
			if err := os.MkdirAll(filepath.Dir(f.path), 0o755); err != nil {
				return applied{}, err
			}
		}
		if err := writeFileAtomic(f.path, f.after(), mode); err != nil {
			return applied{}, fmt.Errorf("%s could not be written: %w; the files before it are written, and version %s keeps them all", f.path, err, v.ID)
		}
	}
	if plan != nil && !sameSecrets(plan.final, plan.union) {
		if err := writeSecrets(plan.path, plan.final); err != nil {
			notes = append(notes, fmt.Sprintf("The secrets of the destinations removed could not be deleted from %s: %v", plan.path, err))
		}
	}
	if fp, err := b.product.Fingerprint(b.product.Level()); err == nil {
		v.Fingerprint = fp
		c.writeMeta(v)
	}
	if plan != nil || slices.ContainsFunc(list, func(ch pendingChange) bool { return slices.Contains(alertsKinds, ch.Kind) }) {
		notes = append(notes, "The alerts' settings reach ids-alerts within a few seconds; it does not stop.")
	}
	delete(p.Objects, object)
	if err := c.writePending(p); err != nil {
		return applied{}, err
	}
	return applied{Version: v, Notes: notes}, c.forgetSecrets(p)
}

// forgetSecrets drops the secrets of changes no longer pending.
func (c *control) forgetSecrets(p pendingFile) error {
	values, err := c.readPendingSecrets()
	if err != nil || len(values) == 0 {
		return err
	}
	return c.writePendingSecrets(values, p)
}

// previewRules returns a configuration's rules for the preview when it
// needs them (needsRules), or nil. The last few are kept.
func (c *control) previewRules(p *config.Product) (*engine.RuleSet, error) {
	if !needsRules(p) {
		return nil, nil
	}
	fp, err := p.Fingerprint(p.Level())
	if err != nil {
		return nil, err
	}
	c.previewMu.Lock()
	defer c.previewMu.Unlock()
	if rs := c.previewed[fp]; rs != nil {
		return rs, nil
	}
	rs, err := c.loadRules(p.Config)
	if err != nil {
		return nil, err
	}
	if c.previewed == nil || len(c.previewed) >= 4 {
		c.previewed = map[string]*engine.RuleSet{}
	}
	c.previewed[fp] = rs
	return rs, nil
}

// lockPath is the file locked while the configuration is written, beside
// it, so that two dashboards never write it at once.
func (c *control) lockPath() string {
	return filepath.Join(filepath.Dir(c.path), "."+filepath.Base(c.path)+".lock")
}

func sha(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// saveVersion keeps the files of a change before and after it, and gives v
// its ID and number.
func (c *control) saveVersion(v *version, files []*workFile) error {
	dir := filepath.Join(c.stateDir, VersionsDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	list, err := c.versions("")
	if err != nil {
		return err
	}
	v.Seq = 1
	if len(list) > 0 {
		v.Seq = list[0].Seq + 1
	}
	v.ID = fmt.Sprintf("%06d-%s", v.Seq, strings.ToLower(rand.Text()[:6]))
	vdir := filepath.Join(dir, v.ID)
	if err := os.Mkdir(vdir, 0o700); err != nil {
		return err
	}
	for i, f := range files {
		vf := versionFile{Path: f.path, Created: f.created, After: sha(f.after())}
		if !f.created {
			vf.Before = sha(f.before)
			if err := os.WriteFile(filepath.Join(vdir, "before-"+strconv.Itoa(i)), f.before, 0o600); err != nil {
				return err
			}
		}
		if err := os.WriteFile(filepath.Join(vdir, "after-"+strconv.Itoa(i)), f.after(), 0o600); err != nil {
			return err
		}
		v.Files = append(v.Files, vf)
	}
	return c.writeMeta(*v)
}

func (c *control) writeMeta(v version) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(c.stateDir, VersionsDir, v.ID, "meta.json"), append(data, '\n'), 0o600)
}

func validVersionID(id string) bool {
	if len(id) != 13 || id[6] != '-' {
		return false
	}
	for i, r := range id {
		if i == 6 {
			continue
		}
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'z') {
			return false
		}
	}
	return true
}

var errNoVersion = errors.New("no such version")

func (c *control) readVersion(id string) (version, error) {
	if !validVersionID(id) {
		return version{}, errNoVersion
	}
	data, err := os.ReadFile(filepath.Join(c.stateDir, VersionsDir, id, "meta.json"))
	if errors.Is(err, os.ErrNotExist) {
		return version{}, errNoVersion
	}
	if err != nil {
		return version{}, err
	}
	var v version
	if err := json.Unmarshal(data, &v); err != nil {
		return version{}, fmt.Errorf("version %s: %w", id, err)
	}
	return v, nil
}

// versions returns the versions of an object, newest first; every version
// when object is "".
func (c *control) versions(object string) ([]version, error) {
	entries, err := os.ReadDir(filepath.Join(c.stateDir, VersionsDir))
	if errors.Is(err, os.ErrNotExist) {
		return []version{}, nil
	}
	if err != nil {
		return nil, err
	}
	list := []version{}
	for _, e := range entries {
		if !e.IsDir() || !validVersionID(e.Name()) {
			continue
		}
		v, err := c.readVersion(e.Name())
		if err != nil {
			continue
		}
		if object == "" || v.Object == object {
			list = append(list, v)
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Seq > list[j].Seq })
	return list, nil
}

// laterChanges returns the versions after v that changed one of its files,
// oldest first: undoing v also takes back what they did to those files.
func (c *control) laterChanges(v version) ([]version, error) {
	all, err := c.versions("")
	if err != nil {
		return nil, err
	}
	var later []version
	for i := len(all) - 1; i >= 0; i-- {
		o := all[i]
		if o.Seq <= v.Seq {
			continue
		}
		if slices.ContainsFunc(o.Files, func(f versionFile) bool {
			return slices.ContainsFunc(v.Files, func(g versionFile) bool { return g.Path == f.Path })
		}) {
			later = append(later, o)
		}
	}
	return later, nil
}

// writeFileAtomic writes data to a new file beside path and renames it over
// path.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".new-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(name, mode)
	}
	if err == nil {
		err = os.Rename(name, path)
	}
	if err != nil {
		os.Remove(name)
	}
	return err
}
