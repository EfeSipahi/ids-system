// Package config reads the product configuration: the engine settings and
// the settings of the parts around it, such as the records.
//
// It reads two formats (docs/engine/development-plan-config-format.md):
//
//   - Format 0, a file without "format", as written before 6 December 2026:
//     one object with the engine fields ("files", "exclude",
//     "paranoia_level", "own_rules") and the optional "request_body_limit",
//     "records", "applications", "require_profile" and "live".
//   - Format 1: a policy, with "format": 1, which says what is detected: the
//     rule set by name and version ("rule_set", Q2), "exceptions" for every
//     request, the level, own rules, the body limit and the applications;
//     and a machine file, with "format": 1 and "policy", which names the
//     policy and holds where records go and how ids-live runs ("records",
//     "live", Q1) and where the rule sets are ("rule_sets").
//
// Both read into one Product, so the programs use either. Unknown fields
// are an error, so a misspelled setting cannot be ignored.
package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/EfeSipahi/ids-system/internal/alerts"
	"github.com/EfeSipahi/ids-system/internal/engine"
	"github.com/EfeSipahi/ids-system/internal/httpmodel"
	"github.com/EfeSipahi/ids-system/internal/live"
	"github.com/EfeSipahi/ids-system/internal/ml"
	"github.com/EfeSipahi/ids-system/internal/profile"
	"github.com/EfeSipahi/ids-system/internal/record"
)

// LatestFormat is the newest format this program reads (Q3). A file
// without "format" is of format 0.
const LatestFormat = 1

// CRSName is the name of OWASP CRS in a policy's rule_set.
const CRSName = "owasp-crs"

// Product is the whole configuration.
type Product struct {
	// Format is the policy's format, 0 or 1.
	Format int `json:"format,omitempty"`

	// RuleSet names the rule set of a policy of format 1 (Q2). Load turns
	// it into Files: crs-setup.conf.example, the setup files, then every
	// rules/REQUEST-*.conf file in name order.
	RuleSet *RuleSetRef `json:"rule_set,omitempty"`

	engine.Config

	// Exceptions are a format 1 policy's exceptions for every request
	// (Q4), in the form of a profile's. Load turns a rule "off" into
	// Exclude, left out when the rules are loaded, and a rule's "skip"
	// into Skips.
	Exceptions []profile.Exception `json:"exceptions,omitempty"`

	// RequestBodyLimit is the largest part of a request body that is
	// inspected, in bytes, 1 to httpmodel.MaxBodyLimit (T3). Left out, it
	// is httpmodel.DefaultBodyLimit. Of a longer body, the first part is
	// inspected and the request shows "partly inspected".
	RequestBodyLimit *int `json:"request_body_limit"`

	// Records is nil when there is no "records" section; then no records
	// are written. In format 1 it comes from the machine file.
	Records *record.Config `json:"records"`

	// Applications are the applications with a hand-written profile (A04,
	// F2). Their profiles are read by Load; their exceptions are checked
	// against the rules by profile.NewSet.
	Applications []profile.AppConfig `json:"applications"`
	// RequireProfile makes a request of no application a finding (F7).
	RequireProfile bool `json:"require_profile"`

	// Live is the live input of ids-live (A01). It is nil when there is no
	// "live" section; ids-offline does not read it. In format 1 it comes
	// from the machine file.
	Live *live.Config `json:"live"`

	// ML is the ML layer's section (docs/ml/build-plan-ml-layer.md,
	// section 6.3); nil without one, and then there is no ML layer.
	ML *ml.Settings `json:"ml,omitempty"`
	// ModelsDir is the folder that holds the model packages
	// (<name>-<version>): the machine file's models; without it, models
	// beside the machine file's rule_sets; without either, the models
	// folder beside the policy's folder (choice 3 of the build plan).
	ModelsDir string `json:"-"`

	// Path is the policy file. MachinePath is the machine file it was read
	// through, or "" for a policy read alone.
	Path        string `json:"-"`
	MachinePath string `json:"-"`

	// RuleSetDir is the folder of a format 1 policy's rule set, such as
	// .../coreruleset-4.30.0; "" in format 0.
	RuleSetDir string `json:"-"`

	// Alerts is the machine file's alerts section, for ids-config check;
	// nil without one.
	Alerts *alerts.Config `json:"-"`

	// raw is the policy as read, for the fingerprint; machineRaw the
	// machine file, for MachineState.
	raw        []byte
	machineRaw []byte
}

// RuleSetRef names a rule set and its version (Q2).
type RuleSetRef struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	// Setup are files loaded right after crs-setup.conf.example, relative
	// to the policy, such as CRS's test settings (choice 6).
	Setup []string `json:"setup,omitempty"`
}

// Machine is a machine file (Q1): the policy it runs, where the rule sets
// are, and the settings of this machine's records and live input.
type Machine struct {
	Format int    `json:"format"`
	Policy string `json:"policy"`
	// RuleSets is the folder that holds coreruleset-<version> folders.
	// Left out, it is the parent of the policy's folder (choice 5).
	RuleSets string         `json:"rule_sets,omitempty"`
	Records  *record.Config `json:"records,omitempty"`
	Live     *live.Config   `json:"live,omitempty"`
	// RegexpEngine is what runs the @rx expressions: "re2", the default,
	// or "go" for Go's regexp alone, as before RE2 (O6 of
	// docs/engine/development-plan-re2.md).
	RegexpEngine string `json:"regexp_engine,omitempty"`
	// Alerts are the destinations ids-alerts sends alerts and the IDS's
	// health to (docs/alerts/development-plan-alerts-out.md); their
	// secrets are in a file of their own. The other programs only check
	// the section, and a change of it alone is not a change for ids-live.
	Alerts *alerts.Config `json:"alerts,omitempty"`
	// Models is the folder that holds the model packages; left out, it is
	// models beside rule_sets, or beside the policy's folder.
	Models string `json:"models,omitempty"`
}

// Load reads the configuration file at path. Relative paths in it start at
// the directory of the file.
func Load(path string) (*Product, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(path, raw, os.ReadFile)
}

// Parse reads a configuration from raw, the content of the file at path,
// as Load does; readFile reads the policy a machine file names, each
// profile, and later the own-rules file when the rules are loaded. It lets
// a caller check a configuration and its profiles before writing them (W12
// of docs/dashboard/development-plan-dashboard-control.md). The fingerprint
// of such a configuration is that of the policy and of the files on disk.
// A file with "policy" is a machine file; any other is a policy.
func Parse(path string, raw []byte, readFile func(string) ([]byte, error)) (*Product, error) {
	if IsMachine(raw) {
		return parseMachine(path, raw, readFile)
	}
	return parsePolicy(path, raw, readFile, nil)
}

// IsMachine reports whether raw is a machine file: an object with "policy".
func IsMachine(raw []byte) bool {
	var keys map[string]json.RawMessage
	if json.Unmarshal(raw, &keys) != nil {
		return false
	}
	_, ok := keys["policy"]
	return ok
}

// decodeStrict reads one JSON object into dst, refusing unknown fields and
// anything after the object.
func decodeStrict(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("unexpected content after the configuration")
	}
	return nil
}

func parseMachine(path string, raw []byte, readFile func(string) ([]byte, error)) (*Product, error) {
	var m Machine
	if err := decodeStrict(raw, &m); err != nil {
		return nil, fmt.Errorf("%s: invalid machine file: %w", path, err)
	}
	switch {
	case m.Format > LatestFormat:
		return nil, fmt.Errorf("%s: format %d is not one this program reads; it reads up to %d, so a newer program wrote this file", path, m.Format, LatestFormat)
	case m.Format != 1:
		return nil, fmt.Errorf("%s: a machine file is of format 1; add \"format\": 1", path)
	case m.Policy == "":
		return nil, fmt.Errorf("%s: policy is empty; name the policy file this machine runs", path)
	}
	dir := filepath.Dir(path)
	if !filepath.IsAbs(m.Policy) {
		m.Policy = filepath.Join(dir, m.Policy)
	}
	if m.RuleSets != "" && !filepath.IsAbs(m.RuleSets) {
		m.RuleSets = filepath.Join(dir, m.RuleSets)
	}
	if m.Models != "" && !filepath.IsAbs(m.Models) {
		m.Models = filepath.Join(dir, m.Models)
	}
	joinPaths(dir, m.Records, m.Live)
	if err := validateMachine(m.Records, m.Live); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if m.Alerts != nil {
		m.Alerts.JoinPaths(dir)
		if err := m.Alerts.Validate(); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	switch m.RegexpEngine {
	case "", "re2", "go":
	default:
		return nil, fmt.Errorf("%s: regexp_engine is %q; it is \"re2\", the default, or \"go\" for Go's regexp", path, m.RegexpEngine)
	}
	policy, err := readFile(m.Policy)
	if err != nil {
		return nil, fmt.Errorf("%s: policy: %w", path, err)
	}
	p, err := parsePolicy(m.Policy, policy, readFile, &m)
	if err != nil {
		return nil, err
	}
	p.MachinePath, p.machineRaw, p.Alerts = path, raw, m.Alerts
	return p, nil
}

// joinPaths makes the records folder and the socket start at dir.
func joinPaths(dir string, rec *record.Config, lc *live.Config) {
	if rec != nil && rec.Dir != "" && !filepath.IsAbs(rec.Dir) {
		rec.Dir = filepath.Join(dir, rec.Dir)
	}
	// A name starting with @ is an abstract socket for Linux, which
	// Validate refuses; it is not a path to join.
	if lc != nil && lc.Socket != "" && !filepath.IsAbs(lc.Socket) && !strings.HasPrefix(lc.Socket, "@") {
		lc.Socket = filepath.Join(dir, lc.Socket)
	}
}

// parsePolicy reads a policy, or a whole file of format 0. m is the
// machine file that names it, or nil.
func parsePolicy(path string, raw []byte, readFile func(string) ([]byte, error), m *Machine) (*Product, error) {
	p := &Product{raw: raw, Path: path}
	if err := decodeStrict(raw, p); err != nil {
		return nil, fmt.Errorf("%s: invalid JSON: %w", path, err)
	}
	dir := filepath.Dir(path)
	switch {
	case p.Format < 0 || p.Format > LatestFormat:
		return nil, fmt.Errorf("%s: format %d is not one this program reads; it reads 0 to %d, so a newer program wrote this file", path, p.Format, LatestFormat)
	case p.Format == 0:
		if m != nil {
			return nil, fmt.Errorf("%s: the machine file names a policy of format 0, which holds its own records and live settings; convert it with ids-config convert", path)
		}
		if p.RuleSet != nil || p.Exceptions != nil {
			return nil, fmt.Errorf("%s: rule_set and exceptions belong to format 1; add \"format\": 1, or convert the file with ids-config convert", path)
		}
		joinPaths(dir, p.Records, p.Live)
	default:
		if err := p.prepareFormat1(dir, m); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}

	p.ModelsDir = filepath.Join(dir, "..", "models")
	if m != nil {
		switch {
		case m.Models != "":
			p.ModelsDir = m.Models
		case m.RuleSets != "":
			p.ModelsDir = filepath.Join(filepath.Dir(m.RuleSets), "models")
		}
	}
	if p.ML != nil {
		if err := p.ML.Check(); err != nil {
			return nil, fmt.Errorf("%s: ml: %w", path, err)
		}
	}

	if l := p.RequestBodyLimit; l != nil && (*l < 1 || *l > httpmodel.MaxBodyLimit) {
		return nil, fmt.Errorf("%s: request_body_limit %d is not 1 to %d bytes", path, *l, httpmodel.MaxBodyLimit)
	}
	if err := p.Config.Prepare(dir); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	// The rules loader reads the own-rules file as the profiles are read.
	p.Config.ReadFile = readFile
	if m == nil {
		if err := validateMachine(p.Records, p.Live); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	for i := range p.Applications {
		app := &p.Applications[i]
		if app.Profile == "" {
			return nil, fmt.Errorf("%s: applications[%d]: profile is missing; name the application's profile file", path, i)
		}
		if !filepath.IsAbs(app.Profile) {
			app.Profile = filepath.Join(dir, app.Profile)
		}
		data, err := readFile(app.Profile)
		if err != nil {
			return nil, fmt.Errorf("%s: applications[%d] (%s): %w", path, i, app.Name, err)
		}
		loaded, err := profile.Parse(app.Profile, data)
		if err != nil {
			return nil, fmt.Errorf("%s: applications[%d] (%s): %w", path, i, app.Name, err)
		}
		app.Loaded = loaded
	}
	if p.RequireProfile && len(p.Applications) == 0 {
		return nil, fmt.Errorf("%s: require_profile is on, but there are no applications", path)
	}
	return p, nil
}

// validateMachine checks the records and live settings.
func validateMachine(rec *record.Config, lc *live.Config) error {
	if rec != nil {
		if err := rec.Validate(); err != nil {
			return err
		}
	}
	if lc != nil {
		return lc.Validate()
	}
	return nil
}

// prepareFormat1 checks what format 1 leaves out, finds the rule set's
// files, and turns the policy's exceptions into the engine's settings.
func (p *Product) prepareFormat1(dir string, m *Machine) error {
	switch {
	case p.Files != nil:
		return errors.New("files belongs to format 0; a policy of format 1 names its rule set with rule_set")
	case p.Exclude != nil:
		return errors.New(`exclude belongs to format 0; write each rule as an exception with "off": true`)
	case p.Records != nil:
		return errors.New("records belongs in the machine file, not in the policy (Q1)")
	case p.Live != nil:
		return errors.New("live belongs in the machine file, not in the policy (Q1)")
	case p.RuleSet == nil:
		return fmt.Errorf(`rule_set is missing; name the rule set, such as {"name": %q, "version": "4.30.0"}`, CRSName)
	}
	ruleSets := filepath.Join(dir, "..")
	if m != nil {
		if m.RuleSets != "" {
			ruleSets = m.RuleSets
		}
		p.Records, p.Live = m.Records, m.Live
		p.GoRegexp = m.RegexpEngine == "go"
	}
	files, folder, err := p.RuleSet.files(dir, ruleSets)
	if err != nil {
		return fmt.Errorf("rule_set: %w", err)
	}
	p.Files, p.RuleSetDir = files, folder
	p.Signature = "OWASP_CRS/" + p.RuleSet.Version
	return p.policyExceptions()
}

// IsRequestFile and IsResponseFile report whether a file name is one of a
// rule set's request files (REQUEST-*.conf) or response files
// (RESPONSE-*.conf).
func IsRequestFile(name string) bool {
	name = filepath.Base(name)
	return strings.HasPrefix(name, "REQUEST-") && strings.HasSuffix(name, ".conf")
}

func IsResponseFile(name string) bool {
	name = filepath.Base(name)
	return strings.HasPrefix(name, "RESPONSE-") && strings.HasSuffix(name, ".conf")
}

var versionPattern = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[a-z0-9.]+)?$`)

// files lists the rule set's files: crs-setup.conf.example, the setup
// files, then every rules/REQUEST-*.conf and rules/RESPONSE-*.conf in name
// order, which puts the response files (950 to 980) after the request
// files. The response rules run only on a request that has a response (B2
// of docs/engine/development-plan-response-rules.md). The paths are made
// absolute, so they don't depend on the folder they were found from.
func (r *RuleSetRef) files(policyDir, ruleSets string) ([]string, string, error) {
	if r.Name != CRSName {
		return nil, "", fmt.Errorf("name %q is not a rule set this IDS runs; it runs %q", r.Name, CRSName)
	}
	if !versionPattern.MatchString(r.Version) {
		return nil, "", fmt.Errorf("version %q is not a version such as 4.30.0", r.Version)
	}
	folder, err := filepath.Abs(filepath.Join(ruleSets, "coreruleset-"+r.Version))
	if err != nil {
		return nil, "", err
	}
	setup := filepath.Join(folder, "crs-setup.conf.example")
	if _, err := os.Stat(setup); err != nil {
		return nil, "", fmt.Errorf("%s %s is not on this machine: %s is missing; the machine file's rule_sets names the folder that holds coreruleset-<version>", r.Name, r.Version, setup)
	}
	entries, err := os.ReadDir(filepath.Join(folder, "rules"))
	if err != nil {
		return nil, "", fmt.Errorf("%s %s: %w", r.Name, r.Version, err)
	}
	var rules []string
	requests := 0
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".conf") {
			continue
		}
		if IsRequestFile(name) || IsResponseFile(name) {
			rules = append(rules, filepath.Join(folder, "rules", name))
		}
		if IsRequestFile(name) {
			requests++
		}
	}
	if requests == 0 {
		return nil, "", fmt.Errorf("%s %s: %s has no REQUEST-*.conf files", r.Name, r.Version, filepath.Join(folder, "rules"))
	}
	slices.Sort(rules)
	files := []string{setup}
	for i, s := range r.Setup {
		if s == "" {
			return nil, "", fmt.Errorf("setup[%d] is empty", i)
		}
		if !filepath.IsAbs(s) {
			s = filepath.Join(policyDir, s)
		}
		abs, err := filepath.Abs(s)
		if err != nil {
			return nil, "", err
		}
		files = append(files, abs)
	}
	return append(files, rules...), folder, nil
}

// policyExceptions checks the policy's exceptions and turns them into the
// engine's settings, all applied when the rules are loaded: a rule off is
// left out, as "exclude" was; a group or tag off leaves out its rules; a
// skip changes the rule, or every rule with the tag; a setting is where
// every request starts, unless its application gives its own (Q4).
func (p *Product) policyExceptions() error {
	for i, ex := range p.Exceptions {
		fail := func(format string, a ...any) error {
			return fmt.Errorf("exceptions[%d]: %s", i, fmt.Sprintf(format, a...))
		}
		if err := profile.CheckException(ex); err != nil {
			return fail("%v", err)
		}
		if len(ex.Paths) > 0 {
			return fail("paths is for an application's exceptions; a policy's apply to every request")
		}
		switch {
		case ex.Setting != "":
			if err := profile.CheckSetting(ex.Setting, *ex.Value); err != nil {
				return fail("%v", err)
			}
			if p.Settings == nil {
				p.Settings = map[string]string{}
			}
			if _, twice := p.Settings[ex.Setting]; twice {
				return fail("the setting %s is already given by another exception", ex.Setting)
			}
			p.Settings[ex.Setting] = *ex.Value
		case ex.Off && ex.Rule != 0:
			p.Exclude = append(p.Exclude, engine.Exclusion{ID: ex.Rule, Reason: ex.Reason})
		case ex.Off:
			p.ExcludeScopes = append(p.ExcludeScopes, engine.Scope{File: ex.Group, Tag: ex.Tag, Reason: ex.Reason})
		case ex.TryOut && ex.Rule != 0:
			if p.TryOut == nil {
				p.TryOut = map[int]string{}
			}
			if _, twice := p.TryOut[ex.Rule]; twice {
				return fail("rule %d is tried out twice", ex.Rule)
			}
			p.TryOut[ex.Rule] = ex.Reason
		case ex.TryOut:
			p.TryOutScopes = append(p.TryOutScopes, engine.Scope{File: ex.Group, Tag: ex.Tag, Reason: ex.Reason})
		case ex.Rule != 0:
			if p.Skips == nil {
				p.Skips = map[int][]string{}
			}
			if _, twice := p.Skips[ex.Rule]; twice {
				return fail("rule %d skips variables in two exceptions; write them in one", ex.Rule)
			}
			p.Skips[ex.Rule] = slices.Clone(ex.Skip)
		default:
			if p.TagSkips == nil {
				p.TagSkips = map[string][]string{}
			}
			if _, twice := p.TagSkips[ex.Tag]; twice {
				return fail("tag %s skips variables in two exceptions; write them in one", ex.Tag)
			}
			p.TagSkips[ex.Tag] = slices.Clone(ex.Skip)
		}
	}
	for _, list := range []struct {
		scopes []engine.Scope
		what   string
	}{{p.ExcludeScopes, "off"}, {p.TryOutScopes, "tried out"}} {
		for i, a := range list.scopes {
			for _, b := range list.scopes[:i] {
				if a.File == b.File && a.Tag == b.Tag {
					return fmt.Errorf("exceptions: %s is %s twice", profile.Target(profile.Exception{Group: a.File, Tag: a.Tag}), list.what)
				}
			}
		}
	}
	return nil
}

// Fingerprint identifies the configuration together with every rule file
// and profile file it loads and the paranoia level the rules run at, which
// a command-line flag may have changed. It is "sha256:" and 64 hex digits.
// A change to any of these files changes it, even when the configuration
// file is the same. A configuration without applications has the same
// fingerprint as before profiles existed, and one without own rules the
// same as before own rules existed. The files are read through the
// configuration's ReadFile, so the configuration of a change that is not
// written yet has the fingerprint ids-live will compute once it is.
func (p *Product) Fingerprint(level int) (string, error) {
	read := p.ReadFile
	if read == nil {
		read = os.ReadFile
	}
	h := sha256.New()
	part(h, p.raw)
	for _, file := range p.Files {
		data, err := read(file)
		if err != nil {
			return "", err
		}
		part(h, []byte(filepath.Base(file)))
		part(h, data)
	}
	if p.OwnRules != "" {
		data, err := read(p.OwnRules)
		if err != nil {
			return "", err
		}
		part(h, []byte("own_rules"))
		part(h, data)
	}
	part(h, binary.BigEndian.AppendUint32(nil, uint32(level)))
	for _, app := range p.Applications {
		data, err := read(app.Profile)
		if err != nil {
			return "", err
		}
		part(h, []byte(app.Name))
		part(h, data)
	}
	// A model package's model.json holds the SHA-256 of its every file,
	// so it stands for the whole package. Without an ml section nothing is
	// added, and the fingerprint is the one from before the ML layer.
	if p.ML != nil {
		for _, ref := range []*ml.Ref{p.ML.Model, p.ML.Try} {
			if ref == nil {
				continue
			}
			dir, err := ml.Dir(p.ModelsDir, ref.Name, ref.Version)
			if err != nil {
				return "", err
			}
			data, err := read(filepath.Join(dir, "model.json"))
			if err != nil {
				return "", fmt.Errorf("model %s: %w", ref, err)
			}
			part(h, []byte("ml "+ref.String()))
			part(h, data)
		}
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// part adds data with its length in front, so that two different lists of
// parts can never give the same bytes.
func part(h hash.Hash, data []byte) {
	h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(data))))
	h.Write(data)
}

// MachineState identifies the content of the machine file the
// configuration was read through, or is "" without one. The machine file
// is not part of the fingerprint (choice 4), so ids-live compares this too.
// The alerts section is left out: it is for ids-alerts, and a change of
// it alone must not start a new run of ids-live.
func (p *Product) MachineState() string {
	if p.machineRaw == nil {
		return ""
	}
	raw := p.machineRaw
	var top map[string]json.RawMessage
	if json.Unmarshal(raw, &top) == nil {
		delete(top, "alerts")
		raw, _ = json.Marshal(top) // the keys sorted, the sections as written
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Parsing returns the options with which the inputs read each request.
func (p *Product) Parsing() httpmodel.Options {
	if p.RequestBodyLimit == nil {
		return httpmodel.Options{}
	}
	return httpmodel.Options{BodyLimit: *p.RequestBodyLimit}
}
