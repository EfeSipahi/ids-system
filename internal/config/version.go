package config

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/EfeSipahi/ids-system/internal/jsonedit"
)

// WithVersion returns the configuration as it would be with another
// version of its rule set (Q6 of
// docs/engine/development-plan-config-format.md): the same policy and
// machine file, the files of that version. Nothing is written.
func (p *Product) WithVersion(version string) (*Product, error) {
	if p.RuleSet == nil {
		return nil, errors.New("only a policy of format 1 names its rule set by version; convert it first (ids-config convert)")
	}
	v, err := jsonedit.Parse(p.raw)
	if err != nil {
		return nil, err
	}
	rs := v.Get("rule_set")
	if rs == nil {
		return nil, errors.New("the policy has no rule_set")
	}
	rs.Set("version", jsonedit.Must(version))
	policy := v.Marshal()
	read := func(path string) ([]byte, error) {
		if filepath.Clean(path) == filepath.Clean(p.Path) {
			return policy, nil
		}
		return os.ReadFile(path)
	}
	if p.MachinePath != "" {
		return Parse(p.MachinePath, p.machineRaw, read)
	}
	return Parse(p.Path, policy, read)
}

// ValidVersion reports whether version is written as a rule set's
// version, such as 4.30.0 or 4.31.0-rc1.
func ValidVersion(version string) bool {
	return versionPattern.MatchString(version)
}

// RuleSetVersions lists the versions of the policy's rule set on this
// machine: the coreruleset-<version> folders beside its own, by name.
func (p *Product) RuleSetVersions() []string {
	if p.RuleSetDir == "" {
		return nil
	}
	entries, err := os.ReadDir(filepath.Dir(p.RuleSetDir))
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		version, ok := strings.CutPrefix(e.Name(), "coreruleset-")
		if !ok || !versionPattern.MatchString(version) {
			continue
		}
		if info, err := os.Stat(filepath.Join(filepath.Dir(p.RuleSetDir), e.Name(), "crs-setup.conf.example")); err == nil && !info.IsDir() {
			out = append(out, version)
		}
	}
	slices.Sort(out)
	return out
}
