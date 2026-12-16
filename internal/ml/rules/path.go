// Package rules holds Lorica's two side rules of the v6 package (decision
// ML2): the sensitive-path rule (path_rules.py), whose patterns are data in
// the package, and the deserialization rule (deser_rules.py), which knows
// serialized objects by their structure.
package rules

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"

	"github.com/EfeSipahi/ids-system/internal/ml/lorica"
)

// PathRules are the sensitive-path patterns, in their order.
type PathRules struct {
	Version  int
	patterns []pathPattern
}

type pathPattern struct {
	name string
	re   *regexp.Regexp
}

type pathFile struct {
	Version       int `json:"version"`
	Normalisation int `json:"normalisation"`
	Patterns      []struct {
		Name    string `json:"name"`
		Pattern string `json:"pattern"`
	} `json:"patterns"`
}

// LoadPath reads a package's path-rules.json.
func LoadPath(path string) (*PathRules, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f pathFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if f.Normalisation != lorica.NormVersion2 {
		return nil, fmt.Errorf("%s: the path patterns need normalisation %d; this IDS reads paths with %d", path, f.Normalisation, lorica.NormVersion2)
	}
	if len(f.Patterns) == 0 {
		return nil, fmt.Errorf("%s: no patterns", path)
	}
	pr := &PathRules{Version: f.Version}
	for _, p := range f.Patterns {
		// Python's $ also matches before a final "\n"; a path normalised
		// with version 2 has no "\n" left, so Go's $ is the same here.
		re, err := regexp.Compile(p.Pattern)
		if err != nil {
			return nil, fmt.Errorf("%s: pattern %s: %w", path, p.Name, err)
		}
		pr.patterns = append(pr.patterns, pathPattern{p.Name, re})
	}
	return pr, nil
}

// Match is path_rules.match: the name of the first pattern that the path
// value, normalised as Lorica's path rule does it, holds; or "".
func (pr *PathRules) Match(path string) string {
	text, _ := lorica.Normalize(path, lorica.NormVersion2, lorica.V6Cut)
	for _, p := range pr.patterns {
		if p.re.MatchString(text) {
			return p.name
		}
	}
	return ""
}
