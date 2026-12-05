package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
)

// Config says which rule files to load and which rules in them not to run.
type Config struct {
	// Files are the rule files, loaded in this order. The order matters:
	// the setup file must come before the rules that read its settings.
	Files []string `json:"files"`

	// Exclude lists rules that are in the files but must not run. Every
	// other rule must be fully supported, or loading fails.
	Exclude []Exclusion `json:"exclude"`

	// ParanoiaLevel is the CRS paranoia level, 1 to 4. A higher level runs
	// more rules, which find more attacks and flag more normal requests.
	// A level includes the rules of the levels below it. Left out, it is 1.
	ParanoiaLevel int `json:"paranoia_level"`

	// OwnRules is the file of the configuration's own rules, or "" for
	// none (N2 of docs/engine/development-plan-own-rules.md). It is loaded right
	// before CRS's REQUEST-949 file, which adds up the score, and every
	// rule in it must pass the check of own.go.
	OwnRules string `json:"own_rules,omitempty"`

	// ReadFile reads the own-rules file, and the configuration's
	// fingerprint reads its files through it. Nil reads them from disk; a
	// caller that checks a file before writing it gives its own (W12 of
	// docs/dashboard/development-plan-dashboard-control.md).
	ReadFile func(path string) ([]byte, error) `json:"-"`
}

// Level returns the paranoia level, with the default filled in.
func (c Config) Level() int {
	if c.ParanoiaLevel == 0 {
		return DefaultParanoiaLevel
	}
	return c.ParanoiaLevel
}

// DefaultParanoiaLevel is the level used when the configuration names none.
// It is also the default of CRS itself.
const (
	DefaultParanoiaLevel = 1
	MaxParanoiaLevel     = 4
)

// Exclusion names one rule that is left out, and why. The reason is
// required: it is what the startup report shows for that rule.
type Exclusion struct {
	ID     int    `json:"id"`
	Reason string `json:"reason"`
}

// LoadConfig reads a JSON configuration file. Relative paths in Files are
// taken from the directory of the configuration file.
func LoadConfig(path string) (Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return Config{}, err
	}
	defer f.Close()

	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("%s: invalid JSON: %w", path, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return Config{}, fmt.Errorf("%s: invalid JSON: unexpected content after the configuration", path)
	}
	if err := cfg.Prepare(filepath.Dir(path)); err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

// Prepare finishes a configuration that was read from a file in dir: it
// makes relative paths in Files start at dir, and checks the settings. It
// is for a caller that reads the engine settings as part of a larger file.
func (c *Config) Prepare(dir string) error {
	for i, file := range c.Files {
		if !filepath.IsAbs(file) {
			c.Files[i] = filepath.Join(dir, file)
		}
	}
	if c.OwnRules != "" && !filepath.IsAbs(c.OwnRules) {
		c.OwnRules = filepath.Join(dir, c.OwnRules)
	}
	return c.validate()
}

func (c Config) validate() error {
	if len(c.Files) == 0 {
		return errors.New("no rule files are listed")
	}
	if level := c.Level(); level < 1 || level > MaxParanoiaLevel {
		return fmt.Errorf("paranoia level %d is not supported; it must be 1 to %d", c.ParanoiaLevel, MaxParanoiaLevel)
	}
	if c.OwnRules != "" && slices.Contains(c.Files, c.OwnRules) {
		return fmt.Errorf("own_rules %s is also in files; name it only as own_rules, which loads it in its place", c.OwnRules)
	}
	seen := map[int]bool{}
	for _, ex := range c.Exclude {
		switch {
		case ex.ID <= 0:
			return fmt.Errorf("exclusion with invalid rule id %d", ex.ID)
		case ex.Reason == "":
			return fmt.Errorf("exclusion of rule %d has no reason", ex.ID)
		case seen[ex.ID]:
			return fmt.Errorf("rule %d is excluded twice", ex.ID)
		}
		seen[ex.ID] = true
	}
	return nil
}
