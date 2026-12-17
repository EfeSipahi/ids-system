package profile

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/EfeSipahi/ids-system/internal/ml/lorica"
)

// The ML layer's modes (ML3 of docs/ml/development-plan-ml-layer.md): off
// scores nothing; monitor records what the model finds but never makes an
// alert; alert makes one.
const (
	MLOff     = "off"
	MLMonitor = "monitor"
	MLAlert   = "alert"
)

// ML is a profile's settings of the ML layer (section 6.3 of
// docs/ml/build-plan-ml-layer.md). Every part may be left out: then the
// policy's mode and the model's threshold apply.
type ML struct {
	// Mode is off, monitor or alert; "" for the policy's.
	Mode string `json:"mode,omitempty"`
	// Threshold is the application's own threshold (ML5); nil for the
	// model's.
	Threshold *float64 `json:"threshold,omitempty"`
	// Exceptions are fields the model skips for this application (ML8).
	Exceptions []MLException `json:"exceptions,omitempty"`

	skips []mlSkip
}

// MLException makes the model and its side rules skip one field of the
// application's requests: a location and a name, on some paths or all.
type MLException struct {
	Note     string   `json:"note,omitempty"`
	Location string   `json:"location"`
	Name     string   `json:"name,omitempty"`
	Paths    []string `json:"paths,omitempty"`
	Reason   string   `json:"reason"`
}

type mlSkip struct {
	location, name string
	fits           func(path string) bool // nil: every path
}

// unnamedLocations are the locations whose fields have no name: an
// exception names only the location.
var unnamedLocations = []string{lorica.LocPath, lorica.LocBodyRaw, lorica.LocReferer, lorica.LocRefererHost, lorica.LocRefererPath}

// CheckMLException checks an ML exception: a known location, a name where
// the location's fields have one, paths as a rule exception's, a reason.
func CheckMLException(ex MLException) error {
	_, err := buildMLSkip(ex)
	return err
}

func buildMLSkip(ex MLException) (mlSkip, error) {
	unnamed := slices.Contains(unnamedLocations, ex.Location)
	switch {
	case strings.TrimSpace(ex.Reason) == "":
		return mlSkip{}, errors.New("reason is missing; say why the model should skip this field")
	case !slices.Contains(lorica.Locations, ex.Location):
		return mlSkip{}, fmt.Errorf("location %q is not one of %s", ex.Location, strings.Join(lorica.Locations, ", "))
	case unnamed && ex.Name != "":
		return mlSkip{}, fmt.Errorf("a field of %s has no name; leave name out", ex.Location)
	case !unnamed && ex.Name == "":
		return mlSkip{}, fmt.Errorf("name is missing; name the %s field to skip", ex.Location)
	}
	s := mlSkip{location: ex.Location, name: ex.Name}
	if len(ex.Paths) > 0 {
		for i, p := range ex.Paths {
			pat, err := parsePattern(p)
			if err == nil && len(pat.paramNames()) > 0 {
				err = errors.New("a path here is exact or ends in /* for everything below, as in /item/*; {name} is for endpoints")
			}
			if err != nil {
				return mlSkip{}, fmt.Errorf("paths[%d] %q: %w", i, p, err)
			}
		}
		fits, err := PathsMatcher(ex.Paths)
		if err != nil {
			return mlSkip{}, err
		}
		s.fits = fits
	}
	return s, nil
}

// check checks the ML section and prepares its exceptions.
func (m *ML) check() error {
	switch m.Mode {
	case "", MLOff, MLMonitor, MLAlert:
	default:
		return fmt.Errorf("mode %q is not one of %s, %s, %s", m.Mode, MLOff, MLMonitor, MLAlert)
	}
	if t := m.Threshold; t != nil && (math.IsNaN(*t) || math.IsInf(*t, 0)) {
		return errors.New("threshold is not a number")
	}
	m.skips = nil
	for i, ex := range m.Exceptions {
		s, err := buildMLSkip(ex)
		if err != nil {
			return fmt.Errorf("exceptions[%d]: %w", i, err)
		}
		m.skips = append(m.skips, s)
	}
	return nil
}

// MLSkip returns what the application's ML exceptions skip in a request
// whose decoded path is path, or nil when they skip nothing there. A header
// name is compared without case, as HTTP does; other names exactly.
func (p *Profile) MLSkip(path string) func(location, name string) bool {
	if p == nil || p.ML == nil || len(p.ML.skips) == 0 {
		return nil
	}
	var here []mlSkip
	for _, s := range p.ML.skips {
		if s.fits == nil || s.fits(path) {
			here = append(here, s)
		}
	}
	if len(here) == 0 {
		return nil
	}
	return func(location, name string) bool {
		for _, s := range here {
			if s.location != location {
				continue
			}
			if s.name == name || location == lorica.LocHeader && strings.EqualFold(s.name, name) {
				return true
			}
		}
		return false
	}
}
