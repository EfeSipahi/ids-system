package ml

import (
	"errors"
	"fmt"

	"github.com/EfeSipahi/ids-system/internal/httpmodel"
	"github.com/EfeSipahi/ids-system/internal/profile"
)

// Settings are a policy's "ml" section (docs/ml/build-plan-ml-layer.md,
// section 6.3). A policy without it has no ML layer.
type Settings struct {
	// Model names the package that scores requests.
	Model *Ref `json:"model"`
	// Mode is the mode of requests of no application and of applications
	// whose profile gives none: off, monitor or alert; "" is monitor.
	Mode string `json:"mode,omitempty"`
	// MaxChars is the budget of scored characters per request (ML7); 0 is
	// DefaultMaxChars.
	MaxChars int `json:"max_chars,omitempty"`
	// Try names a second package that scores every request beside the
	// model and never makes an alert (ML12).
	Try *Ref `json:"try,omitempty"`
}

// Ref names a model package.
type Ref struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

func (r Ref) String() string { return r.Name + " " + r.Version }

// DefaultMaxChars is the budget of ML7: about 38 ms of scoring on the
// machine it was measured on.
const DefaultMaxChars = 262144

// The budget's limits: below the smallest a request's path alone may not
// fit; above the largest one request could hold a worker for seconds.
const (
	MinMaxChars = 1024
	MaxMaxChars = 1 << 24
)

// Check checks the section's form; the packages are checked when they are
// opened.
func (s *Settings) Check() error {
	switch {
	case s.Model == nil:
		return errors.New(`model is missing; name the model package, such as {"name": "lorica", "version": "6"}`)
	case s.MaxChars != 0 && (s.MaxChars < MinMaxChars || s.MaxChars > MaxMaxChars):
		return fmt.Errorf("max_chars %d is not %d to %d", s.MaxChars, MinMaxChars, MaxMaxChars)
	case s.Try != nil && *s.Try == *s.Model:
		return errors.New("try names the model itself; a try is a second model")
	}
	switch s.Mode {
	case "", profile.MLOff, profile.MLMonitor, profile.MLAlert:
	default:
		return fmt.Errorf("mode %q is not one of %s, %s, %s", s.Mode, profile.MLOff, profile.MLMonitor, profile.MLAlert)
	}
	if _, err := Dir("", s.Model.Name, s.Model.Version); err != nil {
		return fmt.Errorf("model: %w", err)
	}
	if s.Try != nil {
		if _, err := Dir("", s.Try.Name, s.Try.Version); err != nil {
			return fmt.Errorf("try: %w", err)
		}
	}
	return nil
}

// A Layer is the ML layer of a loaded configuration: its packages, opened
// and checked, and the policy's settings. It is only read once made, so
// every worker may share it (M21).
type Layer struct {
	Main *Package
	// Try is the try model, or nil.
	Try *Package
	// Mode is the policy's mode, for requests whose application gives
	// none.
	Mode     string
	MaxChars int
	// Models is the folder the packages came from.
	Models string
}

// NewLayer opens the packages that the settings name in the models folder.
func NewLayer(models string, s *Settings) (*Layer, error) {
	if err := s.Check(); err != nil {
		return nil, err
	}
	l := &Layer{Mode: s.Mode, MaxChars: s.MaxChars, Models: models}
	if l.Mode == "" {
		l.Mode = profile.MLMonitor
	}
	if l.MaxChars == 0 {
		l.MaxChars = DefaultMaxChars
	}
	var err error
	if l.Main, err = OpenRef(models, s.Model.Name, s.Model.Version); err != nil {
		return nil, err
	}
	if s.Try != nil {
		if l.Try, err = OpenRef(models, s.Try.Name, s.Try.Version); err != nil {
			return nil, fmt.Errorf("try: %w", err)
		}
	}
	return l, nil
}

// Outcome is the ML layer's result for one request, with what the IDS
// decided around the model: the mode and threshold in force.
type Outcome struct {
	// Model is the package's name and version, such as "lorica 6".
	Model     string
	Mode      string
	Threshold float64
	Result    Result
	// Exceeded is true when a field scored over the threshold.
	Exceeded bool
	// Try is the try model's result, or nil.
	Try *TryOutcome
}

// TryOutcome is the try model's result: its own threshold, never an alert.
type TryOutcome struct {
	Model     string
	Threshold float64
	Result    Result
	Exceeded  bool
}

// Found reports whether the layer found something: the score over the
// threshold or a side rule's hit. A request where it did gets a record
// (ML4), whatever the mode.
func (o *Outcome) Found() bool {
	return o != nil && (o.Exceeded || len(o.Result.Rules) > 0)
}

// Alerts reports whether the layer makes the request an alert: it found
// something and the mode in force is alert (ML3).
func (o *Outcome) Alerts() bool {
	return o.Found() && o.Mode == profile.MLAlert
}

// Evaluate scores a request of an application (nil for none) with the
// application's mode, threshold and exceptions. It returns nil when the
// layer is off for the request, and for a nil layer.
func (l *Layer) Evaluate(req *httpmodel.Request, app *profile.App) *Outcome {
	if l == nil {
		return nil
	}
	mode, threshold := l.Mode, l.Main.Manifest.Threshold
	var skip func(location, name string) bool
	if app != nil && app.Profile != nil && app.Profile.ML != nil {
		s := app.Profile.ML
		if s.Mode != "" {
			mode = s.Mode
		}
		if s.Threshold != nil {
			threshold = *s.Threshold
		}
		skip = app.Profile.MLSkip(req.Parsed.DecodedPath)
	}
	if mode == profile.MLOff {
		return nil
	}
	opt := Options{MaxChars: l.MaxChars, Skip: skip}
	o := &Outcome{Model: l.Main.ID(), Mode: mode, Threshold: threshold, Result: l.Main.Model.Score(&req.Received, opt)}
	o.Exceeded = o.Result.Scored && o.Result.Score > threshold
	if l.Try != nil {
		t := l.Try.Manifest.Threshold
		r := l.Try.Model.Score(&req.Received, opt)
		o.Try = &TryOutcome{Model: l.Try.ID(), Threshold: t, Result: r, Exceeded: r.Scored && r.Score > t}
	}
	return o
}
