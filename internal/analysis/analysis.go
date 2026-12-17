// Package analysis is the one analysis of a request that every input runs:
// ids-offline for request files, ids-live for copies from a proxy, and the
// dashboard's test tab for a request a person writes
// (docs/dashboard/development-plan-test-tab.md, stage 3). Keeping it in one place
// means the three can't give different results for the same request.
package analysis

import (
	"github.com/EfeSipahi/ids-system/internal/engine"
	"github.com/EfeSipahi/ids-system/internal/httpmodel"
	"github.com/EfeSipahi/ids-system/internal/ml"
	"github.com/EfeSipahi/ids-system/internal/profile"
)

// Layers are what a loaded configuration analyses requests with: the
// rules, the applications with their profiles (nil without applications),
// and the ML layer (nil without one).
type Layers struct {
	Rules *engine.RuleSet
	Apps  *profile.Set
	ML    *ml.Layer
}

// Outcome is what each layer gave for one request.
type Outcome struct {
	// Rules is the rules' result; Rules.Request is the request as the
	// rules of phase 2 saw it.
	Rules *engine.Result
	// Profile is nil when the configuration has no applications.
	Profile *profile.Result
	// ML is nil without an ML layer, and when the layer is off for the
	// request's application.
	ML *ml.Outcome
}

// Run evaluates the rules on req with the exceptions and the paranoia
// level of its application (F5, F11), checks req against that
// application's profile, and scores it with the ML layer in the
// application's ML mode. The caller chooses the application: by the name a
// proxy gives, by -application, or by Host and path (apps.Match, F3); nil
// means no application, for which the own rules that are only for
// applications are off.
//
// The profile result is nil when the configuration has no applications,
// since then there is no profile layer at all.
func Run(l Layers, req *httpmodel.Request, app *profile.App) Outcome {
	var tuning *engine.Tuning
	if app != nil {
		// With the exceptions whose paths fit the request (Q4 of
		// docs/engine/development-plan-config-format.md).
		tuning = app.TuningFor(req.Parsed.DecodedPath)
	} else if l.Apps != nil {
		tuning = l.Apps.NoApplicationTuning()
	}
	o := Outcome{Rules: l.Rules.EvaluateWith(req, tuning)}
	if l.Apps != nil && len(l.Apps.Apps()) > 0 {
		checked := l.Apps.Check(o.Rules.Request, app)
		o.Profile = &checked
	}
	o.ML = l.ML.Evaluate(o.Rules.Request, app)
	return o
}
