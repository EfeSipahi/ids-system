package dashboard

// The changes of the ML layer (section 6.4 of
// docs/ml/build-plan-ml-layer.md): an application's ML mode, threshold and
// exceptions in its profile, and the policy's model, try model and mode.

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/EfeSipahi/ids-system/internal/jsonedit"
	"github.com/EfeSipahi/ids-system/internal/ml"
	"github.com/EfeSipahi/ids-system/internal/profile"
	"github.com/EfeSipahi/ids-system/internal/result"
)

// The kinds of change of the ML layer.
const (
	// For one application, in its profile's ml section.
	kindMLMode            = "ml_mode"             // Mode: off, monitor, alert, or "" for the policy's
	kindMLThreshold       = "ml_threshold"        // MLThreshold, nil for the model's
	kindMLException       = "ml_exception"        // MLException; Reason
	kindMLExceptionRemove = "ml_exception_remove" // MLException: its location, name and paths
	// For every application, in the policy's ml section.
	kindMLModel       = "ml_model"        // Name, Version; both empty: no ML layer
	kindMLTry         = "ml_try"          // Name, Version; both empty: no try model
	kindMLDefaultMode = "ml_default_mode" // Mode
)

// maxMLThreshold bounds a threshold: a score of the v6 model lies between
// about -20 and 40, and a threshold far outside is a mistake.
const maxMLThreshold = 1000

// checkMLChange checks a change of the ML layer and says what it does.
func checkMLChange(object string, ch *pendingChange) error {
	app := objectApp(object)
	switch ch.Kind {
	case kindMLMode:
		switch ch.Mode {
		case "":
			ch.What = fmt.Sprintf("ML mode of %s: the policy's", app)
			return nil
		case profile.MLOff, profile.MLMonitor, profile.MLAlert:
		default:
			return fmt.Errorf("mode %q is not off, monitor or alert, or empty for the policy's", ch.Mode)
		}
		ch.What = fmt.Sprintf("ML mode %s for %s", ch.Mode, app)
	case kindMLDefaultMode:
		switch ch.Mode {
		case profile.MLOff, profile.MLMonitor, profile.MLAlert:
		default:
			return fmt.Errorf("mode %q is not off, monitor or alert", ch.Mode)
		}
		ch.What = fmt.Sprintf("ML mode %s for requests of no application and applications without their own", ch.Mode)
	case kindMLThreshold:
		t := ch.MLThreshold
		if t == nil {
			ch.What = fmt.Sprintf("ML threshold of %s: the model's", app)
			return nil
		}
		if math.IsNaN(*t) || math.IsInf(*t, 0) || math.Abs(*t) > maxMLThreshold {
			return fmt.Errorf("give a threshold of -%d to %d, such as 1.5, or none for the model's", maxMLThreshold, maxMLThreshold)
		}
		ch.What = fmt.Sprintf("ML threshold %s for %s", formatThreshold(*t), app)
	case kindMLException, kindMLExceptionRemove:
		return checkMLException(app, ch)
	case kindMLModel, kindMLTry:
		ch.Name, ch.Version = strings.TrimSpace(ch.Name), strings.TrimSpace(ch.Version)
		none := ch.Name == "" && ch.Version == ""
		if !none {
			if _, err := ml.Dir("", ch.Name, ch.Version); err != nil {
				return err
			}
		}
		switch {
		case ch.Kind == kindMLModel && none:
			ch.What = "No ML layer: the model stops for every application"
		case ch.Kind == kindMLModel:
			ch.What = fmt.Sprintf("ML model %s %s for every application", ch.Name, ch.Version)
		case none:
			ch.What = "No try model"
		default:
			ch.What = fmt.Sprintf("Try model %s %s beside the ML model; it never makes an alert", ch.Name, ch.Version)
		}
	}
	return nil
}

// formatThreshold writes a threshold as short as it reads back the same.
func formatThreshold(t float64) string {
	return fmt.Sprint(t)
}

// checkMLException checks a change of kind ml_exception or
// ml_exception_remove.
func checkMLException(app string, ch *pendingChange) error {
	ex := ch.MLException
	if ex == nil {
		return errors.New("give the field the model should skip: its location, its name, and paths if only some")
	}
	ex.Reason, ex.Note = "", ""
	ex.Location, ex.Name = strings.TrimSpace(ex.Location), strings.TrimSpace(ex.Name)
	for i := range ex.Paths {
		ex.Paths[i] = strings.TrimSpace(ex.Paths[i])
	}
	if len(ex.Paths) > 20 {
		return errors.New("give at most 20 paths")
	}
	check := *ex
	check.Reason = ch.Reason
	if ch.Kind == kindMLExceptionRemove {
		check.Reason = "taken back"
	} else if ch.Reason == "" {
		return errors.New("give a reason: the IDS shows it next to the exception")
	}
	if err := profile.CheckMLException(check); err != nil {
		return err
	}
	text := result.MLExceptionText(*ex)
	if ch.Kind == kindMLExceptionRemove {
		ch.What = fmt.Sprintf("ML exception taken back for %s: %s", app, text)
		return nil
	}
	ch.What = fmt.Sprintf("%s for %s", strings.ToUpper(text[:1])+text[1:], app)
	return nil
}

// mlExceptionKey is what makes ML exceptions the same one: the field and
// its paths.
func mlExceptionKey(ex profile.MLException) string {
	return ex.Location + "\x00" + ex.Name + "\x00" + strings.Join(ex.Paths, "\x00")
}

// editML changes a profile's ml section; an empty section is taken out.
func editML(p *jsonedit.Value, ch pendingChange) error {
	m := p.Get("ml")
	if m == nil {
		m = &jsonedit.Value{Kind: jsonedit.Object}
		p.SetAfter("ml", m, "exceptions", "headers", "cookies", "endpoints", "paranoia_level", "mode", "note")
	}
	if m.Kind != jsonedit.Object {
		return errors.New("the profile's ml is not an object")
	}
	switch ch.Kind {
	case kindMLMode:
		if ch.Mode == "" {
			m.Delete("mode")
		} else {
			m.SetAfter("mode", jsonedit.Must(ch.Mode), "note")
		}
	case kindMLThreshold:
		if ch.MLThreshold == nil {
			m.Delete("threshold")
		} else {
			m.SetAfter("threshold", jsonedit.Must(*ch.MLThreshold), "mode", "note")
		}
	case kindMLException, kindMLExceptionRemove:
		list := m.Get("exceptions")
		if list == nil {
			list = &jsonedit.Value{Kind: jsonedit.Array, Items: []*jsonedit.Value{}}
			m.Set("exceptions", list)
		}
		if list.Kind != jsonedit.Array {
			return errors.New("the profile's ML exceptions are not a list")
		}
		key := mlExceptionKey(*ch.MLException)
		i := slices.IndexFunc(list.Items, func(e *jsonedit.Value) bool {
			var ex profile.MLException
			return e.Decode(&ex) == nil && mlExceptionKey(ex) == key
		})
		if ch.Kind == kindMLExceptionRemove {
			if i < 0 {
				return fmt.Errorf("%s has no ML exception to take back", result.MLExceptionText(*ch.MLException))
			}
			list.Items = slices.Delete(list.Items, i, i+1)
		} else {
			ex := *ch.MLException
			ex.Reason = ch.Reason
			if i >= 0 {
				// The author's note stays with the exception.
				if note := list.Items[i].Get("note"); note != nil {
					note.Decode(&ex.Note)
				}
				list.Items[i] = jsonedit.Must(ex)
			} else {
				list.Items = append(list.Items, jsonedit.Must(ex))
			}
		}
		if len(list.Items) == 0 {
			m.Delete("exceptions")
		}
	}
	if len(m.Keys) == 0 {
		p.Delete("ml")
	}
	return nil
}

// applyMLGlobal changes the policy's ml section.
func (w *work) applyMLGlobal(ch pendingChange) error {
	cfg, err := w.policy.current()
	if err != nil {
		return err
	}
	m := cfg.Get("ml")
	ref := func() *jsonedit.Value { return jsonedit.Must(ml.Ref{Name: ch.Name, Version: ch.Version}) }
	none := ch.Name == "" && ch.Version == ""
	switch ch.Kind {
	case kindMLModel:
		switch {
		case none:
			if m == nil {
				return errors.New("the policy has no ML layer to stop")
			}
			cfg.Delete("ml")
		case m == nil:
			m = &jsonedit.Value{Kind: jsonedit.Object}
			m.Set("model", ref())
			cfg.SetAfter("ml", m, "require_profile", "applications", "request_body_limit", "own_rules", "exceptions")
		default:
			m.SetAfter("model", ref())
		}
	case kindMLTry, kindMLDefaultMode:
		if m == nil {
			return errors.New("the policy has no ML layer; choose its model first")
		}
		switch {
		case ch.Kind == kindMLDefaultMode:
			m.SetAfter("mode", jsonedit.Must(ch.Mode), "model")
		case none:
			if m.Get("try") == nil {
				return errors.New("the policy tries no model")
			}
			m.Delete("try")
		default:
			m.SetAfter("try", ref(), "max_chars", "mode", "model")
		}
	}
	return nil
}
