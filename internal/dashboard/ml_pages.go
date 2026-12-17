package dashboard

// The ML layer on the dashboard's pages (ML11 of
// docs/ml/development-plan-ml-layer.md): the Overview's numbers, the
// Settings' part, and the Model page.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"

	"github.com/EfeSipahi/ids-system/internal/config"
	"github.com/EfeSipahi/ids-system/internal/ml"
	"github.com/EfeSipahi/ids-system/internal/ml/lorica"
	"github.com/EfeSipahi/ids-system/internal/profile"
	"github.com/EfeSipahi/ids-system/internal/record"
	"github.com/EfeSipahi/ids-system/internal/result"
)

// overviewML is the Overview's part on the ML layer: what it found in the
// period's records, and for each application in "monitor" how many
// requests it would have made alerts.
type overviewML struct {
	// Model is the newest run's model, "" when it had none.
	Model string `json:"model"`
	// Found counts the records the ML layer found; Alerts those it made
	// alerts; OnlyML those the rules did not find.
	Found  int `json:"found"`
	Alerts int `json:"alerts"`
	OnlyML int `json:"only_ml"`
	// Monitor counts, by application, the requests the ML layer found
	// while its mode was "monitor": the alerts it would have made.
	Monitor []item `json:"monitor"`
}

// add counts an entry of the period in the Overview's ML part.
func (o *overviewML) add(e *entry) {
	if e.ml == nil || !e.foundByML() {
		return
	}
	o.Found++
	if slices.Contains(e.alertBy, result.AlertByML) {
		o.Alerts++
	}
	if !e.foundByRules() {
		o.OnlyML++
	}
	if e.ml.mode == profile.MLMonitor {
		name := appKey(e.app)
		for i := range o.Monitor {
			if o.Monitor[i].Key == name {
				o.Monitor[i].Count++
				return
			}
		}
		o.Monitor = append(o.Monitor, item{Key: name, Count: 1})
	}
}

// sortMonitor puts the applications with the most requests first.
func (o *overviewML) sortMonitor() {
	sort.Slice(o.Monitor, func(i, j int) bool {
		if o.Monitor[i].Count != o.Monitor[j].Count {
			return o.Monitor[i].Count > o.Monitor[j].Count
		}
		return o.Monitor[i].Key < o.Monitor[j].Key
	})
}

// mlRef is a model's name and version, as the pages show it.
type mlRef struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

func toMLRef(r *ml.Ref) *mlRef {
	if r == nil {
		return nil
	}
	return &mlRef{Name: r.Name, Version: r.Version}
}

// settingsML is the ML layer's part of the settings for every application:
// the policy's model, try model and mode, and the models on this machine.
type settingsML struct {
	Model *mlRef `json:"model,omitempty"`
	Try   *mlRef `json:"try,omitempty"`
	// Mode is the policy's mode, MaxChars its budget.
	Mode     string `json:"mode,omitempty"`
	MaxChars int    `json:"max_chars,omitempty"`
	// Models are the packages of the models folder, which a change may
	// choose; Folder is that folder.
	Models []modelChoice `json:"models"`
	Folder string        `json:"folder,omitempty"`
}

// modelChoice is one package of the models folder.
type modelChoice struct {
	Name      string  `json:"name"`
	Version   string  `json:"version"`
	Engine    string  `json:"engine,omitempty"`
	Threshold float64 `json:"threshold"`
	// Error says why it can't be used, as read without checking.
	Error string `json:"error,omitempty"`
}

// newSettingsML describes a configuration's ML layer and the models
// folder; it is never nil.
func newSettingsML(p *config.Product) *settingsML {
	out := &settingsML{Models: []modelChoice{}}
	if p == nil {
		return out
	}
	if s := p.ML; s != nil {
		out.Model, out.Try, out.Mode, out.MaxChars = toMLRef(s.Model), toMLRef(s.Try), s.Mode, s.MaxChars
		if out.Mode == "" {
			out.Mode = profile.MLMonitor
		}
		if out.MaxChars == 0 {
			out.MaxChars = ml.DefaultMaxChars
		}
	}
	out.Folder = p.ModelsDir
	for _, l := range ml.List(p.ModelsDir) {
		out.Models = append(out.Models, modelChoice{Name: l.Ref.Name, Version: l.Ref.Version, Engine: l.Manifest.Engine, Threshold: l.Manifest.Threshold, Error: l.Error})
	}
	return out
}

// appSettingsML is an application's ML settings for its Settings tab.
type appSettingsML struct {
	// Model is the policy's model and Threshold the model's own; Default
	// is the policy's mode.
	Model     string  `json:"model"`
	Threshold float64 `json:"threshold"`
	Default   string  `json:"default_mode"`
	// Mode is the profile's, "" for the policy's; Own the profile's
	// threshold, nil for the model's.
	Mode       string                `json:"mode,omitempty"`
	Own        *float64              `json:"own_threshold,omitempty"`
	Exceptions []profile.MLException `json:"exceptions"`
	// Locations are the field locations an exception may name.
	Locations []string `json:"locations"`
}

// newAppSettingsML is an application's ML settings, nil when the policy
// has no ML layer.
func newAppSettingsML(p *config.Product, name string) *appSettingsML {
	if p == nil || p.ML == nil || p.ML.Model == nil {
		return nil
	}
	a := &appSettingsML{Model: p.ML.Model.String(), Default: p.ML.Mode, Exceptions: []profile.MLException{}, Locations: slices.Clone(lorica.Locations)}
	if a.Default == "" {
		a.Default = profile.MLMonitor
	}
	for _, l := range ml.List(p.ModelsDir) {
		if l.Ref == *p.ML.Model && l.Error == "" {
			a.Threshold = l.Manifest.Threshold
		}
	}
	for _, app := range p.Applications {
		if app.Name != name || app.Loaded == nil || app.Loaded.ML == nil {
			continue
		}
		m := app.Loaded.ML
		a.Mode, a.Own = m.Mode, m.Threshold
		a.Exceptions = append(a.Exceptions, m.Exceptions...)
	}
	return a
}

// modelPage is the Model page (ML11): the model's facts from model.json,
// this site's score histogram, and what each layer found.
type modelPage struct {
	Range timeRange `json:"range"`
	// Application is the application the page is for, "" for all.
	Application string `json:"application,omitempty"`
	// Error says why the configuration's models can't be read.
	Error string `json:"error,omitempty"`
	// Settings is the policy's ML layer and the models folder.
	Settings *settingsML `json:"settings"`
	// Model is the policy's model's package, and Try the try model's.
	Model *modelFacts `json:"model,omitempty"`
	Try   *modelFacts `json:"try,omitempty"`
	// Scores is the histogram of the requests the model scored in the
	// period: every request, from the counts records of the runs of the
	// model, whether recorded or not.
	Scores *scoreHistogram `json:"scores,omitempty"`
	// FoundBy counts the period's records: those the rules alone found,
	// the ML layer alone, both, and the ML layer's alerts.
	FoundBy foundByCounts `json:"found_by"`
	// TryCounts compares the try model with the model on the records
	// that have both.
	TryCounts *tryCounts `json:"try_counts,omitempty"`
	// Applications are the ML settings of each application.
	Applications []modelApp `json:"applications"`
}

// modelFacts are a package's facts from its model.json.
type modelFacts struct {
	Name      string            `json:"name"`
	Version   string            `json:"version"`
	Engine    string            `json:"engine"`
	Threshold float64           `json:"threshold"`
	Data      string            `json:"data,omitempty"`
	Results   map[string]string `json:"results,omitempty"`
	Licences  [][2]string       `json:"licences,omitempty"`
	Rules     []string          `json:"rules,omitempty"`
	Source    map[string]any    `json:"source,omitempty"`
	Error     string            `json:"error,omitempty"`
}

// scoreHistogram is the score histogram of a period.
type scoreHistogram struct {
	Model     string  `json:"model"`
	Threshold float64 `json:"threshold"`
	record.MLHistogram
	Scored int `json:"scored"`
}

// foundByCounts are the period's records by what found them.
type foundByCounts struct {
	RulesOnly int `json:"rules_only"`
	MLOnly    int `json:"ml_only"`
	Both      int `json:"both"`
	MLAlerts  int `json:"ml_alerts"`
	// Scored counts the records with an ML section.
	Scored int `json:"scored"`
}

// tryCounts compares a try model with the model on the records that have
// both: found by both, by the model alone, by the try model alone.
type tryCounts struct {
	Model    string `json:"model"`
	Records  int    `json:"records"`
	Both     int    `json:"both"`
	MainOnly int    `json:"main_only"`
	TryOnly  int    `json:"try_only"`
}

// modelApp is one application's ML settings on the Model page.
type modelApp struct {
	Name       string  `json:"name"`
	Mode       string  `json:"mode"`
	Threshold  float64 `json:"threshold"`
	Own        bool    `json:"own_threshold"`
	Exceptions int     `json:"exceptions"`
}

func newModelFacts(l ml.Listed) *modelFacts {
	m := l.Manifest
	f := &modelFacts{Name: m.Name, Version: m.Version, Engine: m.Engine, Threshold: m.Threshold, Data: m.Data, Results: m.Results, Error: l.Error}
	if len(m.Licences) > 0 {
		var pairs [][2]string
		if json.Unmarshal(m.Licences, &pairs) == nil {
			f.Licences = pairs
		}
	}
	if len(m.Source) > 0 {
		var src map[string]any
		if json.Unmarshal(m.Source, &src) == nil {
			f.Source = src
		}
	}
	for name := range m.Rules {
		f.Rules = append(f.Rules, name)
	}
	sort.Strings(f.Rules)
	return f
}

// findListed is the package of a reference among those listed.
func findListed(list []ml.Listed, r *ml.Ref) *modelFacts {
	if r == nil {
		return nil
	}
	for _, l := range list {
		if l.Ref == *r {
			return newModelFacts(l)
		}
	}
	return &modelFacts{Name: r.Name, Version: r.Version, Error: "model " + r.String() + " is not in the models folder"}
}

// apiModel answers the Model page.
func (s *Server) apiModel(w http.ResponseWriter, r *http.Request) {
	rng, err := parseRange(r.URL.Query().Get("range"), s.now())
	if err != nil {
		badRequest(w, err)
		return
	}
	app := strings.TrimSpace(r.URL.Query().Get("app"))
	if len(app) > maxAppName {
		badRequest(w, fmt.Errorf("app is longer than %d characters", maxAppName))
		return
	}
	p := modelPage{Range: rng, Application: app, Settings: newSettingsML(nil), Applications: []modelApp{}}
	var prod *config.Product
	if s.control.path == "" {
		p.Error = errNoConfig.Error()
	} else if prod, err = config.Load(s.control.path); err != nil {
		p.Error = err.Error()
		prod = nil
	}
	if prod != nil {
		p.Settings = newSettingsML(prod)
		list := ml.List(prod.ModelsDir)
		if prod.ML != nil {
			p.Model, p.Try = findListed(list, prod.ML.Model), findListed(list, prod.ML.Try)
			for _, a := range prod.Applications {
				ma := modelApp{Name: a.Name, Mode: p.Settings.Mode}
				if p.Model != nil {
					ma.Threshold = p.Model.Threshold
				}
				if m := a.Loaded.ML; m != nil {
					if m.Mode != "" {
						ma.Mode = m.Mode
					}
					if m.Threshold != nil {
						ma.Threshold, ma.Own = *m.Threshold, true
					}
					ma.Exceptions = len(m.Exceptions)
				}
				p.Applications = append(p.Applications, ma)
			}
		}
	}
	s.store.modelCounts(&p)
	writeJSON(w, http.StatusOK, p)
}

// modelCounts fills the Model page's histogram and counts from the
// records of the period: those of the policy's model, or without one of
// the newest run's.
func (s *store) modelCounts(p *modelPage) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	model := ""
	if p.Model != nil {
		model = p.Model.Name + " " + p.Model.Version
	} else if st, ok := s.latestRun(); ok && st.ML != nil {
		model = st.ML.Model
	}
	var try string
	if p.Try != nil {
		try = p.Try.Name + " " + p.Try.Version
	}
	for _, e := range s.entries {
		if !p.Range.contains(e.time) || p.Application != "" && !sameApp(e.app, p.Application) {
			continue
		}
		if e.ml != nil && (model == "" || e.ml.model == model) {
			p.FoundBy.Scored++
		}
		rules, byML := e.foundByRules(), e.foundByML()
		switch {
		case rules && byML:
			p.FoundBy.Both++
		case rules:
			p.FoundBy.RulesOnly++
		case byML:
			p.FoundBy.MLOnly++
		}
		if slices.Contains(e.alertBy, result.AlertByML) {
			p.FoundBy.MLAlerts++
		}
		if e.ml == nil || e.ml.try == nil || try != "" && e.ml.try.model != try {
			continue
		}
		if p.TryCounts == nil {
			p.TryCounts = &tryCounts{Model: e.ml.try.model}
		}
		t := p.TryCounts
		t.Records++
		switch {
		case e.ml.found && e.ml.try.found:
			t.Both++
		case e.ml.found:
			t.MainOnly++
		case e.ml.try.found:
			t.TryOnly++
		}
	}
	if model == "" {
		return
	}
	runs := map[string]float64{}
	for run, st := range s.starts {
		if st.ML != nil && st.ML.Model == model {
			runs[run] = st.ML.Threshold
		}
	}
	var h *scoreHistogram
	for _, c := range s.counts {
		if _, ok := runs[c.Run]; !ok || !(p.Range.contains(c.To) && c.To.After(p.Range.From)) {
			continue
		}
		for name, ch := range c.MLScores {
			if ch == nil || p.Application != "" && !sameApp(name, p.Application) {
				continue
			}
			if h == nil {
				h = &scoreHistogram{Model: model, Threshold: runs[c.Run], MLHistogram: record.MLHistogram{From: ch.From, Width: ch.Width, Bins: make([]int, len(ch.Bins))}}
			}
			if ch.From != h.From || ch.Width != h.Width || len(ch.Bins) != len(h.Bins) {
				continue // another histogram's bins: the model's are fixed
			}
			for i, n := range ch.Bins {
				h.Bins[i] += n
				h.Scored += n
			}
			h.Under += ch.Under
			h.Over += ch.Over
			h.Unscored += ch.Unscored
			h.Scored += ch.Under + ch.Over
		}
	}
	if p.Model != nil && h != nil {
		h.Threshold = p.Model.Threshold
	}
	p.Scores = h
}
