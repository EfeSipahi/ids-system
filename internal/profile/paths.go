package profile

import (
	"fmt"
	"slices"
	"strings"

	"github.com/EfeSipahi/ids-system/internal/engine"
)

// maxPathExceptions is the most exceptions with paths one profile may
// have: TuningFor keeps a tuning per set of them in a 64-bit mask.
const maxPathExceptions = 64

// pathException is an exception limited to paths (Q4 of
// docs/engine/development-plan-config-format.md): what it changes, as a
// part of a TuningSpec, and the paths it is for.
type pathException struct {
	index    int // in the profile's exceptions
	patterns []pattern
	spec     engine.TuningSpec
}

// fits reports whether the decoded path fits one of the exception's paths.
func (pe pathException) fits(path string) bool {
	for _, p := range pe.patterns {
		if _, ok := p.match(path); ok {
			return true
		}
	}
	return false
}

// TuningFor returns the tuning for a request of the application whose
// decoded path is path: Tuning, with the exceptions whose paths fit it. A
// path the application could resolve to another place (unsafeForPaths)
// gets none of them.
func (a *App) TuningFor(path string) *engine.Tuning {
	if len(a.paths) == 0 || unsafeForPaths(path) {
		return a.Tuning
	}
	var mask uint64
	for i, pe := range a.paths {
		if pe.fits(path) {
			mask |= 1 << i
		}
	}
	if mask == 0 {
		return a.Tuning
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if t, ok := a.byMask[mask]; ok {
		return t
	}
	var parts []engine.TuningSpec
	for i, pe := range a.paths {
		if mask&(1<<i) != 0 {
			parts = append(parts, pe.spec)
		}
	}
	t, _, err := a.rules.NewTuning(mergeSpecs(a.base, parts...))
	if err != nil {
		// NewSet tried every part with the rest of the application's
		// exceptions, so this does not happen; the safe side is the
		// application's tuning without the path exceptions.
		return a.Tuning
	}
	if a.byMask == nil {
		a.byMask = map[uint64]*engine.Tuning{}
	}
	a.byMask[mask] = t
	return t
}

// unsafeForPaths reports whether the application could take path for
// another one than the exceptions' paths compare: a part that is "." or
// "..", also before a ";" (as Tomcat reads "..;"), a backslash (as IIS
// reads it), or an encoded dot, slash or backslash left after the one
// decoding. The profile's endpoints treat "." and ".." the same way
// (hasDotPart): such a path fits none of them.
func unsafeForPaths(path string) bool {
	for _, part := range strings.Split(path, "/") {
		if i := strings.IndexByte(part, ';'); i >= 0 {
			part = part[:i]
		}
		if part == "." || part == ".." {
			return true
		}
	}
	lower := strings.ToLower(path)
	return strings.Contains(path, `\`) || strings.Contains(lower, "%2e") || strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c")
}

// mergeSpecs returns base with the parts added: their rules off and
// their skipped variables. base is not changed.
func mergeSpecs(base engine.TuningSpec, parts ...engine.TuningSpec) engine.TuningSpec {
	out := engine.TuningSpec{ParanoiaLevel: base.ParanoiaLevel, Settings: base.Settings, Off: slices.Clone(base.Off), TryOut: slices.Clone(base.TryOut), Skips: map[int][]string{}}
	for id, s := range base.Skips {
		out.Skips[id] = append([]string(nil), s...)
	}
	for _, p := range parts {
		out.Off = append(out.Off, p.Off...)
		out.TryOut = append(out.TryOut, p.TryOut...)
		for id, s := range p.Skips {
			out.Skips[id] = append(out.Skips[id], s...)
		}
	}
	return out
}

// PathsMatcher returns a test of whether a decoded path fits one of an
// exception's paths, as TuningFor applies them: a path the application
// could resolve to another place fits none.
func PathsMatcher(paths []string) (func(path string) bool, error) {
	pe := pathException{}
	for _, s := range paths {
		p, err := parsePattern(s)
		if err != nil {
			return nil, fmt.Errorf("paths: %q: %v", s, err)
		}
		pe.patterns = append(pe.patterns, p)
	}
	return func(path string) bool { return !unsafeForPaths(path) && pe.fits(path) }, nil
}
