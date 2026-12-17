package result

import (
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/EfeSipahi/ids-system/internal/profile"
)

// WriteStartup prints the startup report as text, as ids-offline and
// ids-live print it. With brief set, the excluded rules and the
// applications' exceptions are counted but not listed, and hint says how to
// list them, such as "run without -requests".
func WriteStartup(w io.Writer, s Startup, brief bool, hint string) {
	level := ""
	if len(s.Applications) > 0 {
		level = " by default"
	}
	fmt.Fprintf(w, "Rules: %s, paranoia level %d%s, %d active, %d excluded\n", orNone(s.Ruleset), s.ParanoiaLevel, level, s.ActiveRules, len(s.ExcludedRules))
	if !brief {
		for _, ex := range s.ExcludedRules {
			fmt.Fprintf(w, "  excluded %d (%s:%d): %s\n", ex.ID, ex.File, ex.Line, ex.Reason)
		}
	} else if len(s.ExcludedRules) > 0 {
		fmt.Fprintf(w, "  (%s to list the excluded rules and the reasons)\n", hint)
	}
	if n := len(s.IgnoredTargetUpdates); n > 0 {
		fmt.Fprintf(w, "Target updates for %d rules that are not active were ignored\n", n)
	}
	if m := s.ML; m != nil {
		fmt.Fprintf(w, "ML layer: model %s (%s), threshold %.4f, mode %s%s, at most %d characters per request\n",
			m.Model, m.Engine, m.Threshold, m.Mode, map[bool]string{true: " by default", false: ""}[len(s.Applications) > 0], m.MaxChars)
		if m.Try != "" {
			fmt.Fprintf(w, "  trying model %s beside it, threshold %.4f; it never makes an alert\n", m.Try, m.TryThreshold)
		}
	}
	writeApplications(w, s, brief, hint)
}

// writeApplications prints the applications of the startup report. With
// brief set, the exceptions are counted but not listed; notes are always
// printed.
func writeApplications(w io.Writer, s Startup, brief bool, hint string) {
	if len(s.Applications) == 0 {
		return
	}
	other := "requests of other hosts get the rules only"
	if s.RequireProfile {
		other = "requests of other hosts get a no_profile finding (require_profile)"
	}
	fmt.Fprintf(w, "Applications: %d; %s\n", len(s.Applications), other)
	for _, a := range s.Applications {
		fmt.Fprintf(w, "  %s: hosts %s", a.Name, strings.Join(a.Hosts, ", "))
		if len(a.Paths) > 0 {
			fmt.Fprintf(w, ", paths %s", strings.Join(a.Paths, ", "))
		}
		fmt.Fprintf(w, "; profile %s, mode %s, paranoia level %d, %s\n", a.Profile, a.Mode, a.ParanoiaLevel, count(len(a.Exceptions), "exception"))
		if !brief {
			for _, ex := range a.Exceptions {
				fmt.Fprintf(w, "    %s: %s\n", ExceptionText(ex.Exception), ex.Reason)
			}
		}
		if a.ML != nil && s.ML == nil {
			fmt.Fprintf(w, "    ML: the profile's ml settings are unused: the policy has no ml section\n")
		}
		if m := a.ML; m != nil && s.ML != nil {
			mode, threshold := m.Mode, "the model's threshold"
			if mode == "" {
				mode = s.ML.Mode
			}
			if m.Threshold != nil {
				threshold = fmt.Sprintf("threshold %.4f", *m.Threshold)
			}
			fmt.Fprintf(w, "    ML: mode %s, %s, %s\n", mode, threshold, count(len(m.Exceptions), "exception"))
			if !brief {
				for _, ex := range m.Exceptions {
					fmt.Fprintf(w, "      %s: %s\n", MLExceptionText(ex), ex.Reason)
				}
			}
		}
		for _, n := range a.Notes {
			fmt.Fprintf(w, "    note: %s\n", n)
		}
	}
	if brief && slices.ContainsFunc(s.Applications, func(a AppStartup) bool { return len(a.Exceptions) > 0 }) {
		fmt.Fprintf(w, "  (%s to list the exceptions)\n", hint)
	}
}

// ExceptionText says what an exception changes, such as "rule 932350
// skips ARGS_NAMES:pwd", "group 933 off" or "tag attack-rce off on
// /upload/*".
func ExceptionText(ex profile.Exception) string {
	var s string
	switch {
	case ex.Setting != "":
		return fmt.Sprintf("setting %s = %q", ex.Setting, *ex.Value)
	case ex.Off:
		s = profile.Target(ex) + " off"
	case ex.TryOut:
		s = profile.Target(ex) + " tried out"
	default:
		s = fmt.Sprintf("%s skips %s", profile.Target(ex), strings.Join(ex.Skip, ", "))
	}
	if len(ex.Paths) > 0 {
		s += " on " + strings.Join(ex.Paths, ", ")
	}
	return s
}

// MLExceptionText says what an ML exception skips, such as "the model
// skips cookie mq on /shop/*".
func MLExceptionText(ex profile.MLException) string {
	s := "the model skips " + ex.Location
	if ex.Name != "" {
		s += " " + ex.Name
	}
	if len(ex.Paths) > 0 {
		s += " on " + strings.Join(ex.Paths, ", ")
	}
	return s
}

// count writes n with the word, as "1 exception" or "2 exceptions".
func count(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return strconv.Itoa(n) + " " + word + "s"
}

func orNone(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}
