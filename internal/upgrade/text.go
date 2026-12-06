package upgrade

import (
	"fmt"
	"io"
	"strings"
)

// WriteText writes the report for a person, as ids-config upgrade prints
// it.
func (r *Report) WriteText(w io.Writer, policy string) {
	fmt.Fprintf(w, "Upgrade of %s from %s %s to %s. Nothing is changed.\n\n", policy, r.Name, r.From, r.To)
	if r.Loads {
		fmt.Fprintf(w, "The policy as it is loads with %s, with its applications.\n", r.To)
	} else {
		fmt.Fprintf(w, "The policy as it is would not load with %s:\n%s\n", r.To, indent(r.Error))
	}
	fmt.Fprintf(w, "\nFiles: %s added, %s removed.\n", list(r.FilesAdded), list(r.FilesRemoved))
	fmt.Fprintf(w, "Rules: %d new, %d gone, %d changed (the release in ver aside).\n", len(r.NewRules), len(r.GoneRules), len(r.ChangedRules))
	rules := func(title string, list []Rule) {
		if len(list) == 0 {
			return
		}
		fmt.Fprintf(w, "\n%s (%d):\n", title, len(list))
		for _, x := range list {
			level := ""
			if x.Level > 0 {
				level = fmt.Sprintf(", level %d", x.Level)
			}
			line := fmt.Sprintf("  %d  %s%s", x.ID, x.File, level)
			if x.Msg != "" {
				line += "  " + x.Msg
			}
			fmt.Fprintln(w, line)
		}
	}
	rules("New rules", r.NewRules)
	rules("Rules gone", r.GoneRules)
	rules("Rules changed", r.ChangedRules)
	if len(r.CannotRun) > 0 {
		fmt.Fprintf(w, "\nWhat the engine can't run in %s (%d):\n", r.To, len(r.CannotRun))
		for _, e := range r.CannotRun {
			fmt.Fprintln(w, indent(e))
		}
	}
	findings := func(title string, list []Finding) {
		if len(list) == 0 {
			return
		}
		fmt.Fprintf(w, "\n%s (%d):\n", title, len(list))
		for _, f := range list {
			fmt.Fprintf(w, "  %s, %s: %s\n", f.Where, f.What, f.Problem)
		}
	}
	findings("Exceptions to look at", r.Exceptions)
	findings("Settings no rule reads", r.Settings)
	if !r.Changes() {
		fmt.Fprintf(w, "\nNothing to look at besides the new rules.\n")
	}
}

func list(names []string) string {
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ", ")
}

func indent(text string) string {
	return "  " + strings.ReplaceAll(strings.TrimSpace(text), "\n", "\n  ")
}
