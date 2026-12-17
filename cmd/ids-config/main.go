// Command ids-config checks and converts the IDS's configuration files
// (docs/engine/development-plan-config-format.md, choice 12).
//
//	ids-config check FILE           load a policy or machine file, its rules and profiles, and say what it holds
//	ids-config convert [-print] FILE  write a file of format 0 as format 1: the policy in its place, and the machine file beside it
//	ids-config upgrade [-to VERSION] FILE  say what another version of the policy's rule set would change; without -to, list the versions here
//	ids-config import FILE          copy a setup of the repository's layout into an installed IDS (install.sh import)
//	ids-config version              print the version and the revision it was built from
//
// convert keeps the old file as FILE.format0 and takes the lock the
// dashboard takes while it writes the configuration. With -print it writes
// nothing and prints the new files.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/EfeSipahi/ids-system/internal/alerts"
	"github.com/EfeSipahi/ids-system/internal/config"
	"github.com/EfeSipahi/ids-system/internal/engine"
	"github.com/EfeSipahi/ids-system/internal/profile"
	"github.com/EfeSipahi/ids-system/internal/version"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

const usage = `Usage:
  ids-config check FILE
  ids-config convert [-print] FILE
  ids-config upgrade [-to VERSION] FILE
  ids-config import [-records DIR] [-dashboard-config FILE] FILE
  ids-config version
`

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "check":
		return check(args[1:], stdout, stderr)
	case "convert":
		return convert(args[1:], stdout, stderr)
	case "upgrade":
		return upgradeReport(args[1:], stdout, stderr)
	case "import":
		return importCommand(args[1:], stdout, stderr)
	case "version", "-version", "--version":
		fmt.Fprintln(stdout, "ids-config", version.String())
		return 0
	case "-h", "-help", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	}
	fmt.Fprintf(stderr, "ids-config: unknown command %q\n%s", args[0], usage)
	return 2
}

func oneFile(name string, args []string, stderr io.Writer, flags *flag.FlagSet) (string, bool) {
	flags.SetOutput(stderr)
	if err := flags.Parse(args); err != nil {
		return "", false
	}
	if flags.NArg() != 1 {
		fmt.Fprintf(stderr, "ids-config %s: give one file\n%s", name, usage)
		return "", false
	}
	return flags.Arg(0), true
}

// check loads a configuration as ids-live would and prints what it holds.
func check(args []string, stdout, stderr io.Writer) int {
	path, ok := oneFile("check", args, stderr, flag.NewFlagSet("check", flag.ContinueOnError))
	if !ok {
		return 2
	}
	cfg, err := config.Load(path)
	if err != nil {
		fmt.Fprintf(stderr, "ids-config check: %v\n", err)
		return 1
	}
	rules, err := engine.Load(cfg.Config)
	if err != nil {
		fmt.Fprintf(stderr, "ids-config check: the rules cannot be loaded:\n%v\n", err)
		return 1
	}
	apps, err := profile.NewSet(rules, cfg.Applications, cfg.RequireProfile)
	if err != nil {
		fmt.Fprintf(stderr, "ids-config check: the applications cannot be prepared:\n%v\n", err)
		return 1
	}
	layer, err := cfg.OpenML()
	if err != nil {
		fmt.Fprintf(stderr, "ids-config check: the ML layer cannot be opened:\n%v\n", err)
		return 1
	}
	fp, err := cfg.Fingerprint(cfg.Level())
	if err != nil {
		fmt.Fprintf(stderr, "ids-config check: %v\n", err)
		return 1
	}

	w := func(label, format string, a ...any) {
		fmt.Fprintf(stdout, "%-24s %s\n", label+":", fmt.Sprintf(format, a...))
	}
	if cfg.MachinePath != "" {
		w("Machine file", "%s (format 1)", cfg.MachinePath)
	}
	w("Policy", "%s (format %d)", cfg.Path, cfg.Format)
	if cfg.RuleSet != nil {
		w("Rule set", "%s %s, %s", cfg.RuleSet.Name, cfg.RuleSet.Version, cfg.RuleSetDir)
	} else {
		w("Rule set", "%s, from %d files", rules.Signature(), len(cfg.Files))
	}
	active, out := 0, 0
	for _, st := range rules.Statuses() {
		if st.Active {
			active++
		} else {
			out++
		}
	}
	w("Rules", "%d run at level %d, %d left out", active, rules.ParanoiaLevel(), out)
	if cfg.Format >= 1 {
		w("Exceptions", "%d for every request", len(cfg.Exceptions))
		left := map[string]int{}
		for _, st := range rules.Statuses() {
			if st.By != "" {
				left[st.By]++
			}
		}
		for _, ex := range cfg.ExcludeScopes {
			what := profile.Target(profile.Exception{Group: ex.File, Tag: ex.Tag})
			w("Off", "%s, %d rules", what, left[what])
		}
		tried := 0
		for _, st := range rules.Statuses() {
			if st.TryOut {
				tried++
			}
		}
		if tried > 0 {
			w("Tried out", "%d rules: their findings are recorded but not counted", tried)
		}
	} else {
		w("Excluded", "%d rules", len(cfg.Exclude))
	}
	if cfg.OwnRules != "" {
		w("Own rules", "%s", cfg.OwnRules)
	}
	var names []string
	for _, app := range apps.Apps() {
		names = append(names, app.Name)
	}
	if len(names) == 0 {
		names = []string{"none"}
	}
	w("Applications", "%s", strings.Join(names, ", "))
	if layer == nil {
		w("ML layer", "none")
	} else {
		m := layer.Main.Manifest
		w("ML model", "%s (%s), threshold %v, %s", layer.Main.ID(), m.Engine, m.Threshold, layer.Main.Dir)
		w("ML mode", "%s for requests of no application and applications that give none; at most %d characters per request", layer.Mode, layer.MaxChars)
		if t := layer.Try; t != nil {
			w("ML try model", "%s (%s), threshold %v, %s", t.ID(), t.Manifest.Engine, t.Manifest.Threshold, t.Dir)
		}
		for _, app := range apps.Apps() {
			if m := app.Profile.ML; m != nil {
				mode := m.Mode
				if mode == "" {
					mode = layer.Mode
				}
				threshold := "the model's"
				if m.Threshold != nil {
					threshold = fmt.Sprint(*m.Threshold)
				}
				w("ML of "+app.Name, "mode %s, threshold %s, %d exceptions", mode, threshold, len(m.Exceptions))
			}
		}
	}
	if cfg.Records != nil {
		w("Records", "%s", cfg.Records.Dir)
	} else {
		w("Records", "none")
	}
	if cfg.Live != nil {
		w("Live socket", "%s", cfg.Live.Socket)
	}
	w("Regular expressions", "%s", rules.RegexpEngine())
	if a := cfg.Alerts; a != nil {
		w("Alerts secrets", "%s (not checked here; ids-alerts -check reads them)", a.SecretsPath())
		if len(a.Destinations) == 0 {
			w("Alerts sent to", "none")
		}
		for _, d := range a.Destinations {
			w("Alerts sent to", "%s", alerts.Describe(d))
		}
	}
	w("Fingerprint", "%s", fp)
	for _, note := range rules.Notes() {
		fmt.Fprintf(stdout, "Note: %s\n", note)
	}
	for _, app := range apps.Apps() {
		for _, note := range app.Notes {
			fmt.Fprintf(stdout, "Note: %s: %s\n", app.Name, note)
		}
	}
	return 0
}

// convert writes a format 0 file as format 1.
func convert(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("convert", flag.ContinueOnError)
	printOnly := flags.Bool("print", false, "print the new files instead of writing them")
	path, ok := oneFile("convert", args, stderr, flags)
	if !ok {
		return 2
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(stderr, "ids-config convert: %v\n", err)
		return 1
	}
	c, err := config.Convert(path, raw)
	if err != nil {
		fmt.Fprintf(stderr, "ids-config convert: %v\n", err)
		return 1
	}
	if *printOnly {
		fmt.Fprintf(stdout, "%s:\n%s", path, c.Policy)
		if c.Machine != nil {
			fmt.Fprintf(stdout, "\n%s:\n%s", c.MachinePath, c.Machine)
		}
		return 0
	}
	if err := write(path, raw, c); err != nil {
		fmt.Fprintf(stderr, "ids-config convert: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "%s is now a policy of format 1; the old file is kept as %s.\n", path, path+".format0")
	for _, m := range c.Moves {
		fmt.Fprintf(stdout, "  %s\n", m)
	}
	start := path
	if c.Machine != nil {
		start = c.MachinePath
	}
	fmt.Fprintf(stdout, "It loads the same rules and settings; its fingerprint changes, since the file does.\nStart ids-live and ids-offline with -config %s, and name it as the dashboard's ids_config.\n", start)
	return 0
}

// write keeps the old file, then writes the policy and the machine file,
// holding the dashboard's lock on the configuration.
func write(path string, old []byte, c *config.Conversion) error {
	backup := path + ".format0"
	for _, p := range []string{backup, c.MachinePath} {
		if p == "" {
			continue
		}
		if _, err := os.Stat(p); err == nil {
			return fmt.Errorf("%s is already there; move it away first, so nothing is overwritten", p)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	lock, err := lockFile(filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".lock"))
	if err != nil {
		return fmt.Errorf("the dashboard's lock on %s: %w", path, err)
	}
	defer unlockFile(lock)
	now, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if string(now) != string(old) {
		return fmt.Errorf("%s changed while it was converted; run the command again", path)
	}
	if err := writeFileAtomic(backup, old, info.Mode().Perm()); err != nil {
		return err
	}
	if c.Machine != nil {
		if err := writeFileAtomic(c.MachinePath, c.Machine, info.Mode().Perm()); err != nil {
			return err
		}
	}
	return writeFileAtomic(path, c.Policy, info.Mode().Perm())
}

// writeFileAtomic writes data to a new file beside path and renames it
// into place, so a reader never sees half a file.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".new-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(name, mode)
	}
	if err == nil {
		err = os.Rename(name, path)
	}
	if err != nil {
		os.Remove(name)
	}
	return err
}
