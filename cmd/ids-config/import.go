package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/EfeSipahi/ids-system/internal/alerts"
	"github.com/EfeSipahi/ids-system/internal/config"
	"github.com/EfeSipahi/ids-system/internal/jsonedit"
)

// importOptions say what `ids-config import` takes and where it puts it:
// a setup of the repository's layout (a policy with its profiles and own
// rules, its records, the dashboard's state and settings) into an
// installed IDS (Z9 and choice 15 of docs/install/development-plan-install.md).
// install.sh runs it as root with the services stopped, then gives the
// files their owners and permissions.
type importOptions struct {
	config    string // the machine file or policy to take
	records   string // its records folder; "" takes the machine file's
	dashboard string // the dashboard.json to take settings and state from; "" for none

	etc       string // where the settings go, /etc/ids
	ruleSets  string // the installed rule sets
	recordsTo string // the installed records folder
	stateTo   string // the installed dashboard state
	crsTests  string // the installed CRS tests, for the dashboard's test_requests_dir

	now time.Time
}

// machineName is the machine file the installed units name.
const machineName = "ids.machine.json"

func importCommand(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("import", flag.ContinueOnError)
	flags.SetOutput(stderr)
	o := importOptions{now: time.Now()}
	flags.StringVar(&o.records, "records", "", "the records `folder` to take; left out, the machine file's")
	flags.StringVar(&o.dashboard, "dashboard-config", "", "the dashboard's settings `file`, whose state and settings are taken too")
	flags.StringVar(&o.etc, "etc", "/etc/ids", "the installed settings `folder`")
	flags.StringVar(&o.ruleSets, "rule-sets", "/usr/local/share/ids/rule-sets", "the installed rule sets `folder`")
	flags.StringVar(&o.recordsTo, "records-to", "/var/lib/ids/records", "the installed records `folder`")
	flags.StringVar(&o.stateTo, "state-to", "/var/lib/ids/dashboard", "the installed dashboard state `folder`")
	flags.StringVar(&o.crsTests, "crs-tests", "/usr/local/share/ids/crs-tests", "the installed CRS tests `folder`")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if flags.NArg() != 1 {
		fmt.Fprintln(stderr, "Usage: ids-config import [-records DIR] [-dashboard-config FILE] MACHINE-FILE|POLICY")
		return 2
	}
	o.config = flags.Arg(0)
	if err := importSetup(o, stdout); err != nil {
		fmt.Fprintln(stderr, "ids-config import:", err)
		return 1
	}
	return 0
}

// importSetup checks everything first, and changes nothing when a check
// fails; then it copies.
func importSetup(o importOptions, out io.Writer) error {
	for _, p := range []*string{&o.config, &o.records, &o.dashboard, &o.etc, &o.ruleSets, &o.recordsTo, &o.stateTo, &o.crsTests} {
		if *p != "" {
			abs, err := filepath.Abs(*p)
			if err != nil {
				return err
			}
			*p = abs
		}
	}
	stamp := ".before-import-" + o.now.UTC().Format("20060102T150405Z")

	// The configuration as it is, read with the installed rule sets.
	raw, err := os.ReadFile(o.config)
	if err != nil {
		return err
	}
	var m config.Machine
	oldMachine := ""
	if config.IsMachine(raw) {
		if err := json.Unmarshal(raw, &m); err != nil {
			return fmt.Errorf("%s: %w", o.config, err)
		}
		oldMachine = o.config
		if !filepath.IsAbs(m.Policy) {
			m.Policy = filepath.Join(filepath.Dir(o.config), m.Policy)
		}
		if m.Records != nil && m.Records.Dir != "" && !filepath.IsAbs(m.Records.Dir) {
			m.Records.Dir = filepath.Join(filepath.Dir(o.config), m.Records.Dir)
		}
	} else {
		m = config.Machine{Format: 1, Policy: o.config}
	}
	policyPath := m.Policy
	// The files the policy names, by the paths it gives them.
	policyRaw, err := os.ReadFile(policyPath)
	if err != nil {
		return err
	}
	var named struct {
		RuleSet struct {
			Setup []string `json:"setup"`
		} `json:"rule_set"`
		OwnRules     string `json:"own_rules"`
		Applications []struct {
			Profile string `json:"profile"`
		} `json:"applications"`
	}
	if err := json.Unmarshal(policyRaw, &named); err != nil {
		return fmt.Errorf("%s: %w", policyPath, err)
	}
	refs := slices.Clone(named.RuleSet.Setup)
	if named.OwnRules != "" {
		refs = append(refs, named.OwnRules)
	}
	for _, a := range named.Applications {
		refs = append(refs, a.Profile)
	}
	policyDir := filepath.Dir(policyPath)
	root := filepath.Dir(policyDir)
	// dest is where a file of the old layout goes: the policy's folder
	// becomes configs/, every other folder beside it keeps its name, so
	// that the policy's paths stay as they are (choice 2).
	dest := func(path string) (string, bool) {
		rel, err := filepath.Rel(root, path)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return "", false
		}
		first, rest, _ := strings.Cut(rel, string(filepath.Separator))
		if first == filepath.Base(policyDir) {
			return filepath.Join(o.etc, "configs", rest), true
		}
		return filepath.Join(o.etc, rel), true
	}
	type copyItem struct{ from, to string }
	var files []copyItem
	for _, ref := range refs {
		if filepath.IsAbs(ref) {
			return fmt.Errorf("the policy names %s by an absolute path; make it relative to the policy first", ref)
		}
		from := filepath.Join(policyDir, ref)
		to, ok := dest(from)
		if !ok {
			return fmt.Errorf("the policy names %s, outside %s; only files beside the policy's folder can move with it", from, root)
		}
		files = append(files, copyItem{from, to})
	}
	policyTo, _ := dest(policyPath)
	files = append([]copyItem{{policyPath, policyTo}}, files...)
	machineTo := filepath.Join(o.etc, "configs", machineName)
	for _, f := range files {
		switch {
		case f.to == machineTo || f.to == filepath.Join(o.etc, "dashboard.json"):
			return fmt.Errorf("%s would replace the installed %s", f.from, f.to)
		case exists(f.to):
			return fmt.Errorf("%s is there already: an import never merges; remove it first or keep the one there", f.to)
		}
		if _, err := os.Stat(f.from); err != nil {
			return err
		}
	}

	read := config.Machine{Format: 1, Policy: policyPath, RuleSets: o.ruleSets, Records: m.Records}
	readRaw, _ := json.Marshal(read)
	old, err := config.Parse(filepath.Join(filepath.Dir(policyPath), "import.machine.json"), readRaw, os.ReadFile)
	if err != nil {
		return fmt.Errorf("%s does not load with the installed rule sets: %w", o.config, err)
	}
	if old.RuleSet == nil {
		return fmt.Errorf("%s is of format 0; convert it first: ids-config convert %s", policyPath, policyPath)
	}
	oldPrint, err := old.Fingerprint(old.Level())
	if err != nil {
		return err
	}

	// The records and the dashboard.
	records := o.records
	if records == "" && m.Records != nil {
		records = m.Records.Dir
	}
	if records != "" {
		if info, err := os.Stat(records); err != nil || !info.IsDir() {
			return fmt.Errorf("records folder %s: not a folder", records)
		}
	}
	var dash *jsonedit.Value
	var stateFrom string
	if o.dashboard != "" {
		dashRaw, err := os.ReadFile(o.dashboard)
		if err != nil {
			return err
		}
		if dash, err = jsonedit.Parse(dashRaw); err != nil {
			return fmt.Errorf("%s: %w", o.dashboard, err)
		}
		stateFrom = dashPath(dash, "state_dir", o.dashboard)
		if stateFrom == "" {
			return fmt.Errorf("%s has no state_dir", o.dashboard)
		}
		for _, key := range []string{"tls_cert", "tls_key"} {
			if p := dashPath(dash, key, o.dashboard); p != "" && !within(stateFrom, p) {
				return fmt.Errorf("%s: %s is %s, outside the state folder; the installed dashboard can't read it, so give it its own certificate first", o.dashboard, key, p)
			}
		}
	}
	starter := config.Machine{Format: 1, RuleSets: o.ruleSets}
	if data, err := os.ReadFile(machineTo); err == nil {
		if err := json.Unmarshal(data, &starter); err != nil {
			return fmt.Errorf("%s: %w", machineTo, err)
		}
	}

	// Now the changes. The policy and its files, unchanged.
	fmt.Fprintf(out, "Importing %s.\n", o.config)
	for _, f := range files {
		if err := copyFile(f.from, f.to, 0o640); err != nil {
			return err
		}
		fmt.Fprintf(out, "  %s -> %s\n", f.from, f.to)
	}

	// The machine file: this machine's places, the old records settings.
	rel, err := filepath.Rel(filepath.Dir(machineTo), policyTo)
	if err != nil {
		return err
	}
	machine := config.Machine{Format: 1, Policy: rel, RuleSets: starter.RuleSets, Records: starter.Records, Live: starter.Live, RegexpEngine: starter.RegexpEngine}
	if m.RegexpEngine != "" {
		// What runs the expressions goes with the imported setup.
		machine.RegexpEngine = m.RegexpEngine
	}
	if machine.RuleSets == "" {
		machine.RuleSets = o.ruleSets
	}
	if m.Records != nil {
		kept := *m.Records
		kept.Dir = o.recordsTo
		machine.Records = &kept
	}
	if machine.Records != nil {
		machine.Records.Dir = o.recordsTo
	}
	// Where alerts go comes with the setup, if it has it; its secrets never
	// do (docs/alerts/development-plan-alerts-out.md, section 12).
	machine.Alerts = starter.Alerts
	var alertNotes []string
	if m.Alerts != nil {
		a := *m.Alerts
		a.Secrets = "" // this machine's secrets file
		a.Destinations = slices.Clone(a.Destinations)
		for i := range a.Destinations {
			d := &a.Destinations[i]
			for _, p := range []*string{&d.CAFile, &d.CertFile} {
				if *p == "" {
					continue
				}
				if !filepath.IsAbs(*p) {
					*p = filepath.Join(filepath.Dir(o.config), *p)
				}
				alertNotes = append(alertNotes, fmt.Sprintf("alerts: destination %s names %s, which must be on this machine", d.Name, *p))
			}
			if d.Kind == alerts.KindWebhook || d.CertFile != "" {
				alertNotes = append(alertNotes, fmt.Sprintf("alerts: destination %s waits for its secrets, which never come with a setup: set them on the dashboard, or in %s", d.Name, alerts.DefaultSecrets))
			}
		}
		machine.Alerts = &a
	}
	machineRaw, err := json.MarshalIndent(machine, "", "  ")
	if err != nil {
		return err
	}
	if err := aside(machineTo, stamp); err != nil {
		return err
	}
	if err := os.WriteFile(machineTo, append(machineRaw, '\n'), 0o640); err != nil {
		return err
	}
	fmt.Fprintf(out, "  %s: the policy %s, records in %s\n", machineTo, rel, o.recordsTo)
	for _, note := range alertNotes {
		fmt.Fprintf(out, "  %s\n", note)
	}

	if records != "" {
		if err := asideFolder(o.recordsTo, stamp, out); err != nil {
			return err
		}
		n, err := copyTree(records, o.recordsTo)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "  %s -> %s (%d files)\n", records, o.recordsTo, n)
	}

	if dash != nil {
		if err := asideFolder(o.stateTo, stamp, out); err != nil {
			return err
		}
		n, err := copyTree(stateFrom, o.stateTo)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "  %s -> %s (%d files)\n", stateFrom, o.stateTo, n)
		mapped, kept, err := moveVersions(o.stateTo, func(p string) (string, bool) {
			if p == oldMachine {
				return "", false
			}
			return dest(p)
		})
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "  The undo history: %d file paths moved to %s", mapped, o.etc)
		if kept > 0 {
			fmt.Fprintf(out, "; %d left as they were (outside the policy's layout, or the old machine file), which can't be undone", kept)
		}
		fmt.Fprintln(out)

		for _, key := range []string{"tls_cert", "tls_key"} {
			if p := dashPath(dash, key, o.dashboard); p != "" {
				r, _ := filepath.Rel(stateFrom, p)
				dash.Set(key, jsonedit.Must(filepath.Join(o.stateTo, r)))
			}
		}
		dash.Set("records_dir", jsonedit.Must(o.recordsTo))
		dash.Set("state_dir", jsonedit.Must(o.stateTo))
		dash.Set("ids_config", jsonedit.Must(machineTo))
		dash.Set("test_configs", jsonedit.Must([]string{machineTo}))
		dash.Set("test_requests_dir", jsonedit.Must(o.crsTests))
		to := filepath.Join(o.etc, "dashboard.json")
		if err := aside(to, stamp); err != nil {
			return err
		}
		if err := os.WriteFile(to, dash.Marshal(), 0o600); err != nil {
			return err
		}
		listen := "127.0.0.1:8443"
		if v := dash.Get("listen"); v != nil {
			var s string
			if v.Decode(&s) == nil && s != "" {
				listen = s
			}
		}
		fmt.Fprintf(out, "  %s: the settings of %s, with the installed folders; it listens on %s, as before\n", to, o.dashboard, listen)
	}

	// The same configuration, read where it is now.
	now, err := config.Load(machineTo)
	if err != nil {
		return fmt.Errorf("the imported configuration does not load: %w", err)
	}
	nowPrint, err := now.Fingerprint(now.Level())
	if err != nil {
		return err
	}
	if nowPrint == oldPrint {
		fmt.Fprintf(out, "The fingerprint is kept: %s.\n", nowPrint)
	} else {
		fmt.Fprintf(out, "The fingerprint changed: %s, before %s.\n", nowPrint, oldPrint)
	}
	return nil
}

// dashPath is the path of key in a dashboard.json at file, absolute, or "".
func dashPath(v *jsonedit.Value, key, file string) string {
	x := v.Get(key)
	if x == nil {
		return ""
	}
	var s string
	if x.Decode(&s) != nil || s == "" {
		return ""
	}
	if !filepath.IsAbs(s) {
		s = filepath.Join(filepath.Dir(file), s)
	}
	return s
}

func within(dir, path string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// aside renames path to path+stamp, when it exists.
func aside(path, stamp string) error {
	if !exists(path) {
		return nil
	}
	return os.Rename(path, path+stamp)
}

// asideFolder moves what a new install wrote in dir, such as the first
// records or the first admin, to dir+stamp, and makes dir again empty:
// nothing is merged, and nothing is lost.
func asideFolder(dir, stamp string, out io.Writer) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return os.MkdirAll(dir, 0o700)
	}
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		return nil
	}
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if err := os.Rename(dir, dir+stamp); err != nil {
		return err
	}
	fmt.Fprintf(out, "  What was in %s is kept in %s\n", dir, dir+stamp)
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, info.Mode()&(fs.ModePerm|fs.ModeSetgid))
}

func copyFile(from, to string, mode os.FileMode) error {
	data, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o750); err != nil {
		return err
	}
	return os.WriteFile(to, data, mode)
}

// copyTree copies the files and folders under from into to, keeping each
// file's permission and time; it returns how many files it copied.
func copyTree(from, to string) (int, error) {
	n := 0
	err := filepath.WalkDir(from, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(from, path)
		if err != nil {
			return err
		}
		target := filepath.Join(to, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case d.IsDir():
			if rel == "." {
				return nil
			}
			return os.Mkdir(target, info.Mode().Perm())
		case info.Mode().IsRegular():
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if err := os.WriteFile(target, data, info.Mode().Perm()); err != nil {
				return err
			}
			n++
			return os.Chtimes(target, info.ModTime(), info.ModTime())
		}
		return nil // a socket or a link is not taken
	})
	return n, err
}

// moveVersions rewrites the file paths of the dashboard's versions in
// state with to, so that undo writes the files where they are now. It
// returns how many paths moved and how many stayed.
func moveVersions(state string, to func(string) (string, bool)) (int, int, error) {
	metas, err := filepath.Glob(filepath.Join(state, "versions", "*", "meta.json"))
	if err != nil {
		return 0, 0, err
	}
	mapped, kept := 0, 0
	for _, meta := range metas {
		data, err := os.ReadFile(meta)
		if err != nil {
			return mapped, kept, err
		}
		v, err := jsonedit.Parse(data)
		if err != nil {
			return mapped, kept, fmt.Errorf("%s: %w", meta, err)
		}
		changed := false
		if files := v.Get("files"); files != nil {
			for _, f := range files.Items {
				p := f.Get("path")
				if p == nil {
					continue
				}
				var path string
				if p.Decode(&path) != nil {
					continue
				}
				if moved, ok := to(path); ok {
					f.Set("path", jsonedit.Must(moved))
					mapped++
					changed = true
				} else {
					kept++
				}
			}
		}
		if changed {
			info, err := os.Stat(meta)
			if err != nil {
				return mapped, kept, err
			}
			if err := os.WriteFile(meta, v.Marshal(), info.Mode().Perm()); err != nil {
				return mapped, kept, err
			}
		}
	}
	return mapped, kept, nil
}
