package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/EfeSipahi/ids-system/internal/config"
)

// importLayout makes a setup of the repository's layout (configs/,
// profiles/, own-rules/, records/, a dashboard's state with a version) and
// an installed layout with its starter files and a first install's
// records and state, as install.sh leaves them. It returns the old root
// and the import's options.
func importLayout(t *testing.T) (string, importOptions) {
	t.Helper()
	repo, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(t.TempDir(), "old")
	write := func(path, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	copyIn := func(from, to string) {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(repo, from))
		if err != nil {
			t.Fatal(err)
		}
		write(to, string(data))
	}
	write(filepath.Join(old, "configs", "shop.json"), `{
  "format": 1,
  "rule_set": {"name": "owasp-crs", "version": "4.30.0"},
  "own_rules": "../own-rules/shop.conf",
  "applications": [{"name": "csic-shop", "hosts": ["localhost:8080"], "profile": "../profiles/shop.json"}]
}
`)
	write(filepath.Join(old, "configs", "shop.machine.json"), `{"format": 1, "policy": "shop.json", "rule_sets": "`+repo+`",
  "records": {"dir": "../records", "max_file_mb": 3, "keep_files": 7, "full_requests": false, "secret_names": ["pin"], "max_age_days": 30},
  "alerts": {"hostname": "ids-old", "secrets": "../dev-secrets.json", "destinations": [
    {"name": "siem", "kind": "syslog", "address": "siem.example.org:6514", "ca_file": "siem-ca.pem"},
    {"name": "chat", "kind": "webhook", "shown_as": "https://chat.example.org/…", "body": "chat"}]}}
`)
	copyIn("profiles/csic-shop.json", filepath.Join(old, "profiles", "shop.json"))
	copyIn("testdata/own-rules/own-rules.conf", filepath.Join(old, "own-rules", "shop.conf"))
	write(filepath.Join(old, "records", "records.jsonl"), `{"type":"start","run":"old"}`+"\n")
	write(filepath.Join(old, "records", "hash.key"), strings.Repeat("ab", 32)+"\n")
	state := filepath.Join(old, "dashboard-state")
	write(filepath.Join(state, "users.json"), `{"users":[]}`)
	write(filepath.Join(state, "versions", "v1", "meta.json"), `{
  "id": "v1",
  "files": [
    {"path": "`+filepath.Join(old, "configs", "shop.json")+`", "before_sha256": "x"},
    {"path": "`+filepath.Join(old, "profiles", "shop.json")+`", "before_sha256": "y"},
    {"path": "`+filepath.Join(old, "configs", "shop.machine.json")+`", "before_sha256": "z"},
    {"path": "/elsewhere/other.json", "before_sha256": "w"}
  ]
}
`)
	write(filepath.Join(old, "dashboard.json"), `{
  "listen": "0.0.0.0:9443",
  "records_dir": "records",
  "state_dir": "dashboard-state",
  "cert_names": ["ids.example"],
  "ids_config": "configs/shop.machine.json"
}
`)

	inst := filepath.Join(t.TempDir(), "installed")
	o := importOptions{
		config:    filepath.Join(old, "configs", "shop.machine.json"),
		dashboard: filepath.Join(old, "dashboard.json"),
		etc:       filepath.Join(inst, "etc"),
		ruleSets:  repo,
		recordsTo: filepath.Join(inst, "records"),
		stateTo:   filepath.Join(inst, "state"),
		crsTests:  filepath.Join(inst, "crs-tests"),
		now:       time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC),
	}
	starter, err := os.ReadFile("../../install/etc/ids/configs/ids.machine.json")
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(o.etc, "configs", machineName), strings.NewReplacer(`"/usr/local/share/ids/rule-sets"`, `"`+repo+`"`, `"/var/lib/ids/records"`, `"`+o.recordsTo+`"`).Replace(string(starter)))
	copyIn("install/etc/ids/configs/ids.json", filepath.Join(o.etc, "configs", "ids.json"))
	copyIn("install/etc/ids/dashboard.json", filepath.Join(o.etc, "dashboard.json"))
	write(filepath.Join(o.recordsTo, "records.jsonl"), `{"type":"start","run":"first"}`+"\n")
	write(filepath.Join(o.stateTo, "users.json"), `{"users":["first admin"]}`)
	return old, o
}

func TestImport(t *testing.T) {
	old, o := importLayout(t)
	var out bytes.Buffer
	if err := importSetup(o, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	text := out.String()
	read := func(path string) string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}

	// The policy and its files, unchanged, so the fingerprint is kept.
	for from, to := range map[string]string{
		"configs/shop.json":   "configs/shop.json",
		"profiles/shop.json":  "profiles/shop.json",
		"own-rules/shop.conf": "own-rules/shop.conf",
	} {
		if read(filepath.Join(old, from)) != read(filepath.Join(o.etc, to)) {
			t.Errorf("%s was not copied unchanged to %s", from, to)
		}
	}
	if !strings.Contains(text, "The fingerprint is kept: sha256:") {
		t.Errorf("fingerprint:\n%s", text)
	}

	// The machine file: the installed places, the old records settings.
	var m config.Machine
	if err := json.Unmarshal([]byte(read(filepath.Join(o.etc, "configs", machineName))), &m); err != nil {
		t.Fatal(err)
	}
	if m.Policy != "shop.json" || m.RuleSets != o.ruleSets || m.Records == nil || m.Records.Dir != o.recordsTo ||
		m.Records.MaxFileMB != 3 || m.Records.KeepFiles != 7 || m.Records.MaxAgeDays != 30 || len(m.Records.SecretNames) != 1 ||
		m.Live == nil || m.Live.Socket != "/run/ids-live/copies.sock" {
		t.Errorf("machine file %+v, records %+v", m, m.Records)
	}
	if a := m.Alerts; a == nil || a.Hostname != "ids-old" || a.Secrets != "" || len(a.Destinations) != 2 || a.Destinations[0].CAFile != filepath.Join(old, "configs", "siem-ca.pem") {
		t.Errorf("alerts %+v", m.Alerts)
	}
	for _, want := range []string{
		"alerts: destination siem names " + filepath.Join(old, "configs", "siem-ca.pem") + ", which must be on this machine",
		"alerts: destination chat waits for its secrets, which never come with a setup: set them on the dashboard, or in /etc/ids/alerts-secrets.json",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "destination siem waits") {
		t.Errorf("siem needs no secret:\n%s", text)
	}
	if _, err := os.Stat(filepath.Join(o.etc, "configs", machineName+".before-import-20261207T120000Z")); err != nil {
		t.Errorf("the starter machine file was not kept aside: %v", err)
	}

	// Records and state: the old ones in place, the first install's aside.
	if !strings.Contains(read(filepath.Join(o.recordsTo, "records.jsonl")), `"old"`) || read(filepath.Join(o.recordsTo, "hash.key")) == "" {
		t.Error("records not copied")
	}
	if !strings.Contains(read(filepath.Join(o.recordsTo+".before-import-20261207T120000Z", "records.jsonl")), `"first"`) {
		t.Error("the first install's records were not kept aside")
	}
	if !strings.Contains(read(filepath.Join(o.stateTo+".before-import-20261207T120000Z", "users.json")), "first admin") ||
		strings.Contains(read(filepath.Join(o.stateTo, "users.json")), "first admin") {
		t.Error("state: the old users should be in place and the first admin aside")
	}

	// The undo history names the files where they are now; the old
	// machine file and a file outside the layout stay.
	meta := read(filepath.Join(o.stateTo, "versions", "v1", "meta.json"))
	for _, want := range []string{
		filepath.Join(o.etc, "configs", "shop.json"),
		filepath.Join(o.etc, "profiles", "shop.json"),
		filepath.Join(old, "configs", "shop.machine.json"),
		"/elsewhere/other.json",
	} {
		if !strings.Contains(meta, `"`+want+`"`) {
			t.Errorf("meta.json lacks %s:\n%s", want, meta)
		}
	}
	if !strings.Contains(text, "2 file paths moved") || !strings.Contains(text, "2 left as they were") {
		t.Errorf("undo history:\n%s", text)
	}

	// The dashboard's settings: its own kept, the installed folders.
	var d map[string]any
	if err := json.Unmarshal([]byte(read(filepath.Join(o.etc, "dashboard.json"))), &d); err != nil {
		t.Fatal(err)
	}
	machine := filepath.Join(o.etc, "configs", machineName)
	if d["listen"] != "0.0.0.0:9443" || d["records_dir"] != o.recordsTo || d["state_dir"] != o.stateTo || d["ids_config"] != machine ||
		d["test_requests_dir"] != o.crsTests || len(d["cert_names"].([]any)) != 1 || len(d["test_configs"].([]any)) != 1 {
		t.Errorf("dashboard.json %v", d)
	}
	if !strings.Contains(text, "it listens on 0.0.0.0:9443, as before") {
		t.Errorf("listen:\n%s", text)
	}

	// A second import changes nothing: it never merges.
	var again bytes.Buffer
	if err := importSetup(o, &again); err == nil || !strings.Contains(err.Error(), "is there already") {
		t.Errorf("a second import: %v", err)
	}
}

func TestImportRefuses(t *testing.T) {
	for name, tt := range map[string]struct {
		policy string
		want   string
	}{
		"an absolute path": {`{"format": 1, "rule_set": {"name": "owasp-crs", "version": "4.30.0"}, "own_rules": "/tmp/x.conf"}`, "absolute path"},
		"outside":          {`{"format": 1, "rule_set": {"name": "owasp-crs", "version": "4.30.0"}, "own_rules": "../../x.conf"}`, "outside"},
		"format 0":         {`{"files": []}`, "format 0"},
	} {
		t.Run(name, func(t *testing.T) {
			old, o := importLayout(t)
			os.WriteFile(filepath.Join(old, "..", "x.conf"), []byte("# nothing\n"), 0o600)
			os.WriteFile(filepath.Join(old, "configs", "shop.json"), []byte(tt.policy), 0o600)
			var out bytes.Buffer
			err := importSetup(o, &out)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("%v", err)
			}
			if _, err := os.Stat(filepath.Join(o.etc, "configs", "shop.json")); err == nil {
				t.Error("a refused import copied the policy")
			}
			if !strings.Contains(string(mustRead(t, filepath.Join(o.recordsTo, "records.jsonl"))), `"first"`) {
				t.Error("a refused import changed the records")
			}
		})
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
