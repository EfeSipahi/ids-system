# IDS — Current Working Context

Last updated: 17 December 2026  
Product directory: this repository (`/home/esip/Documents/ids-system` on the first development machine)  
Main architecture reference: [docs/ids-system-plan-phaze1.md](docs/ids-system-plan-phaze1.md)

## 1. What is the project?

A general-purpose, open-source HTTP intrusion detection system (IDS), customizable through application profiles. Phase 1 started with SQLi, request-borne XSS, and path traversal; since 12 October 2026 the rule part is being extended to all request rules of CRS (decision K6). It produces alerts and does not block requests.

Planned product: a Go core, our own SecLang rule engine running CRS 4.30.0 at a configurable paranoia level, an ML layer, manually defined application profiles, and a decision mechanism that combines them. HTTPS traffic arrives as request copies from an existing reverse proxy. **Of these, the rule layer and hand-written application profiles exist**, working on offline requests and on live copies from Caddy, with records, alerts, and a read-only dashboard (records and dashboard since 23 October 2026, UI reworked on 24 October, profiles since 25 October, live traffic through Caddy since 18 November). The rest is approved design (M01–M21), not working features.

## 2. What we have made

**The rule layer runs every CRS 4.30.0 request rule file, at all four paranoia levels:** 905 (common exceptions), 911 (method enforcement), 913 (scanner detection), 920 (protocol enforcement), 921 (protocol attacks), 922 (multipart attacks), 930 (path traversal and file access), 931 (remote file inclusion), 932 (remote command execution), 933 (PHP), 934 (generic attacks), 941 (XSS), 942 (SQL injection), 943 (session fixation), and 944 (Java attacks), 286 detection rules in all, from the unmodified CRS files, with the setup, gate, and scoring rules they depend on. The rule part is finished; CRS's response rules (files 950–956 and 959) run too, since 7 December 2026. See section 3.

**Records, alerts, and a dashboard (23 October 2026):** `ids-offline` writes a JSON Lines record for every request with a finding or an incomplete analysis, with secrets masked (R4), and marks alerts (score at or above the CRS threshold, "rule layer only"). `ids-dashboard` shows them behind a login over HTTPS. Format and masking: [docs/records/records-format.md](docs/records/records-format.md).

**Dashboard UI (24 October 2026):** after a browser check of every page, 37 UI problems were fixed following [docs/dashboard/development-plan-dashboard-ui.md](docs/dashboard/development-plan-dashboard-ui.md), with decisions U1–U8 (main plan section 11.24). Among them:
- the period is kept between pages, and updates can be paused;
- a failed update no longer wipes the page;
- after logging in, the user returns to the page they were on;
- a chart bar opens the records of its period;
- one-line alert rows, sorting by score, and a bar for new alerts;
- the alert page has named categories, findings grouped by rule, copy buttons and the record as JSON;
- the rules page is grouped by file, shows rule descriptions (new optional `msg` in the `start` record) and three statuses;
- a theme switch.

**Application profiles (25 October 2026):** built following [docs/engine/development-plan-profiles.md](docs/engine/development-plan-profiles.md), decisions F1–F11 (main plan sections 11.25 and 11.26); the contract is [docs/engine/profile-format.md](docs/engine/profile-format.md).
- A JSON profile per application, listed under `applications` in the product configuration and chosen by Host and path prefix, never by a client header.
- An allow list of endpoints, parameters, cookies and headers; findings are recorded (`monitor`) or alerts (`alert`), apart from the rule score.
- Rule exceptions per application (a CRS setting, a rule skipping variables, a rule off) and a paranoia level per application, applied per request on one shared rule set (option B).
- Records carry `application`, `profile` and `alert_by`; the dashboard filters by application and shows each application's exceptions and level.
- The CSIC shop's profile (`profiles/csic-shop.json`, `configs/csic-shop.json`), written from the training records only, level 2, three exceptions accepted by the user. Test records: false alarms 30 → 3 of 100; Coraza gives the same rule results.

**Live traffic through Caddy (18 November 2026, closed 19 November):** built following [docs/live/development-plan-proxy.md](docs/live/development-plan-proxy.md), decisions T1–T12 (main plan sections 11.27 and 11.28); the contracts are [docs/live/copy-format.md](docs/live/copy-format.md) and [docs/records/records-format.md](docs/records/records-format.md).
- The Caddy module `ids_copy` copies each request and its response while they pass, and sends the copies over a Unix socket to `ids-live`, which analyses them with the same engine, profiles and records as `ids-offline`.
- The site never waits for the IDS: queues with limits on both sides; a copy that does not fit, or can't be sent, is dropped and counted in a `gap` record.
- Records carry the proxy's request ID, the connection, TLS and the response; the dashboard shows gaps, unknown application names, the copier status and a warning when `ids-live` stops writing. The dashboard follows IBM Carbon since the same day.
- The lab (`lab/`): the 396 CSIC requests give the same records live as offline; the copier adds about 0.02–0.2 ms at the median; every dropped copy is counted.

**Test a request (19 November 2026):** a "Test" tab in the dashboard, built following [docs/dashboard/development-plan-test-tab.md](docs/dashboard/development-plan-test-tab.md), decisions S1–S4 (main plan sections 11.29 and 11.30).
- Write a request as raw HTTP text, or load a built-in example or one of CRS's own tests by rule; choose the configuration (`test_configs` in `dashboard.json`), the paranoia level, the application and a client address; see every rule finding with its matched value, the score, the profile's findings and what the engine read.
- The dashboard runs the IDS's own engine and profiles through `internal/analysis`, the one analysis that `ids-offline` and `ids-live` also run, and keeps nothing: no record, no setting, no log line with the request.
- Its answers equal `ids-offline -json -show-values` for all 5,066 CRS tests that raw text can hold and the 1,000 CSIC requests.
- Choosing a CRS rule lists its tests and loads none; a link runs all of a rule's tests, or all rules' tests, on Analyse files with the tab's configuration, level and application (S5, 24 November 2026, main plan section 11.42; commit d45ad19).

**Navigation panel (21 November 2026):** the pages are in a panel on the left, in groups (Monitor, Rules, System, Administration), folded behind a Menu button below 1312 px; details in the dashboard UI plan, "The side navigation".

**A dashboard that controls the IDS (21 November 2026):** built following [docs/dashboard/development-plan-dashboard-control.md](docs/dashboard/development-plan-dashboard-control.md), decisions W1–W26 (main plan sections 11.34 and 11.35), in seven committed stages.
- Pages per application (Summary, Rules, Profile, Settings, History) and per rule; Settings for every application; Clients, Endpoints, Records, Analyse files, Proposed changes and Dashboard settings.
- Changes to the IDS wait as pending changes with a preview from the records, are applied as one version that can be undone, and are written into the IDS's own configuration and profiles (`ids_config` in `dashboard.json`); analysts propose, admins apply.
- `ids-live` reads its configuration every 3 seconds and takes a change without stopping (`-watch`); `scripts/ids-live-ctl` starts and stops it.
- Each stage's note in the plan lists the choices made that the decisions did not settle; they were approved by the user on 5 December 2026 as recommended.

**The dashboard on IBM Carbon's own components (21 November 2026):** built following [docs/dashboard/development-plan-dashboard-carbon.md](docs/dashboard/development-plan-dashboard-carbon.md), decisions Y1–Y10 (main plan sections 11.36 and 11.37), in five committed stages.
- IBM's Carbon web components 2.68.0, its themes and icons are in `internal/dashboard/web/static/carbon/`, made by `tools/carbon-fetch.sh VERSION` (with `tools/carbonprep`); do not edit them by hand. `carbon.js` loads the components; `app.js` builds the pages with them.
- Static files are served under `/static/<version>/` and kept by the browser; the policy allows inline style attributes only (`style-src-attr 'unsafe-inline'`).
- Fields, selects and buttons are HTML controls drawn as Carbon's (app.css); tables are HTML tables in Carbon's look.

**Spacing in the dashboard (23 November 2026):** decisions L1–L3 (main plan section 11.40). The values (16 px between cards and after a card's block parts, 12 px between a form's parts, 8 px between buttons, 24 px under a page title, a field's button 12 px beside it and as tall) are in the Spacing section of [docs/dashboard/development-plan-dashboard-ui.md](docs/dashboard/development-plan-dashboard-ui.md); `tools/spacing-check.js` measures them. Committed on 24 November 2026 (81daa56).

**Own rules (23 November 2026):** built following [docs/engine/development-plan-own-rules.md](docs/engine/development-plan-own-rules.md), decisions N1–N8 (main plan sections 11.38 and 11.39), in five committed stages.
- A file of rules written for this IDS's own sites, named by `own_rules` in the product configuration and loaded right before CRS's 949 file. The engine checks that each one only detects: `SecRule` only, a number from 1,000 to 99,999, a `msg` and a severity, and exactly its severity's points added to the score (5, 4, 3 or 2); no `ctl`, `skipAfter` or `@pmFromFile`.
- A rule is for every request, or for chosen applications and requests of no application (the tags `application/NAME` and `application/none`); for the others it is switched off on the one shared rule set. The start record marks own rules and their applications.
- In the dashboard: an "Own rules" card on the Rules page and Edit and Remove on an own rule's page; a New rule form (conditions that must all match, a message, a severity, for whom) writes the SecLang and shows it, and admins may edit the text. Rules are added, changed and removed as pending changes for every application, with the preview, versions and undo; analysts propose, admins apply. The first rule makes `own-rules/<configuration>.conf` beside `profiles/`.
- The Test tab lists the IDS's own configuration first and runs a request with the pending changes of one object; Analyse files' Try runs them on analysed files.
- An "Own rule" picker on the Test tab (N9, 24 November 2026, main plan section 11.41; commit a8a50bf): choosing a rule writes a request from its conditions (`internal/dashboard/test_own.go`), checks that the rule matches it, and expects the rule; for a rule it can't write a request for, it says why and the user writes one. An own rule's page links to it.

**A rule sandbox (28 November 2026):** built following [docs/dashboard/development-plan-rule-sandbox.md](docs/dashboard/development-plan-rule-sandbox.md), decisions X1–X16 (main plan sections 11.43 and 11.44), in seven committed stages, since pushed.
- The Test tab became the Sandbox, with its one-request test kept. A mix is a set of rules (CRS's, own rules on disk or pending, and up to 20 draft rules written only in the sandbox), with up to 50 requests and what each should give, kept per user in the dashboard's state folder (`sandboxes/`). Every rule of a mix runs whatever its level, and every other detection rule is off; setup, gates and the score always run.
- A run shows each request with the mix and as the IDS runs it, the rules' counts, and why: the score rule by rule and a trace of each rule of the mix, from a new engine trace (`EvaluateTraced`), off unless asked, so `ids-offline` and `ids-live` are unchanged.
- Rules are added from the Rules tab (boxes, whole files, a rule's page); requests from the examples, CRS's tests, an own rule's written request, an alert's request, or by hand. A mix also tries a threshold, CRS settings and exceptions.
- A mix of the IDS's configuration is proposed as changes (rules off or back on, exceptions, settings, drafts as own rules), for every application or one, through the change path: analysts propose, admins apply after the preview. Analyse files runs request files with a mix's rules.

**Marks, users with roles and a change log (20 November 2026):** built following [docs/dashboard/development-plan-marks-users.md](docs/dashboard/development-plan-marks-users.md), decisions G1–G6 (main plan sections 11.31 and 11.32); the state files are described in [docs/dashboard/dashboard-state.md](docs/dashboard/dashboard-state.md).
- A verdict per alert (not reviewed, real attack, expected, false positive, undetermined) with a note, set on one record, the chosen ones or all that match the list's filter (at most 10,000); a Review column and filter; "not reviewed" on the overview; false positives per rule on the Rules page, also of records that rotated away.
- Three roles as a ladder: viewer, analyst (also marks and tests), admin (also Users and Log). Users, roles and passwords on the Users page, each change after the admin's password; everyone can change their own password (at least 15 characters).
- An append-only change log, shown with the logins on the Log page to admins. Until 21 November the dashboard wrote only its state folder; since then it also writes the IDS's settings (W12) and, on an admin's request, deletes records (W19).

Run it:

```
go run ./cmd/ids-offline -requests testdata/requests/path-traversal.json      # also writes records/ (gitignored), from the default configs/crs-first-engine.machine.json
go run ./cmd/ids-offline -config testdata/crs-tests.json -requests testdata/requests/crs -summary
go run ./cmd/ids-offline -config configs/csic-shop.machine.json             # the CSIC shop's applications and exceptions
go run ./cmd/ids-offline -endpoints -requests FILE                            # endpoints and parameters of a file, for writing a profile
go run ./cmd/ids-offline -requests FILE -replay                               # records at the requests' own "time", in time order (a replay)
go run ./cmd/ids-dashboard -add-user admin                                    # prints the password once; -role viewer|analyst|admin (default admin)
go run ./cmd/ids-dashboard                                                    # https://127.0.0.1:8443
go run ./cmd/ids-live -config FILE                                            # needs a live section, or -socket; see docs/live/copy-format.md, section 6; takes changed settings by itself
IDS_LIVE_CONFIG=FILE scripts/ids-live-ctl start                               # ids-live in the background: start, stop, restart, status
lab/lab.sh build && lab/lab.sh equality                                       # the lab: Caddy with ids_copy, ids-live, the CSIC requests; outputs in /tmp/ids-lab
lab/lab.sh ml                                                                 # the ML layer in the lab: equality with lorica 6 on, ids-live's CPU with it off and on
go run ./tools/ml-check -lorica ../ids-model -package models/lorica-6         # the ML layer against Lorica on all of Lorica's data (about 2.5 min on 4 cores)
go run ./cmd/ids-config check FILE                                            # load a policy or machine file and say what it holds, or what is wrong
go run ./cmd/ids-config convert FILE                                          # a file of format 0 as format 1: the policy, and its machine file beside it
go run ./cmd/ids-config upgrade -to VERSION FILE                              # what another version of the rule set would change; changes nothing
```

The dashboard makes its own certificate on first start and prints its SHA-256 fingerprint; the browser warns once until it is accepted. The configurations are of format 1 since 6 December 2026: a policy (what is detected) and a machine file (`records`, `live`), [docs/engine/policy-format.md](docs/engine/policy-format.md). `testdata/crs-tests.json` is a policy without a machine file, so CRS test runs write records only with `-records DIR`.

### 2.1. Code

Go module `github.com/EfeSipahi/ids-system`. Dependencies: `github.com/corazawaf/libinjection-go`; for unzipping responses (7 December 2026) `github.com/andybalholm/brotli` and `github.com/klauspost/compress`; for running the `@rx` expressions on RE2 (8 December 2026) `github.com/wasilibs/go-re2`, with `golang.org/x/sys`. The licences of what the programs compile in are in the release's `licenses/` folder (`tools/release.sh`, `tools/licenses/`). The Caddy copier is a module of its own in `caddy-module/`, the only place Caddy is a dependency (T11).

| Package | What it does |
| --- | --- |
| `internal/seclang` | Parses CRS rule files into Go values. Six directives are supported; any other is an error |
| `internal/httpmodel` | The common request (M03, M16): received content, parsed view, analysis status (M05). Reads the query, cookies, and form, JSON, multipart, and XML bodies |
| `internal/offline` | Reads example requests from JSON, with optional `expect_ids` / `no_expect_ids`; reads and writes a request as raw HTTP text (`ParseRaw`, `Raw`) for the test tab |
| `internal/analysis` | `Run`: the one analysis of a request (the rules with the application's exceptions and level, then the profile) that `ids-offline`, `ids-live` and the test tab run; own rules for some applications only are off for the others |
| `internal/engine/transform` | 17 transformations. 12 are ports of the ModSecurity v2 functions, `length` counts bytes; `normalizePath`, `normalizePathWin`, `htmlEntityDecode`, and `base64Decode` follow Coraza (main plan sections 11.15 and 11.18); `normalizePathWin` leaves out Coraza's cut at a colon, which could hide a file name |
| `internal/engine/operator` | `@rx`, `@pm`, `@pmFromFile`, `@detectSQLi`, `@detectXSS`, `@contains`, `@streq`, `@within`, `@beginsWith`, `@endsWith`, `@validateByteRange`, `@validateUrlEncoding`, `@validateUtf8Encoding`, `@ipMatch`, `@eq`, `@lt`, `@ge`, `@gt`, `@unconditionalMatch` |
| `internal/engine` | `Load` prepares a read-only rule set and refuses to start on anything unsupported (M15). `Evaluate` runs phases 1 and 2 for one request with its own state (M21). `NewTuning` and `EvaluateWith` apply one application's exceptions and level per request (`tuning.go`). `EvaluateTraced` also says why each rule matched or did not, for the sandbox (`trace.go`, off unless asked). Own rules (`own_rules`, `own.go`, since 23 November 2026): a file of rules people write, checked to detect only and loaded right before CRS's 949 file ([docs/engine/development-plan-own-rules.md](docs/engine/development-plan-own-rules.md)) |
| `internal/profile` | Application profiles: strict reading, the choice of application, the allow-list checks, secrets, the exception policy, and the `-endpoints` survey |
| `internal/result` | Output records: analysis status, findings, score, and `Analysed` (with the application and profile result). Request content is left out of the terminal output by default (M11). The startup report's text, shared by `ids-offline` and `ids-live` |
| `internal/ml` | The ML layer as a module (ML1): the contract between the IDS and a model, model packages chosen by name and version and checked when opened (every file's SHA-256, the test vectors), and the layer that applies a policy's mode, threshold, exceptions and try model |
| `internal/ml/ngramlr` | The engine `ngram-logreg` that runs Lorica's v6: a logistic regression on hashed character n-grams of each field, its arithmetic as scikit-learn's to the bit |
| `internal/ml/lorica`, `internal/ml/pytext`, `internal/ml/rules` | Lorica's split of a request into fields and its normalisation, Python's text functions they need, and the two side rules (sensitive paths, deserialization) |
| `internal/config` | The product configuration: format 1, a policy and its machine file, and format 0, the single file before it ([docs/engine/policy-format.md](docs/engine/policy-format.md)); the rule set found by version; the policy's exceptions turned into engine settings; engine settings plus the optional `request_body_limit` (default 13,107,200 bytes, as Coraza), `records`, `applications`, `require_profile` and `live` sections, the `own_rules` file, and the configuration fingerprint (R7), which covers the profiles and the own rules but not the machine file. `Convert` writes format 0 as format 1; `WithVersion` is the policy with another version of its rule set |
| `internal/upgrade` | The upgrade report: what another version of the rule set would change, for `ids-config upgrade` and the dashboard's preview |
| `internal/record` | Record files (R1–R7): building and masking request records, `start`, `counts` and `gap` records, the live fields (proxy, connection, TLS, response), rotation, file permissions, cookie hashes, the folder's lock |
| `internal/copyframe` | The copy frames between a proxy's copier and `ids-live` (`docs/live/copy-format.md`) |
| `internal/live` | The live input (A01): the Unix socket, hello frames, a queue with limits, workers, gap counts, the stop; turns a copy into the common request and analyses it as `ids-offline` does |
| `internal/dashboard` | The dashboard: reader of the record files (also gaps and the live fields), JSON API, pages (embedded HTML, CSS, JS) built with IBM Carbon's web components, themes and icons (`web/static/carbon/`, Apache-2.0, made by `tools/carbon-fetch.sh`) and IBM Plex fonts (`web/static/fonts/`, OFL-1.1), users with roles, login, sessions, its own certificate, the test tab (`tester.go`, built-in examples in `web/examples.json`), the rule sandbox (`sandbox.go`: mixes; `sandbox_run.go`: runs and traces; `sandbox_draft.go`: draft rules; `sandbox_propose.go`: a mix as changes), own rules (`own_rules.go`: the form, the rule text, the changes), marks (`marks.go`), the Users, Account and Log pages and the change log (`admin.go`), and the lock of its state folder |
| `internal/version` | The program version `0.1.0-dev` and the Git revision of the build |
| `cmd/ids-offline` | Command-line tool: `-config` (default `configs/crs-first-engine.machine.json`), `-requests` (file or directory), `-summary`, `-json`, `-show-values`, `-paranoia-level`, `-records DIR`, `-application NAME`, `-endpoints`, `-replay` (records at each request's own `time`, decided 20 November 2026, main plan 11.33) |
| `cmd/ids-live` | The live input as a service: `-config` (default `configs/crs-first-engine.machine.json`), `-socket`, `-records`; stops on SIGTERM. Needs a `live` and a `records` section, or the flags; watches the policy and the machine file |
| `cmd/ids-config` | `check`, `convert` and `upgrade` of a configuration (docs/engine/policy-format.md, section 7) |
| `caddy-module/` | The Caddy module `ids_copy` (its own `go.mod`, Caddy v2.11.9): copies each request and response while they pass, and sends the copies to `ids-live`; counts what it can't send. Build: `xcaddy build v2.11.9 --with github.com/EfeSipahi/ids-system/caddy-module=./caddy-module --replace github.com/EfeSipahi/ids-system=.` (xcaddy v0.4.7) |
| `cmd/ids-dashboard` | The dashboard: `-config` (default `configs/dashboard.json`), `-add-user` with `-role`, `-reset-password`, `-remove-user` |

Other files:

| Path | Content |
| --- | --- |
| `configs/crs-first-engine.json`, `configs/crs-first-engine.machine.json` | The product configuration, a policy of format 1 and its machine file. CRS 4.30.0 by version, nineteen files; 456 of 460 rules active, 4 off with a written reason each (all in file 901). Optional `paranoia_level`, 1 to 4, default 1. The machine file writes records to `records/` |
| `configs/csic-shop.json`, `configs/csic-shop.machine.json`, `profiles/csic-shop.json` | The product configuration with the CSIC shop as an application, its machine file, and its profile |
| `testdata/format0/` | The three tracked configurations as they were in format 0, for the tests that read or convert such a file; never loaded where they are |
| `configs/dashboard.json` | The dashboard configuration: listen address `127.0.0.1:8443`, records folder, state folder `dashboard-state/` (users, certificate, login log), optional certificate files, idle limit, and the test tab's configurations and CRS test folder |
| `docs/records/records-format.md` | The record format: the contract between the IDS and its readers, masking rules, known limits |
| `docs/alerts/development-plan-alerts-out.md` | The plan for alerts sent out by syslog and webhook (8 December 2026, finished 9 December): measurements, decisions AO1–AO17, examples of every message, failure cases, security, tests |
| `docs/alerts/alerts-format.md` | The contract of the events `ids-alerts` sends: types, fields, how syslog, CEF and webhooks carry them; installed with the documents |
| `lab/alertsink/`, `lab/alerts-check.py`, `lab/rsyslog-ids.conf` | The alerts lab (`lab/lab.sh alerts`, `lab/lab.sh rsyslog`): a syslog and webhook receiver that checks signatures, the checks of the plan's section 15, and the rsyslog configuration tested in the Fedora container |
| `docs/live/copy-format.md` | The copy frames between a proxy's copier and `ids-live`, and how to set up both (section 6) |
| `docs/live/development-plan-proxy.md` | The plan for live traffic through Caddy (finished 19 November 2026): research, decisions T1–T12, notes 1–8 with every lab measurement |
| `docs/dashboard/development-plan-marks-users.md` | The plan for marking alerts, users with roles and a change log (finished 20 November 2026): decisions G1–G6, consequences C1–C8, notes 1–5 with the checks |
| `docs/dashboard/dashboard-state.md` | The dashboard's state files: users, lock files, the log of logins, the change log, the marks |
| `docs/dashboard/dashboard-roadmap.md` | What the dashboard still needs, in parts with their decisions and a suggested order (21 November 2026) |
| `docs/dashboard/development-plan-test-tab.md` | The plan for the dashboard's test tab (finished 19 November 2026): decisions S1–S4, notes 1–5 with the checks and the time of 1 MiB requests |
| `lab/` | The lab: `testapp`, `replay`, `compare`, `Caddyfile` and `lab.sh` (development plan, note 7) |
| `models/lorica-6/` | The ML model package of Lorica's v6 (17 December 2026): `model.json`, the weights, the path rules and the test vectors, written by `tools/ml-export` from Lorica's joblib. The release ships it in `share/models/` |
| `tools/ml-export/`, `tools/ml-check/`, `tools/ml-licences/` | The exporter of a model package (Python, reads Lorica's joblib by its SHA-256), the equality check against Lorica, and the release's note of the training data's licences |
| `docs/ml/` | The ML layer's decision plan (ML1–ML12) and its build plan, with the results of every stage in its notes |
| `docs/dashboard/development-plan-records-dashboard.md` | The plan for records, alerts, and the dashboard (finished 23 October 2026), with notes per stage |
| `docs/engine/development-plan-own-rules.md` | The plan for own rules (finished 23 November 2026): decisions N1–N8, the own-rules file, notes per stage with the checks |
| `docs/dashboard/development-plan-rule-sandbox.md` | The plan for the rule sandbox (finished 28 November 2026): decisions X1–X16, the design, notes per stage with the checks |
| `docs/dashboard/development-plan-dashboard-ui.md` | The dashboard UI plan (finished 24 October 2026): problems P1–P37, decisions U1–U8, notes and checks |
| `docs/engine/development-plan-profiles.md` | The profile plan (finished 25 October 2026): decisions F1–F11, stages, notes 1–18 with every measurement and the CSIC results |
| `docs/engine/profile-format.md` | The profile format: applications, endpoints, values, exceptions, findings, known limits |
| `testdata/requests/` | Example requests: starter file, all 5,072 converted CRS request tests (`crs/`), examples for file 905, 1,300 generated variants (`generated/`); see its README |
| `testdata/crs-tests.json`, `testdata/crs-test-setup.conf` | The configuration the CRS tests are written for: the product configuration plus CRS's test setup rule 900005, at level 4 |
| `testdata/reference/` | What Coraza found for those requests; see its README |
| `tools/` | Python scripts that generate the test data; `coraza-reference/`, a separate Go module that runs Coraza (Coraza is not a dependency of the IDS); `carbon-fetch.sh` and `carbonprep/`, which put IBM Carbon's files into the dashboard |
| `docs/engine/development-plan-all-request-rules.md` | The plan for all request rules (finished 16 October 2026): plans A to F, with results after each |
| `docs/engine/development-plan-rule-layer.md` | The earlier plan (finished 11 October), with results per stage in its section 8 |
| `docs/project-history.md` | What was done and how, 27 September to 19 November 2026, written for the project report |
| `docs/engine/crs-4.30.0-ruleset.md` | Reference for the CRS files and our scope |
| `docs/learning/go-learning-plan.md` | The user's Go learning plan |

### 2.2. What was checked (16 October 2026, records and dashboard on 23 October, dashboard UI on 24 October, profiles on 25 October, live traffic on 18–19 November, the ML layer on 17 December)

Checks of the work between 20 November and 17 December are in the plans' notes and in section 3.3's "Done" entries.

**17 December, the ML layer** (details in the build plan, notes 1–8):

1. Equal to Lorica (`tools/ml-check`) on 1,662,765 of 1,662,765 requests: 30,000 validation field lists, 30,000 of the injected test and the six test sets' whole requests; every score within 1e-6, the same top field and rule hits. The package's own vectors pass each time it is opened.
2. Without an `ml` section every output is byte for byte as before: the older golden records and alert events did not change, and the lab gives the same 162 records live and offline.
3. With lorica 6 in `alert`: the lab's 396 CSIC requests give the same 168 records live and offline, the ML section included; `TestLiveMatchesOffline` gives the same 1,156 records of 1,437 requests. ids-live uses 0.25 to 0.35 ms more CPU per request; the median through Caddy does not change.
4. CRS and the model on 97,065 CSIC 2010 and 27,686 ModSec-WP requests: the same counts as the decision plan's section 3.6, with no request changing its answer.
5. No secret reaches a record, the dashboard, an alert or an MCP answer through the ML section's excerpt or pieces: `TestNoSecretReachesTheDashboard` and `FuzzSecretsAreMasked` with the layer; the MCP server keeps the request's texts under `from_request`.
6. The release with the model in the Fedora 44 and Debian 13 containers: 27 of 27 checks on each. A browser round of every changed page: `tools/spacing-check.js` 26 pages, no findings.
7. `go vet ./...` reports nothing, `go test ./...` passes (32 packages, 136 s), and the race tests pass, each group alone: the 29 other packages together, the operator with `-short`, the engine (47 min) and the dashboard (24 min).

**20 November, marks, users with roles and the change log** (details in its plan, notes 2–5):

1. Every route as no login, viewer, analyst and admin; the last admin stays; a role change, a reset and a removal end the user's sessions; five wrong passwords at a change make the login wait too.
2. Two programs changing `users.json` at once lose nothing (31 of 31 users; without the lock, 16 of 31).
3. One change log entry per action; no password in any file of the state folder; the records folder unchanged.
4. Marks: by IDs and by filter, history in order, after a restart, after the record rotated away, 10,000 records in 27 ms and 10,001 refused; `FuzzStoreReadsAnyFile` also reads marks.
5. Four browser rounds as admin, analyst and viewer, light and dark; two defects fixed.

**19 November, the test tab** (details in its plan, notes 2–5):

1. Raw text: 6,384 of the 6,391 example requests are written as text and read back the same; 7 can't be (six with spaces around a header value, which Go's server removes too, and one body that is not UTF-8 text).
2. The tab's answers equal `ids-offline -json -show-values`, through the real API: 5,066 CRS tests with `testdata/crs-tests.json` (every expectation met), and the 1,000 CSIC requests with `configs/csic-shop.json` and with `configs/crs-first-engine.json`.
3. `ids-offline`'s output is byte for byte the same as before the shared analysis, in 8 runs; its records too.
4. Browser: three Playwright rounds at 1440 and 1024 px, light and dark; four layout defects fixed.
5. A 1 MiB request takes 0.3–3.8 s at level 1 and 2.1–9.8 s at level 4; at most two run at once.

**18–19 November, live traffic through Caddy** (details in the proxy plan, notes 4–8):

1. Live equals offline: 1,318 example requests give the same 850 records (Go test), and the 396 CSIC requests through a real Caddy the same 162 records (lab).
2. The site never waits: with `ids-live` hung or stopped, the times equal those without the copier; the copier adds about 0.02–0.2 ms at the median.
3. Every copy that is not analysed is counted: 7,920 = 235 analysed + 2,429 + 5,256 dropped under overload; a stop of `ids-live` gave a gap of exactly the 132 requests sent meanwhile.
4. TLS 1.3, HTTP/2 and HTTP/3, trusted proxies, response types and limits, slow responses and WebSockets.
5. No secret reaches the records through the live input (a new fuzz test).
6. The close on 19 November: `gofmt`, `go vet`, `go test` and the race detector in both modules, seven fuzz tests, and unchanged numbers (CRS 2,916 of 5,072; CSIC 96 / 176; the CSIC profile's validation and test numbers).

**25 October, application profiles** (details in the profile plan, notes 4, 7, 10, 13, 16 and 18):

1. Per-application exceptions equal the same changes written in SecLang on all 5,072 CRS tests at levels 1–4; one application's exceptions never change another's results (8 goroutines); about 0.2–0.3 % slower.
2. Without applications nothing changed: CRS summary 2,916 alerts at level 1; CSIC 96 / 176 flagged; the old golden record is unchanged.
3. No profile secret reaches records, API answers or pages; a fuzz test found and closed an older gap with JSON-escaped secrets in full JSON bodies.
4. The dashboard was checked in two browser rounds on demo records with two applications; four bugs found and fixed.
5. The CSIC profile was measured once on validation and test, and compared with Coraza on all 396 of those records at levels 1–4: the same rule results.
6. `gofmt`, `go vet ./...`, `go test ./...` and the race tests pass.

**24 October, dashboard UI:**

1. **Go checks.** `gofmt`, `go vet ./...` and `go test ./...` pass. `go test -race` passes for the dashboard, engine and record packages.
2. **New tests:**
   - the 404 page;
   - the kept login name;
   - `next` against open redirects;
   - `sort` and `from`/`to`;
   - counts per run;
   - rule descriptions checked against the CRS files.
3. **Numbers.** The dashboard still equals `-summary` on the CRS records: 5,072 analysed, 2,967 records, 2,916 alerts, 154 incomplete.
4. **Browser.** browser-use went through every page and action at 1440 px, dark and light: no sideways overflow and no script errors. The full list is in the plan's Progress section.
5. **Second check.** Screenshots of every page found cut chips, two-row filters, rules filters missing from the address, jumping rule columns, uneven chart labels and categories not adding up to the score. All fixed and checked again in the browser; dashboard tests pass.

**23 October, records and dashboard:**

1. No secret appears in record files, API answers, or pages:
   - the real CRS configuration on `testdata/requests/secrets.json`;
   - a fuzz test with any secret.
2. Attack text such as `<script>` is never served as HTML.
3. Login and HTTPS:
   - every route needs a login;
   - the wait after wrong passwords and the session limits work;
   - cross-origin posts are refused;
   - plain HTTP and TLS 1.1 are refused.
4. The dashboard's numbers equal `ids-offline -summary`:
   - 5,072 CRS tests at level 1: 2,916 alerts, 154 incomplete;
   - 1,000 CSIC records: 272 alerts.
5. A record costs about 0.04 ms, next to about 0.6 ms of analysis.
6. `go vet ./...`, `go test ./...`, and `go test -race ./...` pass for all packages. Details: main plan section 11.23.

**16 October, rule layer:**

1. `go vet ./...`, `go test ./...`, and `go test -race ./...` pass for all eight packages.
2. **CRS regression tests:** all 5,072 convertible tests of the request rule files pass with the CRS test setup at paranoia level 4, the level the CRS project runs them at. At levels 1 to 3 a test passes when its rule belongs to the level, and a rule above the level never matches.
3. **Against Coraza v3.8.1:** 6,372 requests compared at level 1 (3,813 with a match) and at level 4 (5,994 with a match). Rules, match places, match counts, and scores are identical, with five explained classes, each checked by its own rule: invalid UTF-8 (`utf8toUnicode`), bodies without a reader (Coraza splits them into parameters; we, like ModSecurity, do not), targets that Go's URL parser changes (Coraza re-encodes `REQUEST_URI`; ModSecurity and we use it as sent), HTTP/0.9 request lines, and the order of multipart headers. The reference is produced with Coraza's build option `coraza.rule.no_regex_multiline`; see `testdata/reference/README.md` for why.
4. **Transformations:** 12 agree with 10,829 results recorded from the ModSecurity v2 C code; the 4 that follow Coraza agree with 4,901 results recorded from Coraza's Go code.
5. **M21:** attack and normal requests alternate against one rule set, in sequence and in eight goroutines, without affecting each other.
6. **M11:** the default text and JSON output contain none of the payloads of the example file.
7. **Fuzzing** (16 October 2026) of the whole rule layer, the prefilter, the transformations, and the body parsers found no crash.

### 2.3. Two measurements, and what they do not show

1. **Pilot records:** of the 1,000 CSIC records of the ML pilot, flagged normal / anomalous: level 1: 96 / 176; levels 2 to 4: 500 / 500. At level 1 rule 920250 flags Latin-1 text, which is not valid UTF-8 (CRS checks UTF-8 by default); with CRS's setting for non-UTF-8 applications level 1 flags 0 / 116. At level 2 rule 920451 flags the `Accept-Charset` header that every 2010 record carries. Coraza flags the same numbers at every level. These are settings for one application (profiles, K10), not engine errors; the data is also far from today's traffic. This is not a false-positive rate or a detection rate for real traffic: the data is old and synthetic, and "anomalous" there includes many requests outside our three attack types.
2. **Speed** on the development laptop, with all request rule files: 0.55 ms for an ordinary GET and 19 ms for a request with a 9.4 kB field on one core; on 12 threads one ordinary request every 0.12 ms, about 8,000 per second. Plan F made it two to three times faster without changing a result (word prefilter for patterns, values built once per request). On this machine since RE2 (8 December 2026, main plan section 11.51), with the request and response files at level 1: 0.48 ms for an ordinary GET (0.76 ms before), 2.9 ms for the 9 kB form (22 ms), 3 ms for 10 KB of text (60 ms) and 26 ms for 100 KB (235 ms); at level 4, 5.6 ms for 10 KB of text (135 ms).

### 2.4. What it does not do

1. Live traffic works through Caddy only; the Nginx input is planned later (T1). It was measured in the lab on this machine with replayed CSIC requests, not on a real site. Response bodies are copied and, since 7 December 2026, read by CRS's response rules (K8).
2. There is no learned profile, and no decision mechanism past "either layer alerts" (ML3). Since 17 December 2026 the ML layer runs Lorica's v6 (section 2.6, main plan section 11.56). An alert is the rule layer's score at the CRS threshold, a profile finding of an application in `alert` mode, or an ML finding where the application's ML mode is `alert`; `alert_by` names which, and `found_by` every layer that found something. The layer is off until the policy has an `ml` section, and `monitor` is its default mode.
3. The response rules (K8) run since 7 December 2026, on live copies and on request files with a response. A large response costs a worker more than a request: since the faster matching of 7 December 2026, about 1.2 ms for a page of 50 KB and 8.5 ms for one of 512 KB, against 0.3 ms for the request alone; a page of 50 KB with an SQL error, whose 16 expressions then really run, about 2 ms since RE2 (15 ms before).
4. A `text/plain` body is not split into fields. Since plan B the rules that read `REQUEST_BODY` inspect it as one text; it is still reported as not inspected.
5. Passing the CRS tests is not full CRS compatibility, and no request has been run through ModSecurity itself.

### 2.5. Other facts

- The ML model is made in the separate [ids-model](../ids-model/) directory (the Lorica project); section 2.6 says what it holds. Its v6 is in the IDS since 17 December 2026 as the package `models/lorica-6/`, written by `tools/ml-export`. The Random Forest pilot of September and October 2026 is archived there (`archive/`); its test set has been observed.
- Go version last verified: `go version go1.26.10-X:nodwarf5 linux/amd64` (17 November 2026). `go.mod` needs Go 1.26.8 or newer. Fedora's packaged Go is set to `GOTOOLCHAIN=local` and never downloads a newer Go itself, so the distribution must ship one that is new enough.
- Setting up another machine: clone the ML repository (GitHub `EfeSipahi/Lorica`) as `../ids-model`, next to this one, because `tools/csic_to_examples.py` reads it from there; the Go tests don't need it. `.gitattributes` keeps LF line endings on every system, because tests compare files byte for byte. In WSL2, keep the clone in the Linux file system (`~/...`), not under `/mnt/c`, as Microsoft recommends for speed.
- Git: everything up to the notes for setting up another machine (17 November 2026) is on `main` and pushed to GitHub, including stages 1–3 of the proxy plan (commits `659a0f1`, `2be0781`, `5fba3dc`, 30 October 2026). Stages 4 to 7 of the proxy plan (18 November 2026) are committed and pushed: stage 4 `6c376ce`, stage 5 `353d63e`, stage 6 `a378c5b`, stage 7 `f1bc32f`. Stage 8, the close (19 November 2026), the test tab (the same day), and marks, users and the change log (20 November 2026) are committed and pushed as `2e46365`; the replay of request files (20 November 2026, main plan 11.33) in the commit after it. `proje_oneri_formu.docx` holds personal data and is deliberately left uncommitted. The local branches `rule-layer` and `first-offline-engine` point to commits that are on `main` and can be deleted.

### 2.6. The ML model, made in Lorica

Checked on 17 December 2026 against `../ids-model` (GitHub `EfeSipahi/Lorica`, the team's BIL4107 course project). The main plan's section 2 describes the Random Forest pilot (1,000 CSIC records, 21 features) as it was; M13 and M14, written for it, were revised by ML1 on 17 December 2026 (main plan section 11.55). Since the same day the main system below runs in the IDS as the package `models/lorica-6/` and the engine `ngram-logreg`, equal to Lorica on all 1,662,765 requests of its validation and test data ([docs/ml/build-plan-ml-layer.md](docs/ml/build-plan-ml-layer.md), notes 2 and 8).

1. Lorica marked its models final on 12 December 2026. All numbers are in its `docs/final-results.md`, made from the manifests.
2. The main system is `baseline-v6`, a logistic regression (scikit-learn `SGDClassifier`) that scores each field of a request on its own, then takes the highest field score as the request's:
   - fields: the path, each query and form parameter, each JSON leaf value, a raw body, each cookie, every header but `Cookie` and `Referer`, and the Referer's parts; 11 locations. Parameter names never enter the model;
   - a value is normalised (up to two more rounds of percent or HTML decoding, lower case, `+` as a space, a run of white space as one, the first 1,536 and last 512 characters of a value past 2,048), and values shorter than 3 characters are skipped. A base64 part is decoded and scored too;
   - features: character 1–5-grams hashed into 2^20 columns (`HashingVectorizer`, L2-normalised), plus 15 columns: the location (11), the decoding rounds (3) and the length. 1,048,591 weights and a bias in all;
   - an alarm is a request score above 1.2164, set to 1 % of the distinct normal values of validation;
   - the main system is the model, or a sensitive-path rule (`.env`, `.git/`, backups), or a deserialization rule (Java, PHP, Python pickle, .NET, node-serialize).
3. Data: normal traffic of 692 real sites from open-appsec's data. 531 sites train the model, 80 set the threshold, and 81 unseen sites are the test, with attack values injected into their normal requests. Six outside sets are tested too, and none of the test sets set a threshold or a choice.
4. Results of the main system, detection / false alarms:

   | Set | Result |
   | --- | --- |
   | Validation | 98.8 % / 1.85 % |
   | Injected test, 81 unseen sites | 99.2 % / 1.65 % (the model alone 0.39 %; most of the rest is the deserialization rule on one site's Java cookie) |
   | CSIC 2010 | 28.7 % / 0.03 % |
   | SR-BH 2020 (X-WAD) | 52.1 % / 0.55 % |
   | ECML/PKDD 2007 | 92.6 % / 12.18 % |
   | ModSec-WP | 92.7 % / 0.47 % |
   | ATRDF | 66.8 % / 1.78 % |
   | ModSecurity logs, attacks only | 92.5 % detected |

5. Not in the main system: a byte CNN (GPU; it fails the injected test's false-alarm check), a per-site learning stage after the model ("site profile", experimental; most of its gain is one site's cookies), a joint model with hand-made features (more false alarms on unseen sites), and network-flow models trained on CSE-CIC-IDS2018, which read network flows that the IDS does not receive.
6. The model file `data/processed/model/baseline-v6/model.joblib` (3.9 MB) is the only model file in git; its SHA-256 is in the `manifest.json` beside it. It holds the classifier, the thresholds of options A, B and C, `min_chars` 3, normalisation version 3 and feature version 2. The code: fields in `scripts/common_format.py`, normalisation and features in `scripts/model_features.py`, the rules in `scripts/path_rules.py` and `scripts/deser_rules.py`; the model explained in `docs/v6-model-guide.md` (Turkish).
7. Branches: `../ids-model` is on `EFE`; the team's joint branch `EFE+YİĞİT+TUNA`, which `main` equals, is checked out in `../ids-model-efe-yigit`. Both hold the same `model.joblib`.

## 3. What we are going to do

### 3.1. Finished: all CRS request rules, all paranoia levels

On 12 October 2026 the user decided to finish the rule part before any other layer (decisions K1–K11, main plan section 11.16). The work follows [docs/engine/development-plan-all-request-rules.md](docs/engine/development-plan-all-request-rules.md). **The user wants one plan at a time: do it, report, stop.**

| Plan | Content | Tests to pass | Status |
| --- | --- | --- | --- |
| A | Paranoia levels, test base, files 913, 930, 941, 942 | 1,388 | **Done 12 October 2026** |
| B | Request variables, small operators, engine items; files 911, 931, 943, 944 | 1,273 | **Done 12 October 2026** |
| C | `normalizePath`, `escapeSeqDecode`, `base64Decode`; files 932, 933, 934 | 1,818 | **Done 16 October 2026** |
| D | Protocol rules; files 920, 921, 905, and the tests of 901 and 949 | 546 | **Done 16 October 2026** |
| E | Multipart rules; file 922 | 47 | **Done 16 October 2026** |
| F | Checks on the whole set: Coraza, normal traffic, speed, documents | all 5,072 | **Done 16 October 2026** |

The plan is finished. Records, alerts, and the dashboard followed on 23 October (section 3.3).

Response rules (CRS files 950–980) were not part of this; they waited for the proxy decision (K8) and run since 7 December 2026 (main plan section 11.49).

### 3.2. Other open points

| # | Point | Why it matters |
| --- | --- | --- |
| 1 | Speed on long values | 19 ms for 9.4 kB after plan F, mostly in patterns without a fixed word, the command-evasion rules of file 932, on Go's NFA. Since RE2 (8 December 2026, main plan section 11.51), 2.9 ms; 10 KB of text 3 ms at level 1 and 5.6 ms at level 4. What remains: many small fields (400 fields 11 ms at level 1), where the time is per value, not per byte |
| 2 | Realistic normal traffic (A07) | The only normal traffic so far is the 500 CSIC records from 2010, which CRS flags heavily for reasons of that one application (Latin-1 text, an old header). False-alarm numbers need recent, real traffic of a target application |
| 3 | User review | The user has not read the code. Reading order: [docs/learning/go-learning-plan.md](docs/learning/go-learning-plan.md), then `internal/engine/transaction.go` |

### 3.3. After the rule part (order decided by the user, 12 October 2026)

1. Records, alerts, and a dashboard (A09), built as one step. **All its decisions were made on 23 October 2026** (main plan section 11.22):
   - R1–R7: a record for each request with a finding or an incomplete analysis; an alert is a score at or above the CRS threshold, labelled "rule layer only"; JSON Lines files rotated by size; each record carries an ID, time, versions, paranoia level, and configuration fingerprint; alerts are shown in a dashboard.
   - Revised R4: records hold the client IP and port (trusted address only), target, method, path, query, User-Agent, Referer, header names, and the matched part of each finding; `Cookie`, `Authorization`, and secret-looking parameters are masked; full headers and body only with a setting that is off by default.
   - V1–V7: a separate read-only program `ids-dashboard` that reads the record files; six pages; Go standard library; pages poll a read-only JSON API; login with PBKDF2 password hashes; HTTPS built in and always on; alert marking later.
   - The user's direction for prevention (K4): let requests through, then block the IP or other identifiers after an abnormal request.

   **Done on 23 October 2026** following [docs/dashboard/development-plan-records-dashboard.md](docs/dashboard/development-plan-records-dashboard.md); results in main plan section 11.23. The UI was reworked on 24 October ([docs/dashboard/development-plan-dashboard-ui.md](docs/dashboard/development-plan-dashboard-ui.md), main plan section 11.24).
   - **Decided 24 October:** the rules page's file sections all start closed (the user changed U2). A second browser check the same day fixed cut chips, the filter row, rules filters in the address, chart labels and the category sum (UI plan, note 5).
2. Hand-written application profiles (A04). **Decided and built on 25 October 2026** (F1–F11, main plan sections 11.25 and 11.26) following [docs/engine/development-plan-profiles.md](docs/engine/development-plan-profiles.md).
   - JSON profiles, one per application, chosen by host and path prefix (later the proxy route), never by a client header.
   - An allow list of endpoints, parameters, cookies and headers; findings are recorded (`monitor`) or alerts (`alert`).
   - Rule exceptions per application (a CRS setting, a rule skipping targets, a rule off), applied per request on one shared rule set (option B, measured against one copy per application). Rules of files 901 and 949 can't be excepted.
   - A paranoia level per application.
   - The CSIC profile is the first one (I2), written from the training records only.
   - All eight stages were done on 25 October 2026, including the CSIC profile (`profiles/csic-shop.json`, `configs/csic-shop.json`; results in the plan's notes 17–18).
3. **Done:** live traffic through Caddy (A01, A08). **Decided on 26 October 2026** (T1–T12, main plan section 11.27), built following [docs/live/development-plan-proxy.md](docs/live/development-plan-proxy.md); all eight stages are done (main plan section 11.28).
   - Done and pushed: stage 1 (the plan), stage 2 (the copy frame format, `internal/copyframe`), stage 3 (the request body limit of 13,107,200 bytes and partly inspected bodies).
   - Done, committed and pushed 18 November 2026 (`6c376ce`): stage 4, the live input and its records (`internal/live`, `cmd/ids-live`, the `live` section, the record fields, `gap`, the lock); the plan's note 4 has the details and checks. The user decided that live records keep the proxy's request ID and receive time (`proxy`).
   - Done, committed and pushed 18 November 2026 (`353d63e`): stage 5, the Caddy copier (`caddy-module/`), and the format amendment the user decided (revised option A: `ids-live`'s hello gives `max_frame`, and the copier fits each copy into it). The plan's note 5 has the details and checks.
   - Done, committed and pushed 18 November 2026: stage 6, the dashboard (gaps, not-analysed totals, unknown names, the copier status and the user's option A, a warning when `ids-live` stops writing; the live fields on the detail and Engine pages), and the dashboard's new look, IBM Carbon, chosen by the user the same day (UI plan, section "The Carbon look"). The plan's note 6 has the checks.
   - Done, committed and pushed 18 November 2026: stage 7, the lab (`lab/`) and its measurements; every check of verification item 5 passed, the numbers are in the plan's note 7. In short: the 396 CSIC requests give the same records live as offline; the copier adds about 0.02–0.2 ms at the median and the site never waits for `ids-live`; every dropped copy is counted.
   - Done 19 November 2026: stage 8, the close: the format documents (`docs/live/copy-format.md` gained section 6, how to set up `ids-live` and the copier), the project history (section 4.9), the main plan's history 11.28, and the full checks (the plan's note 8). Committed and pushed as `2e46365`.
   - Caddy with our own Go copier module (`caddy-module/`, its own `go.mod`, the only new dependency); later an Nginx `mirror` input, then an Nginx module.
   - Copies over a two-way Unix socket in our own frame format (`docs/live/copy-format.md`) to a new program, `ids-live`, which runs the same engine and profiles as `ids-offline` and writes the records.
   - Request bodies up to 12.5 MB and text responses up to 512 KB (Coraza's limits), partial past that; the client IP only from Caddy; the application named in the Caddy configuration; bounded queues, drops counted; fail-open with gap records; Caddy terminates TLS.
   - Decided by the user on 19 November 2026: `ids-offline` keeps its name.

   **Done 19 November 2026 (the user's choice):** a request test tab in the dashboard, decisions S1–S4 (main plan sections 11.29 and 11.30), following [docs/dashboard/development-plan-test-tab.md](docs/dashboard/development-plan-test-tab.md); all five stages are done, committed and pushed as `2e46365`.

   **Done 20 November 2026:** extending the dashboard beyond reading, first part: marking alerts, users with roles and a change log (G1–G6, main plan sections 11.31 and 11.32), following [docs/dashboard/development-plan-marks-users.md](docs/dashboard/development-plan-marks-users.md); all five stages done, committed and pushed as `2e46365`.

   **Done 23 November 2026:** own rules (the roadmap's part 5), decisions N1–N8 (main plan sections 11.38 and 11.39), following [docs/engine/development-plan-own-rules.md](docs/engine/development-plan-own-rules.md); five stages, each committed, pushed with `05c19f3`.

   **Done 28 November 2026:** a rule sandbox, decisions X1–X16 (main plan sections 11.43 and 11.44), following [docs/dashboard/development-plan-rule-sandbox.md](docs/dashboard/development-plan-rule-sandbox.md); seven stages, each committed and pushed. The 17 choices the decisions did not settle were approved by the user on 4 December 2026 (main plan section 11.44).

   **Done 5 December 2026:** the dashboard's look (UI plan, section "Contrast, short texts and card hover", decisions H1–H3): a line on the side navigation's edge and a clearer current page, long explanations shortened to one line with the rest behind an ⓘ, a line around a card under the mouse; also the tab rows' stray scrollbar and the cut alerts table in the preview of pending changes.

   **Done 6 December 2026, committed and pushed as `6d23d7b`:** a standard configuration format, decisions Q1–Q6 approved by the user (main plan section 11.46), following [docs/engine/development-plan-config-format.md](docs/engine/development-plan-config-format.md), all seven stages: the policy apart from the machine's settings, the rule set named with its version, a format version and `ids-config convert`, exceptions for groups, tags and paths, rules tried before they count, and an upgrade report. The contract is [docs/engine/policy-format.md](docs/engine/policy-format.md). The repository's three configurations are converted, and, as the user asked the same day, the user's own `configs/lab-site.json` (untracked), with the dashboard's `ids_config` moved to `configs/lab-site.machine.json`.

   **Done 7 December 2026, committed and pushed:** installing the IDS, the first part of idea I3: decisions Z1–Z11 approved by the user (main plan sections 11.47 and 11.48), following [docs/install/development-plan-install.md](docs/install/development-plan-install.md), all nine stages. `tools/release.sh` makes a release archive with static programs and our Caddy build; its `install.sh` installs, updates, removes and imports a setup, with system users, systemd units and the standard places. The contract is [docs/install/install.md](docs/install/install.md). Tried in Fedora and Debian containers, then installed on this machine with the user's lab-site setup imported. rpm and deb packages are for later (Z1); the I3 setup pages wait.

   **Done 8 December 2026, committed and pushed:** RE2 for regular expressions, decisions O1–O9 approved by the user (main plan section 11.51), following [docs/engine/development-plan-re2.md](docs/engine/development-plan-re2.md): CRS's `@rx` expressions run on RE2 through the `go-re2` library instead of Go's `regexp`, whose NFA made a long value slow. 10 KB of text now takes 3 ms at level 1 (60 ms before) and 5.6 ms at level 4 (135 ms); an ordinary GET 0.48 ms (0.76 ms); every check gives the same results as before. The machine file's `"regexp_engine": "go"` goes back to Go's `regexp`.

   **Done 7 December 2026, committed and pushed:** faster matching of large values, decisions J1–J6 approved by the user (main plan section 11.50), following [docs/engine/development-plan-faster-matching.md](docs/engine/development-plan-faster-matching.md): one shared scan per large value for the words of every rule (`operator.WordIndex`), so a 512 KB response gets one pass, not 58. A 512 KB response now adds 8.5 ms at level 1 (40 ms before), a 50 KB one 1.17 ms (4.27 ms); requests are no slower, and every check gives the same results as before.

   **Done 7 December 2026, committed and pushed:** the response rules (K8), decisions B1–B11 approved by the user (main plan section 11.49), following [docs/engine/development-plan-response-rules.md](docs/engine/development-plan-response-rules.md), all nine stages: CRS's files 950–956 and 959 on responses from live copies and request files, gzip, deflate, br and zstd unzipped, a separate outbound score, one record per request and response with only the matched part of a body, the dashboard showing and filtering them, and a response in the Test tab and the Sandbox. CRS's 102 response tests pass; Coraza agrees on all 119 requests with a response; the request side gives the same output as before; the lab's leaks give their rules in every encoding through Caddy. The space under a banner inside a card (install plan, note 8) was fixed on 8 December 2026 with the user's approval (UI plan, Spacing, point 8), and committed with the alerts on 9 December 2026; making the matching faster was decided the same day (above). The installed IDS on this machine ran the release without the response rules until 9 December 2026, when the user had 0.3.0 installed (below).

   **Done 9 December 2026, begun 8 December, committed and pushed:** alerts sent out by syslog and webhook (R6), decisions AO1–AO17 approved by the user (main plan section 11.52), following [docs/alerts/development-plan-alerts-out.md](docs/alerts/development-plan-alerts-out.md): a new program `ids-alerts` follows the record files and sends each alert of the live input, and each sign that the IDS isn't working, to syslog servers (RFC 5424 with JSON, or CEF; TLS, TCP, UDP) and webhooks (JSON or chat text, signed), at least once, with limits, without secrets in the machine file. Stages 1 to 8 were done on 8 December 2026: the follower moved into `internal/record`, the events (`docs/alerts/alerts-format.md`), syslog, webhooks, and the program `cmd/ids-alerts` with its `alerts` section in the machine file (`docs/engine/policy-format.md`, section 5.1). Stage 7, the installer, was done the same day and checked in the Fedora and Debian containers. Stage 8, the dashboard, was done the same day: the card "Alerts sent out" on the Settings page, with each destination's state, Add, Change, Remove and Send a test, through the change path; the secrets of a pending change are kept apart, in the dashboard's `alerts-secrets-pending.json`, and never in a version (`docs/dashboard/dashboard-state.md`, section 9.1); the Engine page's line. Stages 9 and 10 were done on 9 December 2026, so the plan is finished; all of it was committed and pushed on 9 December 2026. The full checks ran through Caddy in the lab (`lab/lab.sh alerts`) and with rsyslog in the Fedora test container (`lab/lab.sh rsyslog`, installed there with the user's OK); every check passed. They found four faults, all fixed: a minute's summary lost on a stop, memory while catching up, CEF's destination field, and UDP fragments. The user set UDP's size limit to 1,452 bytes (AO12) on 9 December. `docs/install/install.md`, section 8, says how to receive the alerts. Left open (the plan's note 7): `analysis.body_reason` has no length limit and no masking, left for later by the user on 9 December 2026. The CPU of the last timing run, twice the earlier runs', was a fault of the lab's step 5, found and fixed the same day (the plan's note 8): `ids-live` is no slower while `ids-alerts` sends, the requests' median 5 to 7 in 100 higher, and `ids-alerts` about 3.3 ms of CPU per alert for seven destinations. On 9 December 2026 the user asked to run the latest IDS on this machine: release 0.3.0 (commit `6ec6645`) was built and installed over 0.2.0, after a backup of `/etc/ids` and `/var/lib/ids`; `ids-live`, the dashboard, Caddy and the new `ids-alerts` run 0.3.0, the dashboard's certificate unchanged, `ids-alerts` waiting with no destination set.

   **Done 17 December 2026, committed, not pushed:** the ML layer, item 4 below, decisions ML1–ML12 approved by the user (main plan sections 11.55 and 11.56), following [docs/ml/build-plan-ml-layer.md](docs/ml/build-plan-ml-layer.md). The user changed accounts and asked for stages 2 to 12 without approval between them, with a commit after each stage and no push. Lorica's `baseline-v6` with its path and deserialization rules runs as the package `models/lorica-6/` and the Go engine `ngram-logreg` in every input, with modes, thresholds and exceptions per application through the change path; records, the dashboard (with a new ML model page), `ids-alerts`, `ids-mcp`, the release and `install.sh` carry it. Checks: equal to Lorica on 1,662,765 of 1,662,765 requests; the same 168 records live and offline in the lab with the layer on, ids-live 0.25 to 0.35 ms more CPU per request; the comparison with CRS on 97,065 CSIC and 27,686 ModSec-WP requests unchanged; 27 of 27 checks in the Fedora and Debian containers; one browser round with no spacing findings; `go vet`, the suite and the race tests pass. No release was made: the installed IDS on this machine still runs 0.4.0, without the layer. Before any public release, the warning of section 4, item 12.

   **Then:** the team's choice from the list below. On 9 December 2026 the user asked for the MCP server's plan (I1, below); it doesn't depend on the ML step. On 17 December 2026, with the MCP server committed and installed, the user chose the ML step (item 4) and asked for its plan; it was built the same day (above).

   **Listed as next before the configuration format:** the dashboard's further parts, listed with their dependencies and a suggested order in [docs/dashboard/dashboard-roadmap.md](docs/dashboard/dashboard-roadmap.md) (21 November 2026): an application selector that every page follows (the user's idea), a safe change path with a preview and undo, a reload of `ids-live`, exceptions from false positives, application settings and a profile editor, a page per rule, more views, and system control last. Each part needs its own decisions first; then the response rules (K8) and alerts by webhook and syslog. Then response rules, and alerts sent by webhook and syslog (decided 23 October 2026). Each needs its own decisions first.
4. Transfer of the ML model, which the user improves in the separate project, and the decision mechanism (A10, A05, A07, A06). The model to move is Lorica's `baseline-v6`, final since 12 December 2026 (section 2.6). The plan was written on 17 December 2026: [docs/ml/development-plan-ml-layer.md](docs/ml/development-plan-ml-layer.md), decisions ML1–ML12. ML1 was decided the same day: the ML layer is a module, so the model can change later; a model is a package (`model.json`, its files and Python-made test vectors) run by an engine written in Go, the first one `ngram-logreg` for v6. ML2 was decided the same day: A, the model with Lorica's sensitive-path and deserialization rules. ML3 too: A, either layer makes an alert, every record says which layers found something (`found_by`), and ML has a mode per application (`off`, `monitor`, `alert`), `monitor` by default. ML4 too: A, an ML finding also makes a record, every record carries the `ml` section, and `counts` gains a histogram of all requests' ML scores per application. ML5 too: A, the model's threshold for all, and an application's own through the change path, previewed from the histograms. ML6 too: A, a record keeps the score, the field, the 8 strongest n-grams and a 200-byte excerpt, masked at secret places as `matched` is. ML7 too: A, a budget of scored characters per request (`ml.max_chars`, 262,144 by default), the rest marked partly inspected. ML8 too: A, ML exceptions per application that skip a field (location and name, optionally some paths), through the change path. ML9 too: A, an exporter in this repository (`tools/ml-export`) checks Lorica's joblib by its SHA-256 and writes the committed package `models/lorica-6/`; the IDS never reads a pickle. ML10 too: A, the model is committed and shipped (Lorica is the user's own repository, and v6 the user's own work); before any public release the user wants a warning (section 4, item 12). ML11 too: A, ML on the existing pages and a new Model page in the Rules group. ML12 too: A, a second model in `try` mode beside the running one, compared on the Model page. Stage 1 was done the same day: the main plan's section 11.55, its sections 1 and 2, M13, M14, A05, A06 and A10. Stages 2 to 12 were done the same day too (above; main plan section 11.56). Left for later: a decision mechanism past "either layer alerts" (A06), and learning from the site's traffic.
5. Prevention, learned profiles, other protocols.

Each still needs its own decisions before work starts.

**Ideas from the user, not yet placed exactly** (main plan section 6.15):

1. **I1:** one MCP server through which an AI assistant configures the IDS and corrects false positives (confirmed by the user on 23 October 2026). The user places it after the dashboard and a usable IDS. On 9 December 2026 the user asked whether it has to wait for the ML model; it doesn't, since it works on the records, rules, exceptions and the change path that exist. The same day the user asked for its plan: [docs/mcp/development-plan-mcp.md](docs/mcp/development-plan-mcp.md), written and approved for writing on 9 December 2026. In it, a separate program `ids-mcp`, started by the AI client over stdio, calls the dashboard's API with an access token; the assistant only proposes, and an admin applies. The user approved decisions MC1–MC10 the same day, all as recommended (main plan section 11.53). Stage 1 was done the same day:
- the SDK v1.9.1 is in `go.mod`;
- `cmd/ids-mcp` has `-check` and `-version`;
- `internal/mcpserver` reads the token file (refused when others can read it), and calls the dashboard with the certificate pinned, no proxy and no redirect;
- the server has its instructions and no tools yet.

`ids-mcp` is 8.5 MB and answers a client within 9 ms of starting. Against the installed 0.3.0 dashboard it says that dashboard has no tokens, as planned. The user then asked for all stages in order without a stop. Stage 2 was done the same day (the plan's note 2):
- the dashboard has access tokens (`internal/dashboard/tokens.go`, `tokens.json` in the state folder, documented in `docs/dashboard/dashboard-state.md` section 11): made with the password, viewer or analyst, 7/30/90 days, sent as `Authorization: Bearer`;
- 18 API routes are open to tokens (`s.tokenAPI` in `server.go`), every other one answers 403; the token's role is never above its owner's;
- a token only proposes for an application, and takes back only its own proposals; proposals carry `via`, `token_id` and `broad`, and the change log `via`;
- limits per token, and per address for wrong tokens;
- `TestAlertsOutChanges` no longer depends on the machine's `ids-alerts` group.

Stage 3 was done the same day: the Account page makes, lists and revokes one's own tokens, the Users page every user's, and the Log page names them (note 3). Stage 4 was done the same day: an answer to a token never has a record's `full` section, has `body_reason` and issues cut to 256 bytes, and shows each address as a pseudonym (`c-` and 10 hex, with `pseudonym.key`) unless the token was made to show addresses (`internal/dashboard/view.go`, note 4). Stage 5 was done the same day: `POST /api/changes/preview` previews one change alone without adding it, and the Proposals page shows the token, a broad mark, the assistant's reason quoted apart and the alert it came from (note 5). The dashboard's side is complete. Stage 6 was done the same day: `ids-mcp` has 9 read tools that cut long texts, keep every text of a request inside `from_request`, bound a result to 50 rows and 64 KB, and give the dashboard's refusals as tool errors that say what to do, tested with golden results against a real dashboard (note 6). Stage 7 was done the same day: an analyst's token also gets `preview_change`, `test_request`, `propose_change` and `withdraw_proposal`, instructions on correcting false positives, and the prompt `triage_false_positives`; a panic of the dashboard on a second exception for the same rule and paths was found and mended (`editExceptions`, note 7). Stage 8 was done the same day: the guide [docs/mcp/mcp-server.md](docs/mcp/mcp-server.md), `ids-mcp` in the release (with the licenses of its 9 modules) and in the installer, `install.md` section 9 (note 8). Stage 9 was done the same day: three headless Claude Code sessions through `ids-mcp` on the scratch dashboard (a triage that rightly proposed nothing on attack-only records, an injected instruction recognised, refused and reported, and a triage that proposed a narrow, previewed change, which the admin applied in the browser as version 000001); the instructions gained a sentence on reporting injected text; `ids-mcp` from another machine was not tried (note 9). Stage 10 closed it the same day: the review, `go vet`, the full suite (26 packages) and the race tests run alone pass (the dashboard's race run now takes 22 minutes; note 10). Committed and pushed on 17 December 2026, together with part 2, and installed the same day as release 0.4.0. On 10 December 2026 the user asked for the MCP server to do every job a person does on the dashboard; part 2 of the plan, [docs/mcp/development-plan-mcp-2.md](docs/mcp/development-plan-mcp-2.md), was written and approved for writing the same day: admin tokens that propose but never apply, `ask_to_apply` opening the dashboard page through URL elicitation, marks by the assistant kept apart, the sandbox and Analyse files for tokens, and a short list kept for people (users, tokens, passwords, dashboard settings, deleting records, export). The user approved MA1–MA9 the same day, all as recommended (main plan section 11.54). Stages 1 to 5 were done the same day (notes 1–5 of that plan): URL elicitation works in Claude Code; the viewer's reads and 8 read tools; admin tokens (7 or 30 days) that propose every kind but alert destinations, records and live input settings and never apply, with 4 admin tools; `ask_to_apply`, which opens the dashboard's page through URL elicitation and waits for the person to apply; and marks made with a token, kept apart as the assistant's and counted nowhere as a review until a person confirms them on the alerts list or the alert page, with `mark_alerts`. Stage 6 was done the same day (note 6): the sandbox for analysts' tokens, 12 of its 13 routes (choosing the open mix stays a person's, so tokens end at 51 routes, not 52); a token's mixes are marked as the assistant's on the Sandbox page, a token changes only those and copies a person's (a choice made in the work, note 6 item 3); runs, traces and drafts count as heavy; proposals from a mix go through the token's checks with `broad`; 11 sandbox tools. `tools/spacing-check.js` now measures only what a scroll box shows. Stage 7 was done the same day (note 7): Analyse files, the Test tab's examples and the own rule draft for analysts' tokens; a token's analysis is marked as the assistant's on the page, never writes records, starts only while none runs (6 an hour) and stops only its owner's tokens' analyses; `start_analysis` sends requests the assistant writes as a request file, and reads no local file; the "Show 50 more" line of Analyse files got its 16 px. Tokens reach 51 of 62 routes, the end of the plan; `ids-mcp` has 18 tools for a viewer, 41 for an analyst and 45 for an admin. Stage 8 was done the same day (note 8): the five groups of tools and `-tools`; the instructions on applying, the sandbox, own rules and analyses; the triage prompt marks what it checked, and a new prompt `try_rule_in_sandbox`; the guide [docs/mcp/mcp-server.md](docs/mcp/mcp-server.md) brought up to part 2. The tool list is 82 KB for an admin's token, not the 150 KB estimated. Stage 9 was done the same day (note 9), with four runs of headless Claude Code. The injection run with an admin's token proposed nothing and marked the injected records real attack. The sandbox run proposed a skip and an own rule that keeps the `<form>` alert the skip loses. The tuning run judged level 2 unsound and proposed nothing. The last run checked both proposals and called `ask_to_apply`. The admin then applied the two proposals in the browser, as versions 000002 and 000003. The runs led to corrected descriptions (paths, the reason's limit, own rule previews, `with_pending`) and a clearer IDS message for exception paths. Stage 10 was done the same day (note 10). The review found that an admin's token could propose an undo that brings back alert, records or live input settings; such an undo is now refused. `go vet`, the full suite and the race tests pass. Part 2 is complete: 51 of the 62 API routes are open to tokens, and `ids-mcp` serves 45 tools to an admin's token, 41 to an analyst's and 18 to a viewer's. Part 2 was committed and pushed on 17 December 2026 (`5e64874`), with part 1, and installed on this machine the same day as release 0.4.0, `ids-mcp` included.
2. **I2:** correct the false positives found on the CSIC 2010 normal records. **Done on 25 October 2026** by hand, with the profile work (item 2, F10). The training records no longer measure false positives independently; validation and test are reported separately (A07).
3. **I3 (26 October 2026):** an installer, plus setup from the dashboard, once everything else is done. Nothing decided; it needs roles, permissions and a change history first, because a dashboard that changes the proxy controls all the traffic. The installer was decided on 7 December 2026 (Z1–Z11, main plan section 11.47); the setup pages wait.

## 4. Working notes for the next agent

1. Read this file and the main plan first; verify status against existing files. Do not treat approved architecture as implemented features.
2. Communicate in English using numbered points, and maintain plans in English until the user requests otherwise. Explain decisions and their reasons one at a time; do not approve open proposals on the user's behalf.
3. Working mode for code: small packages with tests and an explanation of each. For the request-rule plan the user asked for one plan at a time, then for E and F together; that plan is finished, so return to one step at a time with a pause for review unless told otherwise. The user knows Python and finished a Go course.
4. Check behaviour against a source before writing it down. Expected values in tests must come from the rule files, a reference implementation, or an independent count, not from a guess. Several times in this project a guessed value or a remembered behaviour was wrong and only a reference caught it.
5. Approved Go dependencies may be downloaded by the assistant. Propose a new dependency first.
6. Do not commit unless the user asks.
7. Product outputs belong in `ids-system`. Do not change the data split, model, or experiment records in `ids-model` without a reason; keep source metadata out of model inputs.
8. Update this short file after meaningful progress: completed work, unfinished work, checks performed, and the next concrete step. Refer to the main plan instead of duplicating architecture details here.
9. `configs/crs-first-engine.json` and `configs/csic-shop.json` write records to the repository's `records/` folder, which holds the user's own records for the dashboard. For a check run, pass `-records` with a temporary folder.
10. Browser checks on this machine (WSL distro ids-fedora) use Playwright MCP in local scope, headless, with Fedora's Chromium (`npx -y @playwright/mcp@0.0.85 --headless --isolated --executable-path /usr/bin/chromium-browser`). A whole check round fits one `browser_run_code_unsafe` call. browser-use does not run here (no `uv`). Every round that looks at the dashboard also runs `tools/spacing-check.js` (log in first in a new context, then `browser_run_code_unsafe` with `filename`); a round counts only with no finding and no page left unchecked.
11. The IDS is installed on this machine (7 December 2026, install plan, note 8): the user's dashboard runs as the `ids-dashboard` service, with its settings in `/etc/ids/dashboard.json`, its state in `/var/lib/ids/dashboard` and the live records in `/var/lib/ids/records`; `systemctl` starts and stops it, not a hand-started dashboard. Since 17 December 2026 it runs release 0.4.0 (`5e64874`, with `ids-mcp` and access tokens); the backups of earlier releases are in `~/ids-backups/`, the latest `installed-0.3.0-2026-12-17.tar.gz`. The repository's `records/`, `dashboard-state/` and `configs/lab-site*.json` are the copies it was imported from; the repository's configurations still write to `records/`. A check of the installed dashboard needs a login of the user's: don't add users to its state.
12. Licence warning, asked for by the user on 17 December 2026: before any step that publishes the IDS or its ML model further (a public release or download of the release archive, rpm or deb packages, choosing an open-source licence, an announcement), warn the user that Lorica's v6 model was trained partly on modsec-learn's 19,623 SQL injection values, which were published without a licence. Who may publish the model is settled (Lorica and v6 are the user's own); that source's terms are not. Options then: the authors' permission, retraining without it, or accepting the risk knowingly. Details: [docs/ml/development-plan-ml-layer.md](docs/ml/development-plan-ml-layer.md), note 1. The package's test vectors (`models/lorica-6/vectors.jsonl.gz`) hold whole requests only from SR-BH 2020 (CC0), the 30-day ModSecurity logs and ModSec-WP (CC-BY-4.0, credited in `model.json`); CSIC 2010, ECML/PKDD 2007 and ATRDF have no licence and must never be copied into this public repository (build plan, section 5, item 7).
