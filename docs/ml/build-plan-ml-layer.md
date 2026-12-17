# Build plan: the ML layer (stages 2 to 12)

Written: 17 December 2026, after the user approved decisions ML1–ML12 of [development-plan-ml-layer.md](development-plan-ml-layer.md) and asked for a development plan to build them in a later session ("with these decisions make comphrehensive development plan for the decisions we made").

Status: completed 17 December 2026 after the account change. The user asked for it to be finished and the building to start straight after, without asking for approval, with a commit after every big step ("complete the development plan and after it finishes dont ask me for approve immediately start the development and also commit after every big step"). So the points that were to be confirmed were chosen as recommended (section 5), marked as chosen during the build, not approved by the user. All of stages 2 to 12 were built the same day, each committed, not pushed. Progress: section 14; the results of each stage: section 15.

## 1. Where things are

1. Decisions and their reasons: [development-plan-ml-layer.md](development-plan-ml-layer.md), sections 4 (ML1–ML12), 5 (choices of how), 5.1 (the contract), 6 (examples), 7 and 8 (fields and text steps), 9 (failure cases), 13 (tests), 14 (stages).
2. Lorica: `../ids-model`. The model is `data/processed/model/baseline-v6/model.joblib` (SHA-256 `9656e95e…5874`). Its Python is `.venv/bin/python` (Python 3.14.3, Unicode 16.0.0, scikit-learn 1.9.1, joblib 1.6.0, numpy 2.5.3, scipy 1.18.1). Run it with `-I`.
3. The Go prototype that matched Python's scores exactly (section 3.1 of the decision plan) is kept in [tools/ml-prototype/main.go](../../tools/ml-prototype/main.go), with a build tag so it is not built. It holds MurmurHash3, the column index, the radix sort and the exact order of addition.
4. Lorica's data for the equality check (stage 5):

   | File | What | Requests |
   | --- | --- | --- |
   | `data/processed/model/training-set-v6/val-requests.jsonl.gz` | Validation, as field lists (`fields`: [location, name, value]) | 30,000 |
   | `data/processed/model/baseline-v6/val-scores.jsonl.gz` | Its scores: `score_C`, `top_location_C`, `top_value_C`, `path_rule` | 30,000 |
   | `data/processed/model/training-set-v6/test-requests.jsonl.gz` | The injected test on 81 unseen sites, field lists | see its manifest |
   | `data/processed/common/<set>-v1/requests.jsonl.gz` | Whole requests: `request_target`, `headers`, `body`, `meta.encoding` | per set |
   | `data/processed/common/<set>-fields-v1/fields.jsonl.gz` | The same requests split by `split_fields.py` | per set |
   | `data/processed/model/baseline-v6/eval/scores-<set>.jsonl.gz` | `score_C`, `top_location_C` by `sample_id`; `path_rule` is null here | atrdf 459,049; csic-2010 97,065; ecml-pkdd-2007 50,116; modsec-logs 61,036; modsec-wp 27,686; srbh-2020 907,813 (1,602,765 in all) |

   The field lists test the scoring alone; the whole requests test the splitter too. Neither file holds the deserialization rule's answers: the exporter must write them (section 4, stage 2).

## 2. How the code changes (from reading it on 17 December)

1. `internal/analysis.Run(rules, apps, req, app)` returns `(*engine.Result, *profile.Result)` and has 6 callers: `cmd/ids-offline/main.go:226`, `internal/live/analyze.go:50`, `internal/dashboard/tester.go:461`, `sandbox_run.go:395`, `analyse.go:546` and `:769`. Proposed: `Run(l Layers, req, app) Outcome`, with `Layers{Rules, Apps, ML *ml.Layer}` and `Outcome{Rules, Profile, ML}`, so one more layer does not mean one more parameter everywhere.
2. `record.Wanted(req, res, prof)` and `builder.build` in `internal/record/build.go`, and `Recorder.Add`/`AddWith` in `recorder.go`, take the outcome instead; `Wanted` adds "ML found something".
3. `result.AlertBy` and `result.NewAnalysed` in `internal/result/result.go` gain the ML layer. Proposed meaning, to confirm with the user: `found_by` lists each layer whose own condition is met whatever its mode (rules: the inbound score exceeded; response rules: the outbound score exceeded; profile: a finding; ml: the score over the threshold or a side rule's hit); `alert_by` is the part of it whose mode alerts. So `found_by` always holds `alert_by`.
4. `record.DecidedBy` constants (`record.go:43`) gain "rule and ML layers" and "rule, profile and ML layers". `record.Schema` stays 1: the new fields add, they do not change a meaning.
5. `record.Counts` gains `ml_scores` (and `ml_try_scores` for ML12) per application. `record.Engine`, which every request record repeats, gains only the model's name ("lorica 6"); the full facts of the model go into the start record.
6. `config.Product` (`internal/config/config.go`) gains the policy's `ml` section; `Machine` gains `models`. Proposed default, so installed machine files need no edit: the folder `models` beside `rule_sets` when the machine file names `rule_sets`, else `<policy folder>/../models` as for rule sets (`prepareFormat1`). `Fingerprint` adds the package's `model.json`, which holds the SHA-256 of every file.
7. Profiles (`internal/profile/profile.go`, `fileJSON`) gain `ml`: mode, threshold, exceptions.
8. Changes (`internal/dashboard/control.go`): new kinds for an application, beside `kindMode` and `kindException`: the ML mode, the ML threshold, an ML exception and its removal; whether an analyst may propose them is to decide (today `analystKinds` holds rule exceptions only). Globally: the model and the try model (ML12).
9. Masking (`internal/record/mask.go`): map an ML field to a CRS-like place (cookie → `REQUEST_COOKIES:name`, header → `REQUEST_HEADERS:name`, query and form → `ARGS:name`, JSON → `ARGS:json.path`, referer parts → `REQUEST_HEADERS:Referer`) and reuse `secretLocation` and the clean-up pass. Every cookie value is secret already.
10. The dashboard menu is in `internal/dashboard/web/templates/layout.html`; the Model page goes in the Rules group, after Rules. Routes are in `server.go`.
11. Install: `install/install.sh` puts `share/rule-sets` under `/usr/local/share/ids` and keeps old rule sets on update (lines 225–238); models need the same treatment. `tools/release.sh` copies the rule sets and their licences.
12. Golden files: `internal/record/testdata/request-record*.json` (`-update`), `internal/alerts` and `internal/mcpserver` testdata. Masking tests: `FuzzSecretsAreMasked` (`internal/record/fuzz_test.go`), `TestNoSecretReachesTheDashboard` (`internal/dashboard/secrets_test.go`).

## 3. Port details checked on 17 December 2026

Each was run in Lorica's Python 3.14.3 and in Go 1.26. Go's standard library differs in every row, so each needs code of our own; tables come from Python through the exporter (generated Go files, committed, with the Python and Unicode versions they came from).

| Step | Python (Lorica) | Go's standard library | What the port does |
| --- | --- | --- | --- |
| HTML entities, `a&#1;b` | `ab`: invalid code points are removed | `a\x01b` | Follow `html.unescape`: its `_invalid_charrefs`, `_invalid_codepoints` and the `html5` entity table, generated |
| Percent-decoding, `%E3%80A` | `�A`: one U+FFFD per maximal invalid part | ranging gives `��A` | A UTF-8 decoder with Python's "replace" rule |
| Percent-decoding, `%C3é%A9` | `�é�`: each ASCII run decoded apart | — | Split as `_generate_unquoted_parts` does |
| `urlsplit(" http://a.b/p\tq?x=1#f")` | strips leading space, removes tab, CR, LF: path `/pq` | `url.Parse` fails | Port CPython 3.14's `urlsplit` |
| JSON numbers, `1e5`, `1E2`, `123456789012345678.0` | `100000.0`, `100.0`, `1.2345678901234568e+17` | `100000`, `100` | Python's float `repr`; integers keep their digits exactly (`12345678901234567890`) |
| JSON `NaN`, `Infinity`, `1e400` | accepted (`1e400` → `Infinity`) | rejected | A JSON reader of our own for `body_kind` and the leaves |
| JSON duplicate keys `{"a":1,"b":2,"a":3}` | `{a:3, b:2}`: first place, last value | — | Same order rule |
| Lower case | 1,460 code points change; `İ` gives two (`i̇`); final sigma by context | Unicode 15.0; `İ` → `i`; no final sigma | Generated table plus Python's `Final_Sigma` rule (cased and case-ignorable sets) |
| White space (`\s`, `isspace`, `strip`) | the same 29 code points for all three | different set | Generated set: 0x9–0xD, 0x1C–0x1F, 0x20, 0x85, 0xA0, 0x1680, 0x2000–0x200A, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000 |
| `\w` in the deserialization rule's .NET name | Unicode letters and digits | RE2 `\w` is ASCII | `[\p{L}\p{N}_]` in str patterns; bytes patterns stay ASCII |

Found in Lorica's code, beyond the decision plan:

1. The path rule normalises with version 2, not the model's 3 (`path_rules.match` calls `mf.normalize(path)` with the default `NORM_VERSION = 2`). It runs on the one `path` field only, with no `min_chars`, and gives the first of 23 patterns that matches.
2. A value is too short when `len(value.strip()) < 3`, with Python's white space (row above). The base64 text is a second entry of the same field, kept only when it is not short either.
3. The distinct key is (location, value before normalisation). Entries come in field order, each value followed by its base64 text; with equal scores the later entry wins (`FieldTable.request_scores`).
4. Field order: the path, the query pairs, the body's fields, then the headers in order, with the cookie pairs and the Referer's parts at their header's place (`Splitter.split`).
5. An alarm is `score > threshold` (strictly greater), and a request with no scored field is never one (`NO_FIELD = -1e9`).
6. The base64 tokens are the distinct matches sorted by length, longest first, then by the token text, top 3. The deserialization rule takes the top 3 of each text form before it skips tokens already seen, so a seen token still uses a place.
7. The deserialization rule walks pickles with `pickletools.genops` on the first 65,536 bytes: the opcode table and each argument reader's failure cases (for example `stringnl` needs quotes, `decimalnl_short` needs an integer) must be ported, generated from `pickletools.opcodes`. Any failure, or no `STOP`, is "not parsed".
8. For a str, `urllib.parse.unquote_to_bytes` encodes it as UTF-8 first (the deserialization rule's `url-bytes` form). A value of code points up to 0xFF is encoded as Latin-1 for the `raw` byte form, otherwise as UTF-8.
9. The exact arithmetic (as the prototype has it): n-gram counts as float32; the L2 norm as the square root of a float64 sum of squares; each value `float32(count / norm)`; products and sum in float32, in ascending column order (n-grams, then location, then passes, then `float32(log1p(raw length) / 8)`); then `float64(sum) + bias`. The raw length is the entry's value in code points, before normalisation.
10. Lorica's requests are text decoded with one encoding per request (`meta.encoding`); the IDS decodes each part apart (choice 3). For the equality check, rebuild the bytes with the request's encoding. A Latin-1 request whose part happens to be valid UTF-8 may then differ; if the check finds such cases, explain them in the notes rather than copy Lorica's whole-request rule. Also: Go's JSON reader turns a lone surrogate escape into U+FFFD where Python keeps a surrogate. The harness must read Lorica's files with that in mind.

## 4. Packages and files

| Package or folder | What | Stage |
| --- | --- | --- |
| `internal/ml` | The contract (section 5.1 of the decision plan), the engine registry, packages: reading `model.json`, the SHA-256 check, the request vectors; the layer: main model, try model, mode, budget, exceptions, threshold | 2, 6 |
| `internal/ml/pytext` | Python's text functions: `str.lower` with final sigma, white space, `strip`, `urllib.parse.unquote` with "replace", `unquote_to_bytes`, `html.unescape`, UTF-8-else-Latin-1, length in code points; generated tables; `testdata/cases.jsonl` (5,050 cases from Python) | 3 |
| `internal/ml/lorica` | What Lorica's engine and rules share: the normalisation (versions 2 and 3), the base64 text, the minimum length; the splitter on `httpmodel.Received` (`body_kind`, a JSON reader with Python's rules, `urlsplit`, the order of fields); `testdata/split_cases.jsonl.gz` (8,279 cases from Lorica's `Splitter` and `json.dumps`). It was named `fields` in the first version of this plan; the rules need the normalisation too, so one package holds both | 3, 4 |
| `internal/ml/ngramlr` | The engine `ngram-logreg`: settings, hashing, score, explanation, its own field and rule vectors | 3 |
| `internal/ml/rules` | The sensitive-path rule (patterns from the package) and the deserialization rule (pickle, Java, .NET, PHP, node) | 4 |
| `tools/ml-export` | Python, run with Lorica's venv and `-I`: `export.py` writes the package; `gen_tables.py` writes the generated Go files and the `pytext` cases; `gen_split_cases.py` writes the splitter cases; `rules_dump.py` writes the two rules' answers for a whole set | 2–5 |
| `tools/ml-check` | Go: the equality check of stage 5 on Lorica's data | 5 |
| `models/lorica-6/` | The package, committed (ML9, ML10) | 2 |

Generated Go files start with `// Code generated by tools/ml-export/gen_tables.py; DO NOT EDIT.` and name the Python and Unicode versions they came from (3.14.3, 16.0.0).

## 5. Choices made during the build

The user asked not to be asked (status line). These follow the recommendations; each can be changed later.

1. `found_by` lists every layer whose own condition is met, whatever its mode: `rules` (the inbound score exceeded), `response rules` (the outbound score exceeded), `profile` (a finding), `ml` (the score over the threshold in force, or a side rule's hit). `alert_by` is the part whose mode makes alerts, so `found_by` always holds `alert_by`. `found_by` is written only when it is not empty.
2. Analysts may propose an ML exception and an application's ML threshold, as they propose rule exceptions and settings; the ML mode, the model and the try model are an admin's, as the profile mode is.
3. The models folder: the machine file's `models`; without it, `models` beside the machine file's `rule_sets`; without either, `<policy folder>/../models`, as for rule sets. An installed machine file names `/usr/local/share/ids/rule-sets`, so it finds `/usr/local/share/ids/models` with no edit.
4. `engine.model` in every request record is only the model's name and version (`lorica 6`); the start record gets an `ml` section with the model's facts. This keeps request records small.
5. An ML exception always skips its field; the decision plan's example had `"skip": true`, which is left out as it can't be anything else.
6. A masked explanation is `"masked": true` with no `grams` and `"excerpt": "[masked]"`, so `grams` is always a list when present.
7. The request vectors, which hold whole requests and are committed with the package, come only from the three test sets whose licences allow it: SR-BH 2020 (CC0), the 30-day ModSecurity logs and ModSec-WP (both CC-BY-4.0, credited in `model.json`'s `licences`). CSIC 2010 and ECML/PKDD 2007 have no licence and ATRDF is for local use only (Lorica's `data/raw/DATASETS.md`); the repository is public, so a push would have published them. Stage 5 still compares all six sets in full, on this machine only.

## 6. Formats

### 6.1. The record's `ml` section

```json
"ml": {
  "model": "lorica 6",
  "mode": "alert",
  "score": 10.8108,
  "threshold": 1.2164,
  "exceeded": true,
  "field": { "location": "query", "name": "id" },
  "grams": [["'", 6.333], [" ", 1.178]],
  "excerpt": "1' or '1'='1",
  "rules": [
    { "rule": "path", "name": "vcs" },
    { "rule": "deser", "format": "java", "check": "object classdesc", "decoding": "base64", "field": { "location": "cookie", "name": "x" } }
  ],
  "skipped": [{ "location": "cookie", "name": "mq" }],
  "inspected": "complete",
  "try": { "model": "lorica 7", "score": 9.1, "threshold": 1.3, "exceeded": true, "field": { "location": "query", "name": "id" }, "rules": [] }
},
"found_by": ["rules", "ml"]
```

1. `score` is absent when no field was scored; `exceeded` is then false.
2. `field.base64` is true when the score came from the base64 text of the field.
3. `inspected` is `complete` or `partly inspected`, with `reason` for the second; the request then also has an issue in `analysis.issues` (`part`: `ml`) and is counted as incomplete.
4. `masked`: section 5, item 6.
5. The `ml` section is in every request record of a run with an ML layer, below the threshold too (ML4).

### 6.2. The start record and `counts`

1. `start.ml`: `{ "model": "lorica 6", "engine": "ngram-logreg", "sha256": "<model.json>", "threshold": 1.2164, "mode": "monitor", "max_chars": 262144, "try": { … } }`.
2. `counts.ml_scores`: per application (`none` for no application) `{ "from": -4, "width": 0.25, "bins": [40 numbers], "under": 0, "over": 0, "unscored": 0 }`; `counts.ml_try_scores` the same for the try model.

### 6.3. Settings

1. Policy: `"ml": { "model": { "name": "lorica", "version": "6" }, "mode": "monitor", "max_chars": 262144, "try": { "name": "lorica", "version": "7" } }`. Without `ml` there is no ML layer and nothing changes in any output. `mode` is the mode of requests of no application and of applications that give none; default `monitor`.
2. Profile: `"ml": { "mode": "alert", "threshold": 1.5, "exceptions": [{ "location": "cookie", "name": "mq", "paths": ["/shop/*"], "reason": "…" }] }`. `location` is one of the model's locations; `name` is required except for `path` and `body-raw`.
3. Machine file: `"models": "/folder"` (section 5, item 3).

### 6.4. Changes

| Kind | Reach | Fields of the change | Who |
| --- | --- | --- | --- |
| `ml_mode` | An application | `mode`: off, monitor, alert, or "" for the policy's | Admin |
| `ml_threshold` | An application | `ml_threshold`: a number of -1,000 to 1,000, or none for the model's | Analyst proposes |
| `ml_exception` | An application | `ml_exception`: location, name, paths; `reason` | Analyst proposes |
| `ml_exception_remove` | An application | `ml_exception`: location, name, paths | Admin |
| `ml_model` | Global | `name`, `version`; both empty turns the layer off | Admin |
| `ml_try` | Global | `name`, `version`; both empty ends the try | Admin |
| `ml_default_mode` | Global | `mode` | Admin |

The preview of `ml_threshold`: for 1 hour, 24 hours and 7 days, how many requests of the application the threshold flags. At or above the threshold in force the count is exact, from the records (every such request has one). Below it, it comes from the histograms and is given as a range, since a bin is 0.25 wide.

As built (stage 7): the preview's `ml_threshold` is `{ "application", "model", "from", "to", "periods": [{ "period": "1h", "scored", "now", "low", "high", "exact" }] }`: `scored` the application's requests the model scored (histograms of the runs of the same model), `now` those over the threshold in force (records), `low` and `high` those over the new one, equal and `exact` when it is not lower. Every change's preview also works the ML layer into its alert counts (`internal/dashboard/preview_ml.go`): under each setting a record is found by the ML layer when the mode for its application is not `off` and its score is over the threshold in force or a side rule hit, on a field no exception skips; `alerts_removed_by_ml` and `alerts_added_by_ml` count the alerts only the ML layer makes. A record without an `ml` section, or of another model, counts as unchanged, and `untested` says what the records can't tell: a new layer or model, the layer starting for an application, a lower threshold, and a new exception on a record's top field.

### 6.5. Alerts and MCP

1. `ids-alerts` events gain `found_by` and `ml`: `{ "model", "score", "threshold", "location" }`, never the name, grams or excerpt in the summary form; the `record` form carries the record as it is.
2. `ids-mcp`: the record tools show `ml` through the token's view, the excerpt cut as `matched` is (`internal/dashboard/view.go`); `propose_change` and `preview_change` gain the kinds of section 6.4 that the token may propose; the triage prompt says how to read an ML finding.

## 7. Stage 2: the module and the package

1. `tools/ml-export/export.py LORICA OUT`:
   - checks `model.joblib` against Lorica's `manifest.json` before loading it;
   - writes `weights.f32` (the coefficients as float32, little-endian), `path-rules.json` (`path_rules.PATTERNS` and `RULE_VERSION`), `model.json` (decision plan 6.5 with section 6 here), and `vectors.jsonl.gz`;
   - vectors: kind `field` (location, value, normalised text, passes, base64 text, score), kind `request` (the bytes of method, target, headers and body; Python's fields; score, top field, path rule, deserialization rule), kind `rule` (value; path answer; deserialization answer), and one `about` line (Python, Lorica commit, seed, counts).
   - Fields are chosen to cover each row of section 3 and each location; requests come from the licensed test sets (section 5, item 7), only those whose every part decodes the same alone as with the request's encoding (section 3, item 10).
2. `internal/ml`: `Manifest`, `Open(dir) (*Package, error)`, `Register(Engine)`, the request-vector check (every engine must reproduce them through `Model.Score`); engine-specific vectors are checked by the engine's `Load`.
3. Tests: a fake engine of another shape (a request score with no single field) through the contract; a package with a wrong SHA-256, an unknown engine, an unknown setting, a failing vector: each refused with its message (decision plan section 9).

## 8. Stage 3: the engine `ngram-logreg`

1. `pytext` per section 3, with tests from the `norm` vectors and the cases of section 3.
2. Normalisation version 3 (decision plan section 8), the base64 text, then the score with the arithmetic of section 3, item 9, and the column sort of the prototype.
3. The explanation: for each distinct n-gram, weight × count / norm; the 8 highest above zero; the excerpt is 200 bytes of the normalised text around the first place of the strongest n-gram, cut at character boundaries.
4. `Load` reads `settings`: it refuses any other normalisation than 3, feature version other than 2, n-gram range, hash size or location list that does not fit the weights' count.
5. Tests: all `norm` and `field` vectors; a benchmark on the validation fields.

## 9. Stage 4: fields and rules

1. `lorica.Split(rec *httpmodel.Received) []Field` per decision plan section 7 and section 3 here, with a depth limit on JSON (deeper than 512 is `body-raw`) as Python would fail there.
2. `rules.Path` from `path-rules.json` (normalised with version 2, section 3, item 1); RE2 patterns, Python's `$` checked against the vectors.
3. `rules.Deser` per section 3, items 6–8, with the pickle opcode table generated.
4. The engine's `Score`: split, skip by `Options.Skip`, score distinct entries in order until the budget, the side rules on every field, the result.
5. Tests: the `request` and `rule` vectors; a fuzz test of `Split` and `Score` (no panic, time bounded by the input's size).

## 10. Stage 5: equality

`go run ./tools/ml-check -lorica ../ids-model -package models/lorica-6`: the field lists of validation and the injected test against `val-scores` (score, top location, top value, path rule); the six sets' whole requests against `eval/scores-<set>` (score, top location); `rules_dump.py` answers for the deserialization rule on the six sets. It prints counts and the first differences of each kind. Pass: decision plan section 13, item 3. The results go into section 15 as a note.

## 11. Stage 6: into the analysis

1. `config`: `Product.ML`, `Machine.Models`, `ModelsDir`; the fingerprint adds `model.json` of the main and try packages; checks of the section (section 6.3).
2. `profile`: the `ml` section, its checks and `CheckMLException`.
3. `ml.Layer`: built from the product; `Evaluate(req, app)` gives the outcome with mode, threshold in force, exceptions, try.
4. `analysis.Run(Layers, req, app) Outcome`, and its 6 callers; programs open the layer where they load the rules (`ids-offline`, `ids-live` with its `Use` on reload, the dashboard's test tab, sandbox, analyse files and preview).
5. `record`: `ML` section, `FoundBy`, `Wanted`, `AlertBy`, `DecidedBy`, start record, counts histograms, masking, `NewEngine` with the model's name; `result.Analysed` the same for `ids-offline -json` and the test tab; `-show-values` shows the excerpt and grams unmasked.
6. `ids-config check` prints the model, its version and threshold, and the try model.
7. Docs: `records-format.md`, `policy-format.md`, `profile-format.md`.
8. Tests: golden records with and without ML (without ML byte for byte as before); `FuzzSecretsAreMasked` and `TestNoSecretReachesTheDashboard` with ML; `ids-offline` tests with a policy that has `ml`; a live test through `internal/live`.

## 12. Stages 7 to 10

1. Stage 7: the kinds of section 6.4 in `control.go` (`appKinds`, `globalKinds`, `analystKinds`, `checkChange`, `apply`), the threshold preview, the change log's texts; `ids-live -watch` picks them up through the fingerprint.
2. Stage 8, the dashboard (ML11): the alert page's ML card; the alerts list's `found_by` column and filter; the Overview's ML numbers for applications in `monitor`; an application's Settings (mode, threshold with preview, exceptions); the Engine page's model line; the Test tab and Sandbox (the ML result; a mix turns ML on or off and tries a threshold); the Model page (`/model`, `GET /api/model`): facts from `model.json`, the histogram of the period, `found_by` counts, and the try comparison. `tools/spacing-check.js` and one batched browser round.
3. Stage 9: `internal/alerts` (`Event.FoundBy`, `Event.ML`), `docs/alerts/alerts-format.md`; `internal/mcpserver` (`appChangeKinds`, `globalChangeKinds`, view, prompt), `docs/mcp/mcp-server.md`; their golden files.
4. Stage 10: `tools/release.sh` copies `models/` to `share/models/` and the training data's licences note; `install.sh` installs `share/models`, keeps older models on update as it keeps rule sets, removes them on uninstall; the Fedora and Debian containers.

## 13. Stages 11 and 12

1. Stage 11: decision plan section 15: the lab through Caddy (`lab/lab.sh equality` with an ML policy), speed with ML on and off, the CSIC and ModSec-WP comparison again with the IDS's own layer, `go vet`, the full suite, the race tests alone.
2. Stage 12: `context.md`, the main plan (a new section 11), `project-history.md`, the index, the decision plan's progress. Before any public release, the warning of the decision plan's note 1.

Rules for the work (from `CLAUDE.md` and earlier sessions): test runs use `-records <scratch folder>`, never the repository's `records/`; the dashboard race tests run alone (about 22 minutes); commit after every stage, as the user asked, without pushing; warn before anything that publishes the IDS or the model further.

## 14. Progress

| Stage | State |
| --- | --- |
| 1. The plans | Done 17 December 2026 |
| 2. The module and the package | Done 17 December 2026 |
| 3. The engine `ngram-logreg` | Done 17 December 2026 |
| 4. Fields and rules | Done 17 December 2026 |
| 5. Equality | Done 17 December 2026: 1,662,765 of 1,662,765 requests equal |
| 6. Into the analysis | Done 17 December 2026 |
| 7. Changes and the threshold preview | Done 17 December 2026 |
| 8. The dashboard | Done 17 December 2026 |
| 9. Alerts out and MCP | Done 17 December 2026 |
| 10. Release, install and containers | Done 17 December 2026 |
| 11. Full checks | Done 17 December 2026 |
| 12. The documents | Done 17 December 2026: `context.md`, the main plan's section 11.56 and status table, `project-history.md` section 4.25, the index, the decision plan's progress |

## 15. Notes from the work

1. Stages 2 to 4, 17 December 2026. Stages 3 and 4 were built together, as the request vectors need the splitter, the rules and the engine at once. Results:
   - `ml.Open("models/lorica-6")` passes: every file against its SHA-256, 3,689 of 3,689 field vectors (normalised text, passes, base64 text and score within 1e-6), 1,058 of 1,058 rule vectors (65 path, 993 deserialization) and 1,381 of 1,381 request vectors (score, top field, 70 path-rule and 7 deserialization hits). It takes about 0.5 s, once per process.
   - Before the licensed-sets change (section 5, item 7) the same code passed all 1,142 request vectors of the six sets, ATRDF's JSON requests included.
   - `pytext`: 5,050 of 5,050 cases equal to Python. The splitter: 8,279 of 8,279 cases equal to Lorica's `Splitter` and `json.dumps` (3,261 requests, 3,000 of them random mixes, with the edge cases of JSON numbers and keys, Referers that `urlsplit` refuses, cookies and content types; 5,018 floats).
   - Refusals tested: a wrong SHA-256, an unknown engine, an unknown field in `model.json`, an unknown setting, normalisation 2, feature version 1, header option A, another hash size or location list, a cut that does not add up, a failing request vector, a file outside the folder, no vectors, a bad histogram, a bad name. A weight changed by 0.5 on the column of "e" is caught by 2,434 of 3,689 field vectors.
   - A fake engine of another shape (a score from the number of headers, no single field) goes through the contract unchanged.
   - Fuzz tests of the splitter, the rules and `Score` ran 20 s each with no failure.
   - Speed, one goroutine on this machine: 114 µs per field vector, 280 µs per request vector (the prototype: 0.31 ms per request on the validation requests).
2. Stage 5, 17 December 2026: `go run ./tools/ml-check -lorica ../ids-model -package models/lorica-6 -deser <scratch>/deser.jsonl.gz` gave PASS in 2 min 24 s on 4 cores. `tools/ml-export/rules_dump.py` wrote Lorica's deserialization answers first (96 s); its output holds values of the unlicensed sets and stays in a scratch folder.

   | Part | Requests | Equal in every check |
   | --- | --- | --- |
   | Validation, field lists against `val-scores` (score, top location, top value, path rule, deserialization rule) | 30,000 | 30,000 |
   | Injected test, field lists; rates against `eval/manifest.json` (false alarms 0.0039, detection 0.9925, swap false alarms 0.0036, path rule 0.0000 / 0.0000 / 0.0025: all six equal) | 30,000 | 30,000 |
   | CSIC 2010, whole requests: the IDS's split against Lorica's fields, then score, top location, path rule, deserialization rule | 97,065 | 97,065 |
   | SR-BH 2020 | 907,813 | 907,813 |
   | ECML/PKDD 2007 | 50,116 | 50,116 |
   | ModSecurity logs | 61,036 | 61,036 |
   | ModSec-WP | 27,686 | 27,686 |
   | ATRDF (13,921 deserialization alarms among them) | 459,049 | 459,049 |

   No request of the six sets decodes differently alone than with the request's encoding, so none was counted apart (section 3, item 10). The pass of decision plan section 13, item 3 holds: every score within 1e-6, the same top field, the same rule hits, none on the other side of the threshold.
3. Stage 6, 17 December 2026. The layer runs in `ids-offline`, `ids-live` (also on a reload), `ids-config check`, and the dashboard's test tab, sandbox, Analyse files and its preview; the mixes of the sandbox and of Analyse files stay rules only until stage 8. Results and choices:
   - Records without an `ml` section in the policy are byte for byte as before: the three older golden files did not change. `request-record-ml.json` pins a record with the layer in `alert` (score, field, grams, excerpt, the path rule's `vcs`, `found_by`, `decided_by`, `engine.model`).
   - Masking of the explanation (ML6) is wider than section 5, item 6 said: besides a secret place, the explanation is masked when the field, as Lorica's splitter gives it, holds a secret value of the request as received, and when the splitter does not give the field at all. The model reads a value decoded, lower-cased, with runs of spaces made one and from base64, and the clean-up pass does not know those forms of a secret; a test shows a token in an unsplittable Referer that the old rule would have shown.
   - `TestNoSecretReachesTheDashboard` runs with the layer too (at least 4 of its 7 explanations masked); `FuzzSecretsAreMasked` ran 60 s and 40 s with the layer, no failure.
   - `TestLiveMatchesOffline` runs with the layer in `alert`: 1,437 requests, 1,156 records, the same through the socket as from the files; the layer found something in 857 of them.
   - `ids-offline` prints a line per request (`ml lorica 6: score …, threshold …: ALERT (ml); field query q`), and grams and excerpt only with `-show-values`; its JSON has `ml` and `found_by` per request and `startup.ml`.
   - The budget counts each distinct value once, as the model scores it once; a value longer than 2,048 characters counts 2,048 (the cut).
4. Stage 7, 17 December 2026: the seven kinds of section 6.4 in `internal/dashboard/control_ml.go`, with their texts for the change log ("ML threshold 2.5 for csic-shop", "The model skips cookie JSESSIONID on /tienda1/* for csic-shop"); checking a change opens the model packages, so a missing package or one that fails its vectors is refused when the change is added. The ML threshold, the modes and the model are broad changes for access tokens (MC4), and an ML exception without paths. Tests: every kind applied and taken back to the files byte for byte, the refusals, the analyst's kinds, and the preview of ten changes on records with ML sections and a histogram.
5. Stage 8, 17 December 2026: the dashboard (ML11).
   - What was built:
     - An alert's page: the ML score beside the rules' score, "Found by", and the ML card (model, mode, score against the threshold, field, the try model, the excerpt with its strongest pieces marked, and what each piece adds to the score).
     - The alerts list: the `found_by` filter (`rules`, `ml`, `both`), its chip, and a "Found by" column. Both show only once a record has an ML section, so a dashboard without the layer looks as before. An older record without `found_by` gets it from its score, its outbound score and its profile findings.
     - The Overview: an ML card (found by the layer, the alerts it made, those the rules did not find, with a link to them), and the Found by column in Latest alerts.
     - An application's Settings tab: the ML mode, the threshold with its preview, and the exceptions. Settings: the model, the try model and the default mode, with the models of the models folder to choose from (`ml.List` reads their manifests unchecked; adding the change checks the package).
     - The Engine page: the model line, and each application's ML mode.
     - The Test tab and the sandbox: the ML result. A mix turns the layer on (`ml`) and may try a threshold (`ml_threshold`), as `alert` for every request; Analyse files runs it too.
     - The ML model page (`/model`, `GET /api/model`, a viewer's): the found-by counts, the histogram of the period's scores on a log scale with the threshold, the try comparison, the facts and licences of `model.json`, and each application's mode, threshold and exceptions.
   - A scratch run: 390 requests (300 normal, 90 attack variants) went through `ids-offline -replay` with `lorica 6` in `alert` and a copy named `lorica 7` (threshold 1.6) as the try model. It wrote 74 records: 37 found by both, 19 by the layer alone, 18 by the rules alone. The try comparison gave 55 found by both, 1 by the model alone, 0 by the try model alone. A threshold of 0.5 for the application gave, over 24 hours, 56 over the threshold now and 57 to 59 after the change.
   - The browser round found three things, now fixed:
     - The histogram's tooltip said "1 requests".
     - The line under the threshold preview's table touched it; the preview now keeps 8 px above its table and 16 px under it.
     - On the Overview an alert of the layer alone showed score 0 and no groups, with nothing saying what found it; Latest alerts now has the Found by column.
   - The Found by column takes 7.5rem from the list. The request keeps 136 px at 1440 (about 7rem of text, the aim in `app.css`) and 232 px at 1920. At 1366 the list scrolls in its frame, as it did before (its minimum width is 1,100 px).
   - `tools/spacing-check.js` (with `/model` added): 26 pages in 3 views, no findings.
   - Tests:
     - `TestList`.
     - `TestMLInTheLists`: the filter, the overview, the engine page and the model page's counts, on records with and without ML sections.
     - `TestMLSettingsAndModelAPI`.
     - `TestSandboxML`.
     - The settings answer has `ml` (the models folder and its models) also without a layer, as Settings starts the layer from it; the MCP's `global_settings.json` golden file has it, with the test's folder written `MODELS`.
     - The token route tests: 63 API routes, 52 open to tokens with `GET /api/model`. `docs/mcp/mcp-server.md` says so; section 8 of `docs/dashboard/dashboard-state.md` has the mix's two fields.
6. Stage 9, 17 December 2026: the alerts sent out and the MCP server.
   - `ids-alerts` (`internal/alerts`):
     - The summary form has `found_by` and `ml`: `model`, `score`, `threshold`, `exceeded`, `location`, and `rules`, the side rules that hit, each once. `exceeded` and `rules` were added to section 6.5's four fields, because an alert of a side rule alone would otherwise say nothing of why. The field's name, the excerpt and the pieces of text are never in it.
     - CEF puts `found_by` in `cs6`, the model in `cs5`, the score and threshold in `cfp1` and `cfp2`, and a sentence in `msg`. `cs5` and `cs6` hold a health event's check and state; `cs3` was tried first, but it already holds the link, which the golden file showed. The test now checks that no custom field appears twice.
     - An alert of the ML layer alone has the CEF signature `ml`. The chat text gets a line "ML lorica 6: score 4.35 over the threshold 1.22, in query".
     - AO12's steps cut `ml.excerpt` with the texts, and leave out `ml.grams` and `ml.skipped` with the lists.
     - Events of records without an ML section are byte for byte as before: the older golden files did not change. `testdata/ml.txt` pins an alert found by both and one of the layer alone, in the three forms.
   - `ids-mcp` (`internal/mcpserver`):
     - `get_alert` and `test_request` give `ml` and `found_by`. The field's name, the excerpt and the pieces (`text`, `adds`) are under `ml.from_request`, as every text the sender chose is, and cut at 256 bytes as a matched value. `list_alerts` takes `found_by` (`rules`, `ml`, `both`) and gives `found_by` and `ml_score` on the rows of records with an ML section.
     - `get_application` gives the application's ML settings (model, mode and whether it is the application's own, the threshold in force, the exceptions, the locations an exception may name). `engine_status` gives the newest run's model.
     - `preview_change` and `propose_change` take the seven kinds, with the arguments `ml_threshold`, `location`, `field_name` and `version`. `preview_change` gives `alerts_removed_by_ml`, `alerts_added_by_ml` and the threshold's counts by period, and advises an `ml_exception` before a threshold. The dashboard decides which role may propose which kind, as for the other kinds.
     - The server's instructions, the triage prompt and `propose_change`'s description say how to read and correct an ML finding.
     - The tool lists grew from 82, 79 and 36 KB to 96, 93 and 42 KB (admin, analyst, viewer), as the output schemas of `get_alert` and `test_request` hold the ML types.
   - Tests:
     - `TestMLForms`, `TestMLFound`, `TestMLFit` (alerts).
     - `TestMLTools` (MCP), on the shop's dashboard given the layer: r1's section, the filter, the previews, the proposals by role, nine refusals (a filter value, a broad change without `broad`, an analyst's `ml_mode`, a missing location, a wrong argument, a threshold out of range, two kinds of the wrong reach, an unknown model) and a test.
     - `TestMLMappers`.
     - r1 of the MCP tests now has an ML section whose excerpt comes from the injected note, and `TestFromRequestAndCuts` checks that its text is found only under `from_request`.
7. Stage 10, 17 December 2026: the release, the installer and the containers.
   - `tools/release.sh` copies each package of `models/` to `share/models/`. `tools/ml-licences` opens each package as the IDS does (every file against its SHA-256, the vectors), and the release stops when one does not open. It writes `licenses/ML-models.txt`: each model, its source (Lorica, baseline-v6, its commit), its data, and each source of its training data with its licence, modsec-learn's "none" among them.
   - `install.sh` places `share/models` in `/usr/local/share/ids/models`, beside `rule-sets`, which is the models folder when the machine file names none, so the starter machine file needs no change. On an update it keeps older packages, as it keeps rule sets: a policy may still name one. An uninstall removes them. A package never changes under the same name and version, so an update restarts nothing for it.
   - `docs/install/install.md`: the folder in the layout table, and the update.
   - An archive built with `-working-tree` (52.4 MB; 0.4.0 was 46.1 MB, the model's weights compress little) went through 27 checks in the Fedora 44 and Debian 13 test containers with systemd, all passing on both:
     - a new install places the four files as the archive has them, 0644 `root:root`, in the manifest, with the licence note;
     - with the policy's `ml` section added, `ids-config check` as `ids-live` opens the installed model, `ids-live` starts a run with it, and `ids-offline` as `ids-live` scores a request;
     - the dashboard's models folder is the installed one, it lists `lorica 6` without an error, and the Model page has its facts;
     - an update keeps an older package and its manifest line, keeps `lorica-6`, and restarts nothing;
     - an uninstall removes the packages and keeps the policy.
   - The first Fedora run failed one check: the script put the Model page's JSON inside single quotes, and the model's data text has "Lorica's own". The check was rewritten, and a new container passed all 27.
   - The test archive and the containers were removed afterwards. No release was made, and nothing was published.
8. Stage 11, 17 December 2026: the full checks (decision plan, section 15). Run on this machine (WSL2, 4 CPUs, Intel i5-9400F); the lab with `LAB_PLAIN_PORT=8444`, as the installed dashboard holds 8443.
   - The lab: `lab/compare` now also compares `alert_by`, `found_by` and the whole ML section of each record. `lab/lab.sh build` writes `csic-ml.json`, a copy of the CSIC shop's policy with lorica 6 in `alert` mode, its profile beside it. A new scenario, `lab/lab.sh ml`, runs the two checks below.
   - Equality without ML (`lab/lab.sh equality`): the 396 CSIC requests give the same 162 records live as offline, as before.
   - Equality with ML: the same 168 records live as offline, the ML section included. In both: 168 records with an `ml` section; 55 found by ML, all 55 alerts by ML (alert mode), 19 alerts by ML alone; 6 hits of the path rule.
   - Speed, 396 requests × 10 through Caddy on kept connections, ML off and on, twice each. ids-live's CPU is measured during the replay and 3 seconds after. CPU is per request analysed:

     | At a time | ML | Median | 99th percentile | ids-live CPU per request | Analysed of 3,960 |
     | --- | --- | --- | --- | --- | --- |
     | 1 | off | 1.03 ms, 1.03 ms | 2.93 ms, 2.88 ms | 1.785 ms, 1.790 ms | 3,960, 3,960 |
     | 1 | on | 1.03 ms, 1.08 ms | 3.39 ms, 4.13 ms | 2.106 ms, 2.141 ms | 3,960, 3,960 |
     | 8 | off | 2.02 ms, 1.90 ms | 6.73 ms, 6.37 ms | 1.822 ms, 1.794 ms | 1,795, 1,823 |
     | 8 | on | 2.00 ms, 1.92 ms | 6.12 ms, 6.38 ms | 2.076 ms, 2.093 ms | 1,681, 1,715 |

     - The ML layer costs ids-live about 0.25 to 0.35 ms of CPU per request, 14 to 20 % more.
     - The requests' median through Caddy does not change. The analysis is not in the request's path (the copier sends a copy).
     - One at a time, the 99th percentile rose by 0.46 and 1.25 ms. No CPUs were pinned (`LIVE_CPUS`), so ids-live shares the 4 CPUs with Caddy, the test application and the replay; that sharing is the likely cause, but this run does not tell.
     - Eight at a time is more than ids-live's 2 workers analyse, so its queue drops the rest (T7), as in the lab's earlier timing runs. With ML, 6 % fewer requests were analysed (1,681 and 1,715 against 1,795 and 1,823), and the gap records count the rest.
   - The comparison of the decision plan's section 3.6 again: plain CRS at level 1 with lorica 6 on (`configs/crs-first-engine.json` and an `ml` section), with `ids-offline -json` on the 97,065 CSIC 2010 and 27,686 ModSec-WP requests of that section, paired by name with Lorica's saved scores:
     - Every count of both tables is the same: CSIC normal CRS 3,480, ML 22, either 3,496, both 6; attacks 8,801, 7,190, 10,636, 5,355; ModSec-WP normal 1,361, 43, 1,381, 23; attacks 17,640, 17,213, 17,814, 17,039.
     - Request by request: 0 changed their CRS answer from the run of section 3.6, 0 their ML answer (model or path rule) from Lorica's, and 0 have a score more than 1e-6 from Lorica's.
     - The deserialization rule, not in Lorica's score files, flagged no request of either set that the model and the path rule had not.
   - A browser round: stage 8's round covered every page that changed; stages 9 to 11 changed none.
   - The Go checks, one after another, nothing else running: `go vet ./...` reports nothing; `go test ./...` passes, 32 packages in 136 s; the race tests pass, each group alone: the 29 other packages with tests together (426 s), `internal/engine/operator` with `-short` (142 s), `internal/engine` (2,791 s), `internal/dashboard` (1,434 s).
