# Development plan: a standard configuration format

Written: 6 December 2026, at the user's request of the same day: "lets think about how to standartize the configuration of waf we are right now just configuring ourselfs normally if we use this waf on real life how it should be how other waf solutions make this". The IDS's configuration grew one field at a time, as each plan needed one. This plan gives it the shape the established WAFs share. The six decisions were proposed in the conversation as C1–C6 and approved by the user on 6 December 2026 ("lets go i approve the decisions"). Here they are Q1–Q6, because C1–C8 already name the choices of [development-plan-marks-users.md](../dashboard/development-plan-marks-users.md).

## 1. What was checked first (6 December 2026)

1. How other WAFs are configured. AWS WAF, Azure WAF, Cloudflare, NGINX App Protect, open-appsec, Fastly's Next-Gen WAF and CRS's own documents were read. There is no industry standard file for a WAF's configuration; each product has its own. But they share one shape:
   1. A policy is an object of its own, attached to sites. Where logs go and how the machine runs are kept apart from it (AWS keeps logging, with its redacted fields, as a separate resource from the web ACL).
   2. The rule set is named with a version (AWS `Version`, Azure "DRS 2.1", a Cloudflare ruleset ID), never with file paths. AWS keeps a version until it is changed.
   3. Every change sits on top of the rule set and never edits it: rule action overrides (AWS), overrides by rule, tag or category (Cloudflare), exclusions for a rule, a rule group or the whole set, with the advice to use the smallest scope (Azure), a scope-down statement that narrows which requests a group sees (AWS).
   4. One rule can run as "count" while it is tried (AWS Count, an action per rule in Azure); CRS 4 has `detection_paranoia_level` for a whole level.
   5. A mode for the whole policy: Detection or Prevention (Azure), Not Blocking by default (Fastly), detect-learn (open-appsec).
   6. A version of the file's format: open-appsec's `v1beta1` and `v1beta2`.
   7. Upgrading the rule set: Azure resets rule states, actions and rule exclusions when a new rule set version is chosen in its portal; AWS silently ignores an override that names a rule the group doesn't have.
   8. Standards that do exist: SecLang (ModSecurity, Coraza, our engine), CRS's conventions (paranoia levels, `crs-setup.conf` as the base, plugins with rule ids 9,500,000–9,999,999 kept for them), and OpenAPI, from which NGINX App Protect builds an allow list.
2. Our configuration today (`internal/config/config.go`, `internal/engine/config.go`, `internal/profile/profile.go`):
   1. One JSON file per IDS, such as `configs/lab-site.json`: `files` (19 paths), `exclude` (rule ids, each with a reason, left out when the rules are loaded), `paranoia_level`, `own_rules`, `request_body_limit`, `applications`, `require_profile`, and the machine's settings `records` (folder, file size, files kept, full requests, secret names, age) and `live` (socket, workers, queues, frame size).
   2. One profile per application: `mode` (`monitor` or `alert`), `paranoia_level`, the allow list, and `exceptions`: a CRS setting, a rule skipping variables, or a rule off, each with a reason. Rules of files 901 and 949 can't be excepted.
   3. The CRS files are never changed: `coreruleset-4.30.0/` is as it was in the first commit.
   4. All three configurations of the repository (`crs-first-engine.json`, `csic-shop.json`, `lab-site.json`) list the same 19 files: `crs-setup.conf.example`, then the 18 `REQUEST-*.conf` files in name order. `testdata/crs-tests.json` adds `crs-test-setup.conf`, CRS's test settings, right after `crs-setup.conf.example`.
   5. The CRS version in the records comes from the rule files themselves (`SecComponentSignature`, `OWASP_CRS/4.30.0`).
   6. The fingerprint (`Product.Fingerprint`) covers the configuration file's bytes, every rule file, the own-rules file, the level and every profile. So today a change of the records settings also starts a new run.
   7. `ids-live` reads its configuration every 3 seconds and takes it when the fingerprint changes (W13); a new records folder or a new `live` section waits for a restart.
   8. The dashboard writes the configuration through pending changes (W1–W26): the level, `exclude`, `files`, the body limit, `require_profile`, `records`, `live`, applications and own rules for every application; the profile's exceptions, mode, level, hosts and paths for one.
3. Where we are already ahead of most: every exception has a reason; exceptions are checked against the real rules when the configuration loads (`profile.NewSet`); changes go through approval with versions and undo; every record carries the fingerprint of the configuration that made it.

## 2. Decisions

Each was proposed in the conversation with its reason, and approved by the user on 6 December 2026.

Q1. The policy apart from the machine. What the IDS detects (the rule set, the level, the exceptions, own rules, the body limit, applications) is the policy. Where records go and how `ids-live` runs (`records`, `live`) are the machine's settings, in a file of their own. A policy can then run on several machines, and be read or reviewed without any machine's folders in it.

Q2. The rule set by name and version. The policy says `"rule_set": { "name": "owasp-crs", "version": "4.30.0" }` instead of 19 paths, and the engine loads the same files in the same order. The CRS files are not changed, as today; only how the configuration points to them changes. An upgrade becomes one change, from "4.30.0" to the new version.

Q3. A format version in every file, `"format": 1`, and a converter for the files of today.

Q4. Exception scopes. An exception may name a rule (as today), a group of rules (a CRS file) or a CRS tag; and apply everywhere, to one application (as today), or to one application's paths. The smallest scope that fixes a false positive is the one to use, as Azure advises.

Q5. Trying a rule. A rule, group or tag may be "tried": it runs and its findings are recorded, but its points don't count, so it never makes an alert by itself. For a new rule after an upgrade, or a rule turned back on.

Q6. An upgrade report. Before a new rule set version is used, a report lists the exceptions that point at rules that are gone or changed, the new rules, the rules the engine can't run, and the settings no rule reads any more. Nothing is changed by itself.

Later, not in this plan: profiles built from an OpenAPI file, and exception packages for known applications, like CRS's plugins.

## 3. The files of format 1

The policy, such as `configs/lab-site.json`:

```json
{
  "format": 1,
  "rule_set": { "name": "owasp-crs", "version": "4.30.0" },
  "paranoia_level": 1,
  "exceptions": [
    { "rule": 901320, "off": true, "reason": "Persistent collections (initcol) are not implemented." },
    { "group": 933, "off": true, "reason": "None of the applications runs PHP." },
    { "tag": "platform-windows", "try_out": true, "reason": "Turned back on; tried for two weeks first." },
    { "setting": "max_num_args", "value": "500", "reason": "Every application takes long forms." }
  ],
  "own_rules": "../own-rules/lab-site.conf",
  "request_body_limit": 13107200,
  "applications": [ { "name": "lab-site", "hosts": ["localhost"], "profile": "../profiles/lab-site.json" } ]
}
```

The machine file, such as `configs/lab-site.machine.json`:

```json
{
  "format": 1,
  "policy": "lab-site.json",
  "rule_sets": "..",
  "records": { "dir": "../records", "max_file_mb": 10, "keep_files": 10, "full_requests": false, "secret_names": [] },
  "live": { "socket": "/run/ids-live/copies.sock", "workers": 4 }
}
```

A profile's exception, with Q4's paths and Q5's try-out:

```json
{ "rule": 942100, "paths": ["/search"], "skip": ["ARGS:q"], "reason": "The search box takes SQL words." }
```

1. The rule set (Q2). The engine looks for the folder `coreruleset-<version>` in the machine's `rule_sets` folder, which is the policy folder's parent when no machine file names it, as the repository is laid out today. It loads `crs-setup.conf.example`, the policy's `setup` files if any (`"rule_set": { ..., "setup": ["crs-test-setup.conf"] }`, relative to the policy), then every `rules/REQUEST-*.conf` in name order, with the own rules right before the 949 file as today. The folder's `SecComponentSignature` must be `OWASP_CRS/<version>`, or the policy doesn't load. Response rules (files 950–980) stay out, as today (K8). `files` is not part of format 1.
2. Exceptions (Q4, Q5). The policy and the profiles have the same `exceptions`, each with exactly one of `rule`, `group`, `tag` or `setting`; with a rule, group or tag, exactly one of `off`, `skip` or `try_out`; and always a `reason`. `paths` is only in a profile. A group is a CRS file by its number (933 for `REQUEST-933-APPLICATION-ATTACK-PHP.conf`); a tag is a CRS tag as the rules write it (`attack-sqli`, `language-php`, `platform-windows`). Rules of files 901 and 949 are never touched by a group or a tag, and a group or tag that touches no other rule is an error. `skip` takes a rule or a tag, as `SecRuleUpdateTargetById` and `SecRuleUpdateTargetByTag` do.
3. The policy's own exceptions apply to every request, of every application and of none. A rule, group or tag `off` there is left out when the rules are loaded, like `exclude` today, so a rule the engine can't run can still be put aside. A setting there is where every request starts; an application's own setting wins.
4. Try-out (Q5). A tried rule runs as usual; its findings are recorded with `"try_out": true`, and the points it adds are taken back after it runs, so it is never counted in the score. The records format gains that optional field within schema 1.
5. Paths (Q4). A profile exception with `paths` applies only to requests whose decoded path fits one of them; the patterns are those of the profile's header checks (exact, or ending in `/*`). A path with a `.` or `..` part fits no exception's paths, as it fits no endpoint today. The pattern matcher alone would let `/search/*` fit `/search/../admin`, which the application resolves to `/admin`, so without this rule a request could reach an exception meant for another page.

## 4. Choices made in this plan

The decisions settle what is built; these settle how. Each was the recommendation; the user approved all 13 as recommended on 6 December 2026 ("approve all").

1. The codes are Q1–Q6, since C1–C8 are taken (the introduction).
2. The machine file names its policy (`"policy"`), the way `dashboard.json` names `ids_config`. `ids-live -config` and `ids-offline -config` take a machine file or a policy alone; a policy alone writes records only with `-records`, as today. The dashboard's `ids_config` may name either.
3. A machine file is called `<name>.machine.json` and sits beside its policy in `configs/`.
4. The machine file is not part of the fingerprint, so a change of the records settings no longer starts a run with a new fingerprint. `ids-live` watches both files: a policy change is taken as today; a machine change takes the records settings with a new run and keeps the fingerprint, and a new folder or `live` section still waits for a restart.
5. Rule sets are found as `coreruleset-<version>` in the machine's `rule_sets` folder, by default the policy folder's parent (section 3, item 1).
6. Extra setup files, such as `crs-test-setup.conf` for the CRS tests, are listed in `rule_set.setup` and load right after `crs-setup.conf.example`.
7. Files without `format` are format 0 and are read for good, converted in memory, so old files and every version the dashboard keeps for undo still load. The dashboard writes each file in the format it has. A file is converted only by a person, with the new command `ids-config convert`, which writes the policy and the machine file and says what moved where. A format newer than the program knows is refused with that reason.
8. One shape for exceptions, in the policy and in the profiles (section 3, item 2). In format 1 the policy's `exclude` becomes `exceptions` with `off`, and the policy may have settings for every application.
9. A group is a CRS file's number; a tag is a CRS tag; `paths` use the header checks' patterns, and a path with `.` or `..` parts fits none of them; files 901 and 949 are never touched.
10. Try-out works at every scope: a rule, a group or a tag, for the policy, an application or its paths. Its findings are marked and never counted.
11. The upgrade report is a command, `ids-config upgrade -to VERSION FILE`, and the preview of the dashboard's pending change of the version; it never changes a file by itself. Without a second CRS version on this machine, it is tested with a made-up "next version" in `testdata/`, a few files copied and changed.
12. `ids-config` is a new small program with three commands: `convert`, `check` (loads a policy or machine file and its profiles, and says what is wrong) and `upgrade`.
13. The repository's tracked configurations (`configs/crs-first-engine.json`, `configs/csic-shop.json`, `testdata/crs-tests.json`) are converted in the last stage; the user's untracked `configs/lab-site.json`, which the user's dashboard runs on, is converted only when the user says so.

## 5. Stages

1. The plan: this document, the main plan's section 11.46, `context.md`, the documents' index.
2. Format 1, read: `format`; the policy and the machine file (Q1); `rule_set` (Q2); the policy's `exceptions` with rules `off` and `skip` at load; format 0 read and converted in memory; `ids-config convert` and `check`; `ids-offline` and `ids-live` take either file, and `ids-live` watches both. Every format-0 file keeps its fingerprint.
3. Scopes (Q4): groups, tags and paths in exceptions; settings for every application; the engine's tuning per path.
4. Try-out (Q5): the engine takes a tried rule's points back; findings marked `try_out`; the score and the alert without them; the start record says which rules are tried.
5. The dashboard: it writes format 1 (the machine file for `records` and `live`, `rule_set` instead of `files`), and still format 0 for such files; it shows and makes the new exceptions (group, tag, paths, try-out) through the change path; tried findings shown apart in the alerts and records.
6. The upgrade report (Q6): `ids-config upgrade`, and the preview of a version change in the dashboard.
7. The close: the format documents (a new `docs/engine/policy-format.md`; `profile-format.md` and `records-format.md` updated), the repository's tracked configurations converted (choice 13), `context.md`, the main plan's section 11, `docs/project-history.md`, a browser round in a sandbox.

Work goes one stage at a time. The user decided on 6 December 2026: "start and go stage by stage and after step finishes notify me": the stages follow each other without a pause, and the user gets a notification on the phone when each one finishes. Nothing is committed unless the user asks (context.md, section 4).

## 6. Checks

1. `gofmt -l .`, `go vet ./...`, `go test ./...`; `go test -race` for the packages changed, run alone (the dashboard's race run takes about 5 minutes).
2. Nothing changes for files of today. Before stage 2, the standard runs are measured with `ids-offline` and temporary records folders: the CRS tests with `testdata/crs-tests.json`, the 1,000 CSIC requests with `configs/crs-first-engine.json` and `configs/csic-shop.json`, the attack variants with a copy of `configs/lab-site.json`. Their outputs and the four fingerprints must stay the same after every stage.
3. A converted file gives the same analysis: each standard run with its configuration converted to format 1 has the same findings, scores and alerts; only the fingerprint differs, since the file's bytes differ.
4. Each new exception has a test that it changes only what it names: a group off takes only that file's rules, a tag only the rules with that tag, a path only requests on that path, and 901 and 949 never. A request to `/search/../admin` or `/search/./x` gets no exception of `/search/*`.
5. A tried rule's findings are recorded, and the score is the score without them.
6. The upgrade report, run on the made-up next version, lists exactly what was changed in it.
7. Test runs use temporary folders and copies, never the user's `records/` or `configs/lab-site.json`.

## 7. Progress

| Stage | Status |
| --- | --- |
| Decisions Q1–Q6 | Approved by the user on 6 December 2026 |
| Choices 1–13 | Approved by the user on 6 December 2026, all as recommended |
| 1. The plan | Written 6 December 2026 |
| 2. Format 1, read | Done 6 December 2026, not committed |
| 3. Scopes | Done 6 December 2026, not committed |
| 4. Try-out | Done 6 December 2026, not committed |
| 5. Dashboard | Done 6 December 2026, not committed |
| 6. Upgrade report | Done 6 December 2026, not committed |
| 7. Close | Done 6 December 2026, not committed |

## 8. Notes from the work

Stage 2, 6 December 2026:

1. Measured first, with `ids-offline -json -show-values` and temporary records folders (section 6, item 2). The CSIC requests were made with `tools/csic_to_examples.py --records ../ids-model/archive/data/http-mini/requests.jsonl`: the file has moved in `ids-model`, and the script's default path no longer finds it.

   | Run | Requests | Flagged | Fingerprint |
   | --- | --- | --- | --- |
   | CRS tests, `testdata/crs-tests.json`, level 4 | 5,072 | 4,623 | `sha256:7bbffa9b…` |
   | CSIC, `configs/crs-first-engine.json` | 1,000 | 272 | `sha256:bae5dfdf…` |
   | CSIC, `configs/csic-shop.json` | 1,000 | 172, with 319 profile findings | `sha256:bb5ded7a…` |
   | Attack variants, a copy of `configs/lab-site.json` with its profile and own rules | 1,300 | 799, with 6 profile findings | `sha256:c5c0e5c9…` |

2. `internal/config` reads both formats into one `Product`. A file with `"policy"` is a machine file (`IsMachine`); it names its policy, and its `records`, `live` and `rule_sets` start at its own folder. A policy of format 1 must have `rule_set` and must not have `files`, `exclude`, `records` or `live`; a file of format 0 must not have `rule_set` or `exceptions`; a machine file must be of format 1 and name a policy of format 1; a format above 1 is refused, saying a newer program wrote it. `Product` knows its `Path`, `MachinePath` and `RuleSetDir`.
3. The rule set (Q2): `coreruleset-<version>` in the machine's `rule_sets`, or in the policy folder's parent. The version must look like `4.30.0` (an optional `-rc1`), so it can't name another folder (`../x` is refused). The files are found as section 3, item 1 says, with absolute paths; the fingerprint takes only their names and contents, so the paths don't change it. The engine refuses files whose `SecComponentSignature` is not `OWASP_CRS/<version>` (`engine.Config.Signature`).
4. A policy's exceptions in this stage: a rule `off` becomes an exclusion, left out at load as `exclude` was, and any rule can be put aside so, as before (901320 and the others the engine can't run); a rule's `skip` changes the rule at load, as `SecRuleUpdateTargetById` does (`engine.Config.Skips`), and an application's skip of the same rule adds to it. A skip that changes nothing is a note (`RuleSet.Notes`), as it is for an application. A setting is refused until stage 3. The missing-reason message now says "say why this exception is right", without "for the application", since a policy uses it too.
5. The machine file is not in the fingerprint (choice 4): `Product.MachineState` is the hash of its bytes, and `ids-live` takes the configuration again when the fingerprint or that state changes, with a new run. Given a policy of format 1 alone, `ids-live` names the machine file to start with, unless `-socket` and `-records` are given.
6. Profiles accept `"format"`: 0, left out, or 1.
7. `ids-config` (choice 12), with `check` and `convert`; `upgrade` comes in stage 6. `convert` (`config.Convert`):
   1. It names the rule set only when `files` is one: `crs-setup.conf.example` of a folder `coreruleset-<version>`, setup files, then every `REQUEST-*.conf` of that folder in name order. Otherwise it says what differs (a file left out, one after the rules, another order) and converts nothing.
   2. It keeps the keys in their order, with `rule_set` and `exceptions` in the places of `files` and `exclude`; `records` and `live` go to `<name>.machine.json`, which is written only when there is something for it.
   3. Before writing, it reads the result back and compares what it loads with the old file: files, exclusions, skips, level, own rules, body limit, records, live and applications.
   4. It keeps the old file as `<name>.json.format0`, refuses to overwrite anything, holds the dashboard's lock on the configuration (`.<name>.json.lock`) while it writes, and stops if the file changed meanwhile. `-print` writes nothing.
8. Nothing changed for files of today: after the stage, the four runs give the same fingerprints, findings, scores, start records and counts as before. Copies of the four configurations converted with `ids-config convert` give the same findings, scores, start records and counts; only their fingerprints differ, since the files do (`sha256:310428f2…`, `sha256:ca3176b2…`, `sha256:afefa326…`, `sha256:cc511f08…`).
9. Tests: `TestFormat1Policy`, `TestMachineFile`, `TestFormat1Errors` (20 files that must be refused, each checked for its own message), `TestProfileFormat`, `TestConvert`, `TestConvertMachine`, `TestConvertRefuses` in `internal/config`; `TestConfigSkips` and `TestConfigSignature` in the engine; `TestTakesAChangedMachineFile` in `ids-live`, which fails without the watcher's change; `TestConvertAndCheck`, `TestConvertKeepsWhatIsThere` and `TestUsage` in `ids-config`, on the real CRS folder through a link in a temporary folder.
10. Left for stage 5: the dashboard reads either format, but writes only format 0. No file in use is of format 1 yet (choice 13).
11. The checks passed: `gofmt`, `go vet ./...`, `go test ./...`; `go test -race` for `config`, `profile`, `ids-config` and `ids-live`; and for the engine, run alone with `-timeout 60m`, which took 1,294 seconds.

Stage 3, 6 December 2026:

1. The engine: `Config` gains `ExcludeScopes` (the rules of a CRS file or with a tag, left out when the rules are loaded; named `Scoped` until stage 4 used the same `Scope` type for try-out), `TagSkips` (variables every rule with a tag skips, as `SecRuleUpdateTargetByTag` does) and `Settings` (TX values every request starts with). Each touches only CRS request rules outside files 901 and 949, never a setup file or an own rule. A group or tag that leaves out no rule, a tag skip on no active rule, and files 901 and 949 are errors. `RuleStatus` gains `Tags` and `By` ("group 933", "tag platform-windows"). The settings are checked as an application's are (`checkSetting`, shared with `NewTuning`).
2. The policy's exceptions (`internal/config`): a rule `off` is left out as before; a group or tag `off` goes to `Scoped`; a rule's `skip` to `Skips`; a tag's `skip` to `TagSkips`; a setting to `Settings`, from the same list of settings a profile may change. `paths` is refused there. Stage 2's refusal of settings is gone.
3. A profile's exceptions: the form check takes one of setting, rule, group and tag; `off` or `skip`; a group only `off`; a group number from 100 to 999 and not 901 or 949; a tag without spaces or quotes; `paths` only with a rule, group or tag, each exact or ending in `/*`, without `{name}`. Groups and tags become the rules they name when the application set is made, and `ExceptionStatus.Rules` counted them (stage 5 made it `RuleIDs`, the rules themselves). A group or tag whose rules are all excluded, or all above the level, gets a note, as a single rule does. Two exceptions for the same thing with the same paths are an error; a rule may have one exception without paths and others with.
4. A tag's `skip` skips a variable only in the rules of the tag that look at it. One note says when none does, instead of one note for each rule of the tag.
5. Paths: `App.TuningFor(path)` returns the application's tuning with the exceptions whose paths fit. A tuning is made the first time a set of fitting exceptions is seen and then kept; a profile may have at most 64 exceptions with paths. Each one is checked with the rest of the application's exceptions when the set is made, so none can fail later. `analysis.Run` uses it, so `ids-offline`, `ids-live` and the test tab all apply it. The sandbox's mixes are not application exceptions and are unchanged.
6. Which paths get no path exception is stricter than section 3, item 5: besides a `.` or `..` part, also such a part before a `;` (as Tomcat reads `/..;/`), a backslash (as IIS reads it), and an encoded dot, slash or backslash left after the one decoding (`%252e`). Such a request is checked as if the path exceptions were not there, which is the safe side.
7. The startup report writes "group 933 off" and "tag attack-sqli skips ARGS:q on /search"; `ids-config check` adds a line "Off: group 933, 29 rules" for each group or tag of the policy.
8. The records format is unchanged. A rule left out by a policy's group or tag has the exception's reason in the start record; an application's exceptions there carry the new fields when they are used.
9. The standard runs (`out/s3`, `out/s3f1`): every format-0 file gives the baseline's results and fingerprints, and the converted copies give the same results as in stage 2.
10. Left for stage 5: the dashboard reads only rule exceptions in four places: the preview's tunings (`preview.go`), the sandbox's proposals (`sandbox_propose.go`), the rules table's exception column (`query.go`) and a rule's page (`apps.go`). Group, tag and path exceptions are not shown or counted there yet.
11. Tests: `TestScopedExclusions` in the engine; `TestGroupAndTagExceptions`, `TestPathExceptions` (with `/api/../admin`, `/api/..;/admin`, `%5C` and `%252e`), `TestUnsafeForPaths` and `TestTuningForAtOnce` in `internal/profile`; `TestPathExceptions` in `internal/analysis`, which fails without the change to `analysis.Run`; `TestCheckScopedExceptions` in `ids-config`; four more refused policies in `TestFormat1Errors`.
12. The checks passed: `gofmt`, `go vet ./...`, `go test ./...`; `go test -race` for `profile`, `analysis`, `config`, `result` and `ids-config`; the engine's race run, alone, done once with stage 4's engine changes, which include these: it passed in 1,505 seconds (stage 3's own run was stopped when stage 4 changed the engine again).

Stage 4, 6 December 2026:

1. The engine: `Config` gains `TryOut` (rules with the reason) and `TryOutScopes` (groups and tags, as for `ExcludeScopes`); `TuningSpec` gains `TryOut` for an application; `Match` and `RuleStatus` say when a rule is tried out.
2. A tried chain runs as usual, and then everything it changed is put back: every TX variable it set (the scores of every level, the category scores such as `tx.sql_injection_score`, flags, captures), and its `ctl` actions (rules or variables taken out, the body reader) are not applied. Its `skipAfter` is not followed. So the request is analysed as if the rule were off, and the rule's findings are added, marked. This is more than section 3, item 4 and stage 4 asked for (the points it adds): CRS's attack rules also add to the category scores and set flags that later rules read, and those must not count either.
3. Only a rule that logs is tried. A rule that logs nothing, such as a paranoia level's gate (942011, with `skipAfter`), runs as usual when its group is tried; otherwise trying group 942 at level 1 would run the rules of levels 2 to 4.
4. `off` wins over try-out: a rule the policy tries out can be turned off by an application. An application's tried rules add to the policy's.
5. The policy: a rule's `try_out` goes to `TryOut`, a group's or tag's to `TryOutScopes`. An excluded rule cannot be tried out; a rule, group or tag tried out twice, and a group or tag that tries out no rule, are errors.
6. A profile: `try_out` with a rule, a group or a tag, with or without paths. A group is `off` or `try_out`; only a rule or a tag skips.
7. The outputs: a finding of the results and of the records has `"try_out": true`; the start record's rules have `try_out` and `try_out_reason` for the policy's tried rules, and an application's are among its exceptions ("tag attack-sqli tried out" in the startup report). `ids-offline`'s text writes "(tried out, not counted)" before the message; `ids-config check` writes "Tried out: N rules". A request whose only findings are tried out still gets a record, so they can be seen; it is not an alert.
8. The records format stays schema 1, with the optional fields of item 7; the golden record of `TestLineFormat` is unchanged, and the dashboard reads records without refusing unknown fields.
9. The standard runs (`out/s4`, `out/s4f1`) are unchanged. End to end, the converted lab policy with the tag `attack-sqli` tried out (`out/s4try`): the same 279 SQL findings in 1,300 requests, all 279 marked; flagged requests went from 799 to 698 of 1,300; the start record lists 60 tried rules with the reason.
10. Left for stage 5: the dashboard counts tried findings like the others (how often a rule fired, the findings of an alert); stage 5 shows them apart.
11. Tests: `TestTryOut` in the engine (the scores, a category score, a flag, a capture and a `ctl` put back; a tried gate; off over tried; a tag; the errors), `TestTryOutException` in `internal/profile` (on one path, with the real CRS), `TestTryOutRecord` in `internal/record`, a tried rule in `TestCheckScopedExceptions`, two more refused policies in `TestFormat1Errors`.
12. The checks passed: `gofmt`, `go vet ./...`, `go test ./...`; `go test -race` for `profile`, `analysis`, `config`, `result`, `record`, `ids-config` and `ids-offline`; and, each alone, the dashboard (428 seconds) and the engine (1,505 seconds).

Stage 5, 6 December 2026:

1. Writing format 1: the dashboard's work has a policy and a machine file. `ids_config` may name either. The records and live settings go into the machine file; when `ids_config` names a policy alone, changing them is refused with what to do. A new key of the policy goes after `exceptions`, `rule_set` or `format`, and profile and own-rule paths are relative to the policy's folder. A format-0 file is written exactly as before: its lists of where a new key goes are unchanged.
2. In format 1 a rule off for every application (the existing `exclude` and `include` changes) is an exception of the policy, and a change of the rule files is refused: the rule set is named by version (stage 6 changes it).
3. Two new changes, `exception` and `exception_remove`: for an application into its profile, and for every application into a format-1 policy (format 0 refuses them). An analyst may propose an application's exception, as for a rule. There is one exception per thing named and set of paths; `rule_off`, `rule_skip` and `rule_on` still act on the rule's exception without paths. An exception is written with its keys in the order of the format documents: note, what it names, the change, paths, reason.
4. The Settings page in format 1: the rule set by version with its files, without check boxes; the rules off from the policy's exceptions; a card "Other exceptions for every application" (groups, tags, places skipped, rules tried out, CRS settings) with a form and Take back. When `ids_config` names the policy alone, the records and live cards say where those settings are.
5. An application's Settings tab: a card "Exceptions by group, tag or path", with a form that takes paths. The Rules tab: a rule's editor gains "Try out" and "Only on paths"; a rule's status shows "Tried out" (a badge with a dashed ring), the group or tag its exception comes from, and the exceptions on some paths; Fired shows "+N tried".
6. `ExceptionStatus` has `rule_ids`, the rules a group or tag covers, in place of stage 3's count. The start record's applications carry it, which is how the rules table and a rule's page know what a group or tag changes.
7. Tried findings apart: the store keeps them out of a record's rules, groups and places, so what fired, the top rules and an alert's causes don't count them, and in a list of their own. The record lists show them as outlined chips; the alert page in a section "Tried out, not counted"; the test tab marks them. Filtering records by a rule also finds those where it was tried out; the rules table and a rule's page count those as tried.
8. The preview loads the rules only when a configuration has a group or a tag, and keeps the last four by fingerprint, since the changes panel asks every 5 seconds. It works out groups, tags, paths and try-out. A record whose findings would only be tried out stays recorded. Ending a try-out shows the alerts it would add, since records keep a tried finding's severity. A path exception is matched on the record's path as recorded, not decoded, so for an encoded path the preview can show fewer alerts removed than the IDS would.
9. The sandbox's proposals expand groups and tags; exceptions on paths and rules tried out count as running.
10. A rule's page finds the rule's text in format 1: the file is looked up through the configuration reader, not the raw `files` list.
11. The converter wrote its files with a second newline at the end, so the dashboard's first change of a converted file also rewrote the machine file. It now writes as `jsonedit` does, and `TestConvert` checks that.
12. The browser round, in a sandbox dashboard (port 18502, its own state and records folders; the converted lab copy with the tag `attack-sqli` tried out as its IDS configuration; an admin): 17 screenshots. Found and fixed: the paths field's help line lifted it above its row; tried rules were cut off in the record list (now outlined chips); the preview said records with only tried findings would no longer be recorded; a rule's text was not found in format 1; "+N tried" broke over two lines; the Rules tab's own text of an exception knew only rules, and would have failed on a tried one; "tried out, not counted on /search" now reads "tried out on /search". Both kinds of change were applied through the page and written as format 1. A new `ids-offline` run on the changed copy flagged 696 of 1,300 requests, as the preview had said (698 before, 2 alerts removed). `tools/spacing-check.js`: 25 pages, 3 views, no findings.
13. Tests: `TestControlFormat1`, `TestControlExceptions`, `TestPreviewOfScopedExceptions` and `TestRulesShowScopedExceptions` in the dashboard.
14. The checks passed: `gofmt`, `go vet ./...`, `go test ./...` (one test of own rules failed first: a rule's file is now found through the configuration reader, which does not load that test's configuration; the raw file list is the fallback); `go test -race` of the dashboard, alone, in 464 seconds. Stage 5 did not change the engine.

Stage 6, 6 December 2026:

1. A new package, `internal/upgrade`, makes the report: it compares the policy's rule set with another version on the machine and changes nothing. It lists the files added and removed; the rules new, gone and changed (a rule is compared as parsed, with its chained rules, leaving out its position and its `ver` action, which every release changes); what the engine can't run in the new version (the new version loaded with the policy's rules off that it still has and no other exception, each error as the engine gives it); whether the policy as it is loads with the new version, with its applications; the exceptions of the policy and of the applications to look at (a rule gone or changed, a group or tag that covers another number of rules or none); and the settings that no file of the new version mentions any more (`tx.name` or `TX:name`).
2. `internal/config` gains `Product.WithVersion` (the same policy and machine file with another version, in memory), `RuleSetVersions` (the `coreruleset-<version>` folders beside the rule set's) and `ValidVersion`.
3. `ids-config upgrade [-to VERSION] FILE`: without `-to` it lists the versions on the machine; with it, it prints the report. It exits 0 when the report is made and 1 when it can't be (format 0, a version not on the machine, the version in use).
4. The dashboard: a change `rule_set` (every application, format 1), made from the Settings page's rule set card, which lists the other versions on the machine. Its preview has the upgrade report; in the part worked out from the records, the rules the new version no longer has stop finding, and a line says what the new and changed rules find needs requests. A version change is added even when the policy would not load with it, so that its report can say why; Apply is then disabled, and applying is refused, as for any change that does not load.
5. The made-up next version (choice 11) is not kept in `testdata/`: each test builds it in a temporary folder from the real 4.30.0 (`ver` and the signature changed to 4.31.0-test, one rule's id changed, one rule's message changed, file 944 removed, a rule with an operator the engine does not have, `max_num_args` renamed). Copies of the 19 files would add about 1 MB to the repository for the same test.
6. The sandbox copy with its next version, as the command prints it: the policy would not load (942999's operator, and group 944 off leaves out no rule); 2 new rules, 23 gone, 2 changed; 3 exceptions to look at (tag `attack-sqli` 60 rules to 61, group 944 22 to none, lab-site's tag `attack-rce` 67 to 54).
7. The browser round, in the sandbox dashboard with that next version beside its rule set: the rule set card lists 4.31.0-test, and the change is added from it. Three defects were found and fixed: adding the change was refused, as adding checks that the rules load (a version change is now added and checked when applied); the preview then showed only the load error, since the policy's group made it load the new rules first (it now gives the report alone, saying the records part is not worked out); and the report's banner ran the two load errors together (one line each now). Apply stays disabled. `tools/spacing-check.js`: 25 pages, 3 views, no findings.
8. Tests: `TestReport` in `internal/upgrade`; `TestUpgrade` in `ids-config`; `TestRuleSetVersionChange` in the dashboard, also through the server's preview.
9. The checks passed: `gofmt`, `go vet ./...`, `go test ./...`; `go test -race` for `upgrade`, `config` and `ids-config`, and the dashboard alone (469 seconds). Stage 6 did not change the engine.

Stage 7, 6 December 2026:

1. The format documents: a new [policy-format.md](policy-format.md), the contract for the policy, the machine file, format 0 and `ids-config`; [profile-format.md](profile-format.md) with `format` and the exceptions of groups, tags, paths and try-out; [records-format.md](../records/records-format.md) with the optional fields `try_out` of a finding, `try_out` and `try_out_reason` of the start record's rules, and the new fields of an application's exceptions, `rule_ids` among them.
2. The three tracked configurations were converted with `ids-config convert` (choice 13): `configs/crs-first-engine.json` and `configs/csic-shop.json`, each with its machine file for `records`, and `testdata/crs-tests.json`, a policy alone with its setup file in `rule_set.setup`. The backups the command wrote equalled the copies kept in `testdata/format0/` (with a README) and were removed, as were the lock files it left.
3. The tests that read a file of format 0 as written, or convert one, read those copies: the engine's (each copy resolved against the folder it came from), the profile's, the analysis's, `ids-config`'s, the upgrade report's, the dashboard's `idsCopy` and test tab, `ids-offline`'s applications, and the `jsonedit` round trip of the hand-laid-out files. The test of secrets in the dashboard loads the machine file, for its records settings.
4. `ids-offline` and `ids-live` default to `configs/crs-first-engine.machine.json`, so a run without `-config` writes records as before.
5. `lab/lab.sh` writes machine files for the shop's policy, by absolute paths, in place of copies with absolute file lists; both were checked with `ids-config check` and have the shop's fingerprint. The lab's own run (Caddy, `ids-live`) was not done again.
6. The standard runs on the converted files (`out/s7`): the CRS tests, the first engine and the shop give the baseline's results; their fingerprints are now `d42d1b77…`, `4563f98c…` and `295297fe…`. The lab run, on its own copy of format 0, kept its fingerprint.
7. `context.md`, `docs/README.md`, the main plan's section 11.46 and `docs/project-history.md` (step 4.19 and the timeline) are updated. The project history has no heading for its section 5 (5.1 follows 4.19); it was so before and is left as it is.
8. The final browser round, in a sandbox dashboard on a scratch copy of the converted shop (policy and machine file), with the records of the shop's run of item 6 and the three converted policies as the test tab's configurations: the Settings page in format 1, a rule's text, the test tab analysing with each configuration, no error on any page. `tools/spacing-check.js`: 25 pages, 3 views, no findings.
9. The checks passed: `gofmt`, `go vet ./...`, `go test ./...` on the converted files; `go test -race` for `ids-offline`, `ids-live`, `analysis`, `profile`, `jsonedit`, `upgrade` and `ids-config`, and, each alone, the engine (1,243 seconds) and the dashboard (427 seconds).
10. The user then said: "convert lab-site.json also and after that commit". `configs/lab-site.json` (not tracked) was converted with `ids-config convert`; the old file is kept beside it as `configs/lab-site.json.format0`. Its 1,300 lab requests give the same results before and after (799 flagged); the new fingerprint is `8db512fb…`. The dashboard's `ids_config` (in `~/.config/ids-dashboard/dashboard.json`) now names `configs/lab-site.machine.json`, and its binary in `~/.local/bin` was built again, since the one before could not read format 1; both old files are kept with `.before-format1`. The rebuilt dashboard, started once on a copy of its configuration with another port and state folder, read the policy, the machine file and the 5 rules off.

## 9. Sources

1. AWS WAF: [managed rule group override options](https://docs.aws.amazon.com/waf/latest/developerguide/web-acl-rule-group-override-options.md), [ManagedRuleGroupStatement](https://docs.aws.amazon.com/waf/latest/APIReference/API_ManagedRuleGroupStatement.md).
2. Azure WAF: [DRS rule groups and rules](https://learn.microsoft.com/azure/web-application-firewall/afds/waf-front-door-drs), [exclusion lists](https://learn.microsoft.com/azure/web-application-firewall/afds/waf-front-door-exclusion-configure).
3. Cloudflare: [configure the OWASP ruleset via API](https://developers.cloudflare.com/waf/managed-rules/reference/owasp-core-ruleset/configure-api).
4. NGINX App Protect: [configure policies](https://docs.nginx.com/waf/policies/configuration/), [external references (OpenAPI)](https://docs.nginx.com/waf/policies/external-references/).
5. open-appsec: [local policy file v1beta2](https://docs.openappsec.io/getting-started/start-with-linux/local-policy-file-v1beta2-beta).
6. Fastly Next-Gen WAF: [about rules](https://docs.fastly.com/en/ngwaf/about-rules).
7. CRS: [migrating from 3 to 4, configuration](https://coreruleset.org/20260406/migrating-crs-3-to-4-part-2-configuration/), [plugin mechanism](https://coreruleset.org/docs/concepts/plugins).
