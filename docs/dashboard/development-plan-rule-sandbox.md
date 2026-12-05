# Development plan: a rule sandbox on the Test tab

Written: 24 November 2026. Status: decisions X1–X16 taken by the user on 28 November 2026, each the recommended option; being built, stage by stage.

## 1. Why, and what was checked first (24 November 2026)

1. The user's request: the Test tab is "so pale". It should become "a little trying sandbox" for "every rule combination": rules added from the Rules tab, then requests tried against the mixed rules, "to see how they work". An extensive plan first.
2. What the Test tab does today (decisions S1–S5, N8, N9):
   - one request at a time, written as raw HTTP text or loaded from a built-in example, a CRS test (by rule) or an own rule;
   - it runs against all rules of one chosen configuration, at its level or another, with the pending changes of one object or as on disk;
   - the answer: the verdict, the score against the threshold, every finding with its matched value, the profile's findings, what the engine read, the answer as JSON. Nothing is kept.
3. What the engine already allows, without a change (`internal/engine/tuning.go`): a `TuningSpec` per request holds a paranoia level, TX settings that win over CRS's defaults (such as the threshold), variables a rule skips, and rules that do not run (`Off`). The same prepared rule set serves every tuning. A mix of rules can therefore be "the configuration's rules with every rule not in the mix switched off". That costs milliseconds per request instead of building a new rule set, which takes 217 ms and keeps 13.4 MB (C2 of the test tab plan).
4. What the engine does not have: a record of why a rule did or did not match. `EvaluateWith` keeps only the matches, the TX variables and the request read (`internal/engine/transaction.go`). Its loop is small (`runPhase`, `runChain`, `runRule`), so an optional trace is a contained change. The engine is shared by `ids-live` and `ids-offline`, so the change must leave their output and speed as they are.
5. Can CRS's rules be mixed freely? A scan of the 14 attack files (911–944, 286 detection rules: 160 at paranoia level 1, 85 at level 2, 32 at level 3, 9 at level 4) found only two detection rules that read a TX variable another detection rule sets: 922100 needs 922160, and 922150 needs 922140 (multipart header counters). Every detection rule depends on three kinds of rules that are not detection:
   - the setup rules (901), which set the thresholds, the allowed methods and the other settings;
   - the level gates (such as 942011–942018), which skip a file's rules above the level by `skipAfter`;
   - the score (949), which adds up `tx.inbound_anomaly_score_plN` and compares it with the threshold.
   So a mix is sound when these always run. Rule 905's common exceptions are of the same kind.
6. Requests that could come from the records: a record keeps the request line, three headers (User-Agent, Referer, Content-Type) and secrets masked as `[masked]`; all headers and the body only for alerts and only when `full_requests` is on (`docs/records/records-format.md`, R4). An alert loaded into the sandbox is therefore a request like the one sent, not the same one, and the plan must say so on the page.
7. Others offer this kind of tool:
   - Coraza lists a Playground, "a sandbox rule testing web interface" ([README](https://cdn.jsdelivr.net/gh/corazawaf/coraza@main/README.md));
   - the CRS sandbox answers a request with the rules that matched, at a paranoia level and on a backend chosen by header ([CRS docs](https://coreruleset.org/docs/6-development/6-4-using-the-crs-sandbox/));
   - Wazuh's dashboard has Tools › Ruleset test (`wazuh-logtest`): sample logs in, the decoders and rules that matched out, with a verbose mode for debugging a rule and sessions that keep the loaded rules ([Wazuh docs](https://documentation.wazuh.com/current/user-manual/ruleset/testing.html));
   - Elastic Security's rule preview runs a rule over a past time range before it is turned on, to see what it would have matched, without making alerts ([Elastic docs](https://www.elastic.co/docs/solutions/security/detect-and-alert/validate-and-test-rules)).
   None of them shows a mix of chosen rules side by side with the rules in use, or why each rule did not match; those two are what this plan adds.

## 2. Questions

Each question has options, the first one recommended. On 28 November 2026 the user took every recommendation at once: "okay do your recomendations and start the plan dont stop".

X1. Where the sandbox lives.

1. The Test tab grows into the sandbox. Its one-request test stays as it is today, as the first view; beside it, mixes of rules with sets of requests. The tab is renamed "Sandbox" in the navigation, and `/test` keeps working.
2. A new page, "Sandbox", beside an unchanged Test tab.
3. Inside Analyse files, as a third source of rules.

Recommendation: 1. The Test tab already has the configuration, the examples, the CRS tests and the own rules a sandbox needs; two pages would split them.

Decided by the user on 28 November 2026: 1.

X2. What a mix of rules can hold.

1. CRS rules (one by one, a whole attack file such as 942 "SQL injection", or every rule of a level), own rules as they are on disk, own rules waiting as pending changes, and draft rules written only in the sandbox (the own-rule form and its text, checked as own rules are, N4), never applied.
2. The same without draft rules.
3. CRS rules and own rules on disk only.

Recommendation: 1, with draft rules in a later stage. A draft rule is the quickest way to see a new rule beside CRS's before anyone proposes it.

Decided by the user on 28 November 2026: 1.

X3. What a new mix starts from.

1. A choice: the rules the IDS runs now (its configuration at its level, the mix then switches rules off and on), an empty mix, or one attack file.
2. Always the rules the IDS runs.
3. Always empty.

Recommendation: 1.

Decided by the user on 28 November 2026: 1.

X4. Paranoia levels in a mix.

1. Every rule in the mix runs, whatever its level; the rule shows its level, and the comparison (X9) says which ones the IDS would not run at its own level. The sandbox runs at level 4 with every rule outside the mix switched off, so the level gates let every chosen rule through and 949 counts every score.
2. The mix has a level, as a configuration has; a chosen rule above it does not run and is marked, with a button to raise the level.

Recommendation: 1. It is what "every rule combination" asks for, and the comparison keeps the IDS's own view in sight.

Decided by the user on 28 November 2026: 1.

X5. The rules that always run.

1. The setup rules (901), the common exceptions (905), the level gates and the score (949) always run and are listed apart, each with why; adding 922100 or 922150 adds the rule it needs, with a note.
2. The same, and an "expert" switch to turn them off too, with a warning that the score and settings may then be wrong.

Recommendation: 1. Without them no rule's answer means what it means in the IDS.

Decided by the user on 28 November 2026: 1.

X6. Adding rules from the Rules tab.

1. A checkbox on each row of the Rules page with a bar "Add 3 rules to the sandbox" (Carbon's batch actions), the same for a whole attack file, and "Add to the sandbox" on each rule's page; the bar asks which mix when there are several. The navigation shows the open mix and its count of rules.
2. Only "Add to the sandbox" on each rule's page.

Recommendation: 1.

Decided by the user on 28 November 2026: 1.

X7. Where mixes are kept.

1. On the dashboard's server, per user, in its state folder (`sandboxes/<user>.json`): several named mixes, each with its rules, settings and requests, seen only by that user; at most 20 mixes and 4 MB per user. This changes one thing the Test tab promised (C1): the requests a user saves in a mix are kept, in the state folder.
2. In the browser only: nothing kept on the server, lost in another browser or after clearing the site's data.
3. On the server, shared by every user.

Recommendation: 1. The dashboard is used from more than one device (home network and NetBird), and a request saved in a mix is the user's own choice to keep.

Decided by the user on 28 November 2026: 1.

X8. Requests in a mix.

1. A set of up to 50 requests per mix, each with a name and, optionally, what it should give: an alert, no alert, or these rules. Sources: written by hand, the built-in examples, the CRS tests of the rules in the mix (added with the rule if wanted), an own rule's written request (N9), an alert from the records (as close as its record allows, item 6 of section 1), and files of the example folder. The one-request view's request can be added to a mix.
2. One request at a time, as today.

Recommendation: 1. "To see how they work" needs attacks and normal requests side by side.

Decided by the user on 28 November 2026: 1.

X9. What a run shows.

1. A table of the mix's requests: for each, the score against the threshold, the alert, the rules that matched, and whether it gave what was expected; beside it the same request with the IDS's rules (the comparison: "your mix: 5, alert; the IDS: 23, alert"). Under the table, for the mix: each rule and how many requests it matched, and the rules that matched only requests other rules matched too. A request opens to the score's build-up (each rule's points up to the threshold) and the trace (X10).
2. The table without the comparison and the counts.
3. One request's answer, as today.

Recommendation: 1.

Decided by the user on 28 November 2026: 1.

X10. Why a rule matched or did not: the trace.

1. An optional trace in the engine, off unless asked; only the sandbox asks. For each rule of the mix: not run (above the level, switched off, skipped by a gate, or taken out by another rule's `ctl`, naming it), run without a match (the variables it tested and each value after its transformations), or matched (the value, and what it added to the score); for a chain, which link failed. `ids-live` and `ids-offline` pass no trace, so their output stays byte for byte the same and their speed within the benchmark's noise; both are checked.
2. No engine change: only the rules that matched are explained, from what the answer has today.

Recommendation: 1. The trace is what makes the sandbox more than a list of matches.

Decided by the user on 28 November 2026: 1.

X11. Settings tried in a mix.

1. The threshold, the CRS settings a configuration may set (such as `allowed_methods`), and exceptions (a variable a rule skips), all through the tuning, with no rule set built.
2. The threshold only.

Recommendation: 1. Each is what a profile or a configuration can change, so a mix can try it before it is proposed.

Decided by the user on 28 November 2026: 1.

X12. From a mix to the IDS.

1. "Propose as changes": the differences between the mix and the IDS's rules become pending changes through the existing change path (W7–W11, N7): rules switched off or back on for every application or one, exceptions, settings, and draft rules as own-rule proposals, with the preview and the admin's approval as for any change. Nothing is applied from the sandbox itself.
2. Nothing: the sandbox only tries.

Recommendation: 1, as the last stage.

Decided by the user on 28 November 2026: 1.

X13. A mix on many requests.

1. Analyse files gains "with the rules of a mix": the example folder's files (all 5,072 CRS tests) or uploaded files run with the mix, in the background as today, and its expectations count as today.
2. Only the mix's own requests (X8).

Recommendation: 1.

Decided by the user on 28 November 2026: 1.

X14. Rules that combine other rules ("alert when 942100 and 920273 both match").

1. Later, with a plan of its own: such a rule reads other rules' results, which an own rule may not do (N4), and SecLang has no standard way to say it.
2. Now, as a new kind of own rule.

Recommendation: 1.

Decided by the user on 28 November 2026: 1.

X15. Who uses the sandbox.

1. Analysts and admins, as the Test tab; viewers do not see it.
2. Admins only.

Recommendation: 1.

Decided by the user on 28 November 2026: 1.

X16. How the work goes.

1. As for own rules: stage 1 (the engine's trace) with a pause for the user's review, then the other stages one after another, each committed when done; nothing pushed until the user says so.
2. A pause for review after every stage.

Recommendation: 1.

Decided by the user on 28 November 2026: 1, without the pause: the user said "okay do your recomendations and start the plan dont stop", so every stage follows the one before, each committed when done.

## 3. The design, if every recommendation is taken

### The page

```
Sandbox                                                     ⓘ
[ One request ]  [ Mixes ]                                   ← tabs
──────────────────────────────────────────────────────────────
Mix: SQL injection, level 1 only ▾   New  Duplicate  Delete
┌ Rules (12) ─────────┬ Requests (6) ───────────┬ Settings ─┐
│ ✓ 942100 SQLi (libin│ ✓ union select   alert  │ Threshold │
│ ✓ 942190 MSSQL ...  │ ✓ login form     no alert│ 5         │
│ + 3 own, 1 draft    │ + add …                 │ Exceptions│
│ Always: 901 905 949 │                         │           │
└─────────────────────┴─────────────────────────┴───────────┘
[ Run the mix ▶ ]   compared with: lab-site.json · level 1

Request         Expected   Mix: score  Alert  IDS: score  Rules (mix)
union select    alert      15 / 5      yes    23 / 5      942100 942190 +1
login form      no alert    0 / 5      no      5 / 5  ✗   –
…
Rules of the mix: 942100 matched 4 of 6 · 942190 3 of 6 · 942360 0 of 6
```

A request opens to its score's build-up (942100 +5, 942190 +5, 942360 +5: 15 against 5) and the trace, rule by rule.

### The server

1. `internal/engine`: an optional `Trace` passed to `EvaluateWith` (or a new `EvaluateTraced`), filled only when not nil, with a size limit (values cut at 256 bytes, at most 64 values per rule, at most 1 MB per request).
2. `internal/dashboard/sandbox.go` (new): the mixes per user (read, write, limits, a file lock as for `users.json`); a mix turned into a tuning (`Off` = every detection rule outside the mix, level 4, the settings and skips of X11); a run of the mix's requests in the tester's two slots, each also run with the IDS's rules for the comparison; the routes `GET/PUT/DELETE /api/sandbox/...`, analysts and admins.
3. Draft rules: a configuration built in memory with the own-rules file plus the drafts, through the configuration's reader, as the Test tab builds one with pending changes (N8); kept among the tester's prepared rule sets.
4. `docs/dashboard/dashboard-state.md` gains the sandbox file.

### Limits and safety

1. Nothing in the sandbox changes the IDS: no configuration, profile or record is written; a proposal (X12) goes through the change path like any other.
2. A request is never sent anywhere (C4); values are shown as text only (C5).
3. The trace costs nothing when it is not asked for, and is checked to change no output of `ids-offline`.
4. Limits: 20 mixes and 4 MB per user, 50 requests per mix of at most 1 MiB each (C3), drafts compiled and kept like the other prepared rule sets (at most 4).

## 4. Stages

1. The engine's trace, with tests, and the proof that `ids-offline`'s output and speed are unchanged.
2. The sandbox on the server: mixes kept per user, a mix as a tuning, runs with the comparison, the API, and its tests.
3. The page: the Mixes tab (rules, requests, settings), the run's table, the build-up and the trace.
4. The Rules tab: checkboxes and the bar, a whole attack file, the rule page's button, the open mix in the navigation.
5. Draft rules in a mix.
6. "Propose as changes" and Analyse files with a mix.
7. The close: the documents, a browser round in a sandbox as each role, light and dark, phone width, `tools/spacing-check.js`.

## 5. Checks

1. `gofmt -l .`, `go vet ./...`, `go test ./...`; `go test -race` for the engine and the dashboard, each alone (they are slow beside the other tests).
2. Nothing changes without the sandbox: `ids-offline`'s output byte for byte the same for the CRS tests and the CSIC requests, the same fingerprints, and the engine's benchmark within its noise with no trace.
3. A mix equal to the IDS's rules gives exactly the Test tab's answer for the 5,066 CRS tests that raw text can hold.
4. A mix of one rule, run on that rule's CRS tests, matches that rule wherever its test expects it; the 922 pairs come together.
5. The trace of every matched rule names the value the finding names; the trace of a rule above the level, switched off or skipped by a gate says so.
6. Every route as each role; the limits; another user's mix is never seen or changed.
7. The user's `records/` folder, configurations and profiles unchanged; sandbox runs use a sandbox dashboard with its own state and records folders.

## 6. Progress

| Step | Status |
| --- | --- |
| Decisions X1–X16 | All decided on 28 November 2026 |
| 1. The engine's trace | Done 28 November 2026 |
| 2. The sandbox on the server | Done 28 November 2026 |
| 3. The page | Done 28 November 2026 |
| 4. The Rules tab | Done 28 November 2026 |
| 5. Draft rules | Done 28 November 2026 |
| 6. Proposals and Analyse files | Done 28 November 2026 |
| 7. The close | Done 28 November 2026 |

## 7. Notes from the work

Stage 1, the engine's trace, 28 November 2026:

1. `internal/engine/trace.go`: `EvaluateTraced(req, tuning, trace)` fills a `Trace` with one entry per chain, in the order the rules came: matched, no match, skipped (by the `skipAfter` of rule `By`, such as a level gate), off (the tuning) or removed (by the `ctl` of rule `By`). A chain that ran lists each of its rules that ran, with the operator as written (its argument cut at 200 bytes), the transformations, and every value tested after them, with whether it matched; when the chain did not match, the last rule listed is the one that failed. A matched chain says what it added to the inbound anomaly score (the sum of `tx.inbound_anomaly_score_pl1` to `pl4`). `Only` limits the trace to some rules; every rule still runs.
2. Limits: a value is cut at 256 bytes (not inside a character), at most 64 values per rule are listed and the rest counted.
3. `Evaluate` and `EvaluateWith` pass no trace; the only additions on their path are a check for a trace where a rule is skipped or runs, and the number of the rule whose `skipAfter` is in force. The operators' texts are kept beside the rules (`RuleSet.opTexts`), not in them, so the rules stay as small as before.
4. Tests (`trace_test.go`): every outcome on a small rule file (a value after `t:lowercase`, a chain whose second rule fails, a skip, a removal by `ctl`, a rule switched off, a `SecAction`), the result unchanged by a trace, `Only`, the limits; with CRS at level 4, all 5,072 CRS tests give the same matches and variables with and without a trace, and each finding is a matched rule of the trace with its value; at level 1, rule 942101 (level 2, phase 1) is skipped by its gate, 942013.
5. `ids-offline`'s output is the same as before the change (a build of `d45ad19`) apart from the records folder and the run id: with `crs-first-engine.json` at levels 1 and 4, `crs-tests.json` at 4 and `csic-shop.json`, on all of `testdata/requests` (the summaries), and file by file with `crs-tests.json`, `-json -show-values` (296 files, 35,836 findings with their values). The CSIC requests are not on this machine (the `ids-model` data is missing), so they were not run.
6. Speed, the engine's benchmarks, three rounds of two runs each, old and new in turn: with a tuning (as every request of an application runs) the five requests are within 0.4% of before (−0.1% to +0.4%); without one, the four small requests are 0.6% to 0.8% slower (about 6 µs of 0.7 to 1.3 ms) and the large form 0.8% faster. A first version kept the operator's text in every rule and was up to 1.2% slower; moving it beside the rules brought it to this.
7. The checks: `gofmt`, `go vet ./...`, `go test ./...`. The user's `records/records.jsonl` is unchanged (1,049 lines, 2,073,205 bytes).

Stage 2, the sandbox on the server, 28 November 2026:

1. `internal/dashboard/sandbox.go` keeps the mixes (state folder `sandboxes/<user>.json`, [dashboard-state.md](dashboard-state.md) section 8) and checks them when they are saved: the configuration is one of the Test tab's; `pending` only with the IDS's own; at most 2,000 rules, 50 requests of at most 1 MiB, 200 exceptions, 50 expected rules per request; the CRS settings are those a profile may change (`profile.SettingNames`), with their kinds; an exception's variable is read by the engine's own check; the threshold is 1 to 10,000, or 0 for the configuration's. A user has at most 20 mixes and 4 MB.
2. What can be in a mix: every active rule with a paranoia level, CRS's and own (own rules have level 1). Every other rule always runs: setup (901), common exceptions (905), the level gates, the score (949) and the six CRS rules in the detection files without a level, all `nolog` helpers (920539, 921170, 922140, 922150, 922160, 941010; 941010 stands before its file's gates). The 922 helpers that collect the multipart parts' charsets and types for 922100 and 922110 (922160, 922140, 922150) are among them, so a mix of 922100 or 922110 alone finds what its tests expect without adding anything (X5).
3. A mix runs as a tuning of its configuration's rules (`mixTuning` in `sandbox_run.go`): level 4, every rule with a level that is not in the mix off, the mix's threshold (`tx.inbound_anomaly_score_threshold`), settings and exceptions. Nothing is loaded again for a mix: it uses the Test tab's prepared rule sets. An own rule in a mix runs for every request, whatever its applications; the page will say so (the catalogue lists its applications). An exception of a rule outside the mix is noted as doing nothing.
4. A run (`POST /api/sandbox/{id}/run`) takes one of the Test tab's two slots and runs each request twice: with the mix, and as the IDS runs it (the configuration on disk at its level, the request's application by Host and path, with its exceptions and profile). Each row has both scores against their thresholds, the alerts, the rules matched, and whether the expectation was met, with what was missed ("rule 942190 is not in the mix", "rule 942100 did not match", "an alert"). The counts give, for each rule of the mix, how many requests it matched and how many of those no other rule of the mix matched; a rule with matches and none alone only matched requests that others matched too (X9).
5. A trace (`POST /api/sandbox/{id}/trace`, one request) covers the mix's rules only, and gives the score's build-up (each matched rule's points, from the trace), the findings with their values, and how the request was read, as the Test tab shows it.
6. With `pending`, the mix runs on the configuration built with the pending changes for every application, as the Test tab builds it (N8), so a proposed own rule can be in the mix; the catalogue marks it pending. When the changes are applied or dropped, the mix lists the rule as missing and says so.
7. The other routes: `GET /api/sandbox` (the user's mixes, the open one, the configurations), `POST /api/sandbox` (a new mix from the IDS's rules at its level, empty, one attack file `file:942`, or a copy `copy:ID`), `GET`, `PUT`, `DELETE /api/sandbox/{id}`, `GET /api/sandbox/{id}/catalogue` (the configuration's rules, each mixable, always run or not loaded, with its level, file and group), `POST /api/sandbox/{id}/rules` (add or remove by number, or a whole attack file, for the Rules tab), `POST /api/sandbox/open`. All for analysts and admins; a viewer gets 403, and another user's mix is not found (404).
8. Tests (`sandbox_test.go`): the mixes and their limits, every check, a run of two rules with a threshold, an exception and a CRS setting, the counts and the trace, a pending own rule (also after the changes are dropped), and the roles. Check 5.3: a mix of the rules the IDS runs at level 1 gives the IDS's matches and score for all 5,066 CRS tests that raw text can hold (2,911 alerts; the other 6 tests hold 5 of the 2,916). Check 5.4: a mix of one rule matches that rule in all 4,036 places its CRS tests expect it.
9. The checks: `gofmt`, `go vet ./...`, `go test ./...`. The user's `records/records.jsonl` is unchanged.

Stage 3, the page, 28 November 2026:

1. The navigation's "Test a request" is now "Sandbox", with two tabs: One request (`/test`, as before) and Mixes (`/sandbox`). Both are for analysts and admins; a viewer sees neither.
2. Mixes: a bar to choose the mix (its name, rules and requests), with New mix, Duplicate, Rename and Delete (asked once more, in the bar). A new mix takes a name, a configuration (the IDS's own first) and where it starts: the rules the configuration runs at its level, one attack file at every level, or nothing. The line under the bar names the configuration, the IDS's level and when the mix changed, and says which mix is the open one, which the Rules tab will add to.
3. Rules: the mix's rules by file, each file folded (942 SQL injection: 60 of 60 rules), each rule with its level, message, a remove button and a note: above the level the IDS runs, pending, not in the configuration, or an own rule's applications ("here for every request"). Rules are added by number, a whole file, or an own rule; with the IDS's configuration a box runs the mix with the pending changes for every application. A line says what always runs: 29 setup rules, 2 common exceptions, 112 level gates, 20 score rules and 6 helpers without a level, with their numbers.
4. Requests, at most 50: a table of name, what it should give and the request line, with Edit and Remove. They are written by hand (name, raw text, client, line ends, an alert or not, the rules that must and must not match), or added from the built-in examples, the CRS tests of a rule of the mix (with what each test expects), or an own rule of the mix's written request. The One request tab has "Add to a mix": the request as written, with what its CRS test or own rule expects while its text is unchanged.
5. Threshold, CRS settings and exceptions, for the mix only: the threshold (empty keeps the configuration's), any setting a profile may change, and exceptions as a rule number and a variable.
6. Run the mix: a results table (each request with what it should give, whether it did and what was missed, the mix's score against its threshold and alert, the IDS's, the mix's rules matched, and the rules the IDS also matched), a table of each rule of the mix (matched, alone, and a note: matched no request, only requests others matched too, above the IDS's level), and Why on each request: the score rule by rule against the threshold, what the engine read, and the trace of the mix's rules, the matched, skipped and taken-out ones first, each with its test, transformations and the values tested; the rules that ran and did not match are folded under one line.
7. Saving: every change is saved at once, one after another; a mix changed in another tab or from the Rules tab since it was opened is not saved over (409, with what to do). A test covers it.
8. The browser round, in a sandbox dashboard with its own state and records folders, as an analyst: a mix from file 942 (60 rules), 20 requests (written, an example, rule 942100's 17 CRS tests, one from the One request tab), a threshold, a setting and an exception, a run (18 of 18 as expected, 21 ms) and its trace; duplicate, rename, delete; light, dark and 390 pixels wide (nothing wider than the screen: the tables scroll in their boxes); no errors in the console. A viewer gets the page that says the role is missing, and has no Sandbox in the navigation. `tools/spacing-check.js` now also runs and traces the open mix: no findings on 19 pages in 3 views. Two things were fixed on the way: an open file of rules made the page wider than a phone (its grid now keeps its column), and Enter in the threshold saved twice (saves now go one after another).
9. The checks: `gofmt`, `go vet ./...`, `go test ./...`. The user's `records/records.jsonl` is unchanged.

Stage 4, the Rules tab, 28 November 2026:

1. The Rules tab has a box in front of every rule a mix can hold (a detection rule with a paranoia level, CRS's or own), and one in each file's head that chooses the rules of the file shown. With rules chosen, a bar says how many and has "Add N rules to the sandbox" and "Clear the choice". The bar stays under the header while the page scrolls (rules are chosen far down the page), and what was added is said there, with "Open the mix in the sandbox" and Close. Setup, gate, score and helper rules have no box: they always run (X5).
2. Each file with detection rules has "Add the 21 detection rules of file 933 to the sandbox, at every level" (or "the detection rule of file 913", which has one), and the own rules "Add the own rules". The server takes the file's detection rules from the mix's configuration, and refuses a file that has none there.
3. A rule's page has "Add to the sandbox" under the rule's text, for a detection rule; a setup, gate or score rule has none.
4. Where the rules go: with one mix, to it; with several, the page asks which (the open one chosen first); with none, it makes a mix "From the Rules tab" of the IDS's configuration, empty, and adds to it. The mix added to becomes the open one (X6).
5. The navigation names the open mix and its rules under Sandbox ("SQL injection · 72 rules"), a link to it, for analysts and admins only; it changes as rules are added. The server reads it from the user's mix file when it draws a page (`sandboxStore.openMix`); a file that can't be read leaves the line out and the page as it was.
6. An alert's or record's page has "Add to a mix" under the request (X8: a request from the records, approximate). The request is written from the record: the request line, Host, User-Agent, Referer and Content-Type, or every header and the body when `full_requests` kept them; the note under the form says what the record lacks (for a CRS test record: "without the other headers (Accept, Connection)"; a body that was not kept is named with its length) and that secret values stay masked. The One request tab's "Add to a mix" and this one are now the same code (`mixRequestAdder`).
7. The Rules table now keeps at least 1,000 pixels: on a phone its fixed columns had squeezed the description to a letter's width (also before this stage); now the table scrolls in its frame there, with about 200 pixels for the description, and at 1,366 pixels it still fits (1,030).
8. Tests (`sandbox_test.go`): the navigation names the open mix for its user, not for another analyst, and a viewer's has no line; a file the configuration has no detection rules of is refused. The browser round, in a sandbox dashboard as an analyst: three rules of 941 chosen and added (the bar, then the message, the navigation from 60 to 63 rules), file 913's one rule, a second mix and the question which, a rule's page (920300) and a score rule's (949110, no button), an alert's request added to a mix and run in it (the mix: 19 of 21 alerts, as the IDS); light, dark and 390 pixels (nothing wider than the screen); no errors in the console. A viewer has no boxes, no file buttons, no rule or alert button and no mix in the navigation. `tools/spacing-check.js`: no findings on 20 pages in 3 views.
9. The checks: `gofmt`, `go vet ./...`, `go test ./...`. The user's `records/records.jsonl` is unchanged.

Stage 5, draft rules, 28 November 2026:

1. A mix has at most 20 draft rules: own rules written only in the sandbox and never applied (X2). The Mixes tab has a Draft rules card under the rules: each draft with its number, message, severity and the requests it is for, Change and Remove, and New draft rule, which opens the Rules tab's own-rule form in a mode of its own (Save the draft in place of Propose or Add to the pending changes). An analyst may write a draft as text too, which the Rules tab keeps for admins: a draft is never applied, and stage 6 decides what a text draft becomes when it is proposed.
2. Numbers: the form gives a new draft the highest number free from 99,999 down, so drafts keep clear of the own rules, which count up from 1,000 (N3); a draft written as text keeps the number in its text, which must be 1,000 to 99,999 and free. A draft keeps its number when it is changed.
3. The check, at every save and in `POST /api/sandbox/{id}/draft` (which answers as the Rules tab's own-rule draft does, and saves nothing): one rule; its number as said; not the number of an own rule of the mix's configuration, also one pending when the mix runs with the pending changes, nor of another draft; only applications the configuration has; then the IDS's own check of own rules (N4) and the compilation of the rule, through a new `engine.CheckOwnText`, which runs the own-rules file's check and compiler on a text alone. Its messages name the line of the draft: "draft rule 99998: line 1: ctl is not allowed in own rules: ...".
4. A mix with drafts runs on its configuration (or the one with the pending changes) with the drafts added after its own rules, in an own-rules file kept in memory (`withDrafts`, through `Config.ReadFile`); it is one of the Test tab's prepared rule sets, under the mix's own key, and is loaded again only when the drafts or the configuration change (the fingerprint holds the file). The comparison "as the IDS runs it" never has the drafts. A draft is always in its mix: its number can't be added as a rule, and is taken out of the mix's rules when saved.
5. In the run's tables and the trace, a draft's number shows as "99999 draft", without a link (it has no rule page), and its group as Draft rules. The requests card's own-rule choice also offers the drafts: a draft of the form gets the request the One request tab writes from an own rule's conditions (N9), with the draft expected to match; none for a draft written as text or with a "not" condition, which says why.
6. Tests: `TestCheckOwnText` and every case of `TestOwnRulesCheck` and `TestOwnRulesAreCompiled` also on the text alone (the same message as the load, with the text's name and line); `TestSandboxDrafts` (numbers from 99,999 down, a change keeps the number, text by an analyst, every check at save, the catalogue, the run with the draft matching one request alone and the IDS never, the trace, the written request, and the mix without drafts again); `TestSandboxPendingOwnRule` (a draft can't take the pending own rule's number or name an unknown application; a draft for csic-shop beside the pending rule scores 10).
7. The browser round, in the sandbox dashboard as an analyst: a draft from the form ("Show the rule", then saved as 99999), one as text with `ctl` (refused with its line, then saved without it as 99998), Change, the request written from 99999 added and run (it matched only that request, 5 points; the IDS did not run it), and the trace starting with "99999 draft"; dark and 390 pixels (the drafts table scrolls in its frame; nothing wider than the screen); no errors in the console. Two things were fixed: the doubled rule number in the check's messages, and 16 pixels between Change and Remove. `tools/spacing-check.js`: no findings on 20 pages in 3 views.
8. The checks: `gofmt`, `go vet ./...`, `go test ./...`. The user's `records/records.jsonl` is unchanged.

Stage 6, proposals and Analyse files, 28 November 2026:

1. "Propose as changes" (X12) is a card at the end of the Mixes tab, for a mix of the IDS's configuration only; for another configuration's mix the server says there is no IDS to change. "List the changes" works out, for every application or for one, what differs between the mix and what the IDS runs there, as kinds of change the change path already has. The user chooses some and gives one reason; they are added one after another as the changes API adds a change: an analyst's as proposals, an admin's as pending changes, each logged, each with the preview and the apply of any change. Nothing is applied from the sandbox, and the mix does not change. The server works the list out again when it adds, and refuses a key the list no longer has (409, "list them again").
2. What the list holds, by group:
   - Rules switched off: rules the IDS runs for the object (loaded, levels 1 to the level it runs there, the application's own level or the configuration's, and for an own rule one meant for that application) that the mix leaves out, as `rule_off` for an application or `exclude` for every application. None is chosen at first: a mix keeps the rules it started from, and a mix of a few rules would switch most of the IDS off. The group says how many the mix holds ("159 of the 245 detection rules the IDS runs for csic-shop").
   - Rules switched back on: rules of the mix the IDS has switched off (`include` for every application, `rule_on` for an application's own off). None is chosen at first.
   - Exceptions, for an application: the places the mix skips that the application's exception of the rule lacks, as `rule_skip`, which adds them. An application's off for a rule the mix only skips becomes the skip.
   - CRS settings, for an application: those the mix sets to a value the application does not have, as `setting`.
   - Draft rules: each a new own rule among the changes for every application (`own_rule_add`), with the number the next own rule gets (N3). A draft written with the form goes as its form; one written as text goes as its text, with that number in place of its draft number (`control.nextOwn`, with `ownNumbers` taken out of `prepareOwn`).
3. What is not proposed is said under the list. The threshold: it is CRS's, the same for every request, and no profile may set it (the stage's test found the profile check refuses it). Also not proposed: rules of the mix above the level the IDS runs for the object, since a level is a change of its own; exceptions and settings for every application, which are an application's (W6); own rules the mix leaves out, for every application, which are removed on their own page; an own rule meant for other applications; and rules the configuration does not have. The application's exceptions and settings that the mix ran without stay, since a change from a mix only adds; the list says so.
4. Roles: an analyst may not switch rules off or back on for every application, nor propose a draft written as text (W9, N7). Those changes are listed with the reason ("Not for you: ...") and can't be chosen. A reason is asked for every change but rules back on and own rules, as the change path asks. The limit of 200 pending changes holds; a change refused is listed with why, and the others still go.
5. Analyse files with a mix (X13): a Rules choice, "The configuration's" or one of the user's mixes. With a mix, the configuration, level, application and records rows hide. The mix's rules run at every level, for every request, on its configuration, with its settings, exceptions, threshold and drafts. This is the same rule set and tuning a run on the Mixes tab uses (`sandboxSets`, `mixTuning`). Nothing is written into the records; the server refuses a mix with a level, an application or records. The result names the mix and its number of rules. Its Rule column says "not in the mix" for a CRS test file whose rule the mix leaves out, and a note says the expectations count as for the IDS. The Mixes tab's run card links to Analyse files with the mix chosen ("Run it on request files in Analyse files"). The result links back to the mix, for the user who ran it.
6. Tests: `TestSandboxPropose` covers the shop's list (the rules off listed but not chosen, a skip that only adds, a skip and a setting the shop has already left out, the threshold, the draft) and every application's list (an analyst can't switch off). It also covers the refusals (no reason, a key the list lacks, another configuration's mix), an analyst's 4 proposals with the draft as own rule 1000, and an admin's pending changes with a text draft numbered 1001. The configuration on disk is unchanged throughout. `TestAnalyseWithAMix` covers the user's mixes on the page and a mix of rule 942100 alone over files 942100 and 941100: only 942100 matches, no application, and 941100 is "not in the mix". It also checks that an empty mix gives no alert and unmet expectations, the refusals (a level, records, an unknown mix, another user's mix) and that no records are written. The roles table has the two new routes.
7. The browser round was done in the sandbox dashboard, now with a scratch copy of `csic-shop.json` as its IDS configuration and an admin.
   - As an analyst, with a mix of the IDS: 160 rules, without 942100 and 942190, with 942200 and 932350, an exception, a setting and threshold 10.
     - For every application: 2 rules to switch off, not for an analyst, and the notes.
     - For csic-shop: 1 exception, 1 setting and 86 rules to switch off.
     - 942100 chosen, with a reason: 3 proposed. They are on the admin's Proposals page.
   - As an admin: 942100 off for every application added to the pending changes.
   - Analyse files with the mix, files 942100 and 941100: 26 requests, 10 flagged. 17 expectations were not met: 942100's tests expect the rule the mix leaves out.
   - Dark mode at 390 pixels: nothing wider than the screen. No errors in the console.
   - Fixed on the way: the count of rules held moved from the notes to its group; the notes are written as sentences, and none starts with an application's name; the reason field is wider; the summary says "not in the mix".
8. `tools/spacing-check.js` now also lists the open mix's changes. It found nothing in the new card or on Analyse files with a mix. Its 5 findings were one older place: in the preview of pending changes, the line "They are" touched its table (0 pixels). It showed because this sandbox dashboard had pending changes for the first time. That line now keeps 8 pixels above its table; the stage 7 round measures it again.
9. The checks: `gofmt`, `go vet ./...`, `go test ./...`. The user's `records/records.jsonl` is unchanged.

Stage 7, the close, 28 November 2026:

1. The documents: `context.md` (what exists, the code, the plans, the step done), the main plan's section 11.44 (the choices waiting for the user's approval), `docs/project-history.md` section 4.18, `docs/dashboard/dashboard-roadmap.md` (the sandbox among what exists; X14 as item 5.4), and `docs/dashboard/dashboard-state.md` (section 8: proposals go to `pending.json`). Two older lines were corrected on the way: the Test tab plan's S5 row and the main plan's section 11.42 said "not committed", though S5 was committed as d45ad19 on 24 November.
2. The closing browser round was done in the sandbox dashboard, with its scratch IDS configuration.
   - As an admin, every page of the navigation: no error in the console but a 404 on the csic-shop application's Summary. That is older behaviour: the application has no records or runs in this sandbox's records, and the API says so.
   - As an analyst: the sandbox's pages, the Rules tab's 286 boxes, and the page that says an admin page needs the role.
   - As a viewer: no Sandbox and no mix in the navigation; Sandbox and Analyse files say the role is missing; no boxes or file buttons on the Rules tab; the proposal API answers 403.
   - Dark mode at 1,366 pixels with the changes listed, and both themes at 390 pixels: nothing wider than the screen.
   - An older finding, left for the user: at 1,366 pixels the table of alerts in the preview of pending changes is wider than its box, and its last column is cut ("Attack grou…"). The preview is older than the sandbox; nothing scrolls sideways on the page (main plan, section 11.44). Fixed on 4 December 2026: inside the preview the record list keeps 960 pixels instead of 1,100 (`app.css`, `.preview table.list`).
3. `tools/spacing-check.js`: no findings on 20 pages in 3 views. The run included the open mix run, traced and its changes listed, and Analyse files with a mix's result.
4. The checks: `gofmt`, `go vet ./...`, `go test ./...`; `go test -race` for the engine and its operators, profile, analysis, config, record, offline and `ids-offline` (19 minutes for the engine), then alone for the dashboard and `ids-dashboard` (7 minutes): all pass, no race found. The user's `records/records.jsonl` is unchanged (1,049 lines, 2,073,205 bytes).
