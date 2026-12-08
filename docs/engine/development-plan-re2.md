# Development plan: RE2 for regular expressions

Written: 8 December 2026, when the user asked to look at the speed of long request values ("okay lets think about speed on long request values"), and then for this plan ("Yes write the plan"). It is open point 1 of `context.md`, section 3.2.

Status: decisions O1–O9 approved by the user on 8 December 2026, all as recommended, with the choices of section 4 ("approve all and start"). Work started the same day.

## 1. What was measured (8 December 2026)

All times are for one request on one worker, the best of several runs, with CRS 4.30.0's request and response files as `testdata/format0/crs-first-engine.json` loads them, on this machine.

### 1.1. The cost

| Request | Level 1 | Level 4 |
| --- | --- | --- |
| A form with a comment of 1 KB | 3.0 ms | 9.0 ms |
| A form with a comment of 10 KB | 23 ms | 73 ms |
| A form with a comment of 100 KB | 226 ms | 717 ms |
| A form with 10 KB of English prose | 60 ms | 132 ms |
| JSON with 10 KB of text | 60 ms | 132 ms |
| A form with 10 KB of base64 | 45 ms | 99 ms |
| A form with 400 small fields | 16 ms | 44 ms |
| A GET with a query of 4 KB | 25 ms | 55 ms |

1. The time grows in step with the length: about 2.3 ms a KB for a comment at level 1, so a field of 1 MB would take about 2.3 s, and the body limit is 12.5 MB.
2. An ordinary request takes 0.5 to 1.5 ms (`BenchmarkEvaluate`: a GET 0.76 ms, a JSON POST 1.40 ms).
3. Long values are not only slow but a way to blind the IDS: a few long bodies keep `ids-live`'s workers busy, and the copies behind them are dropped (counted, fail-open).

### 1.2. Where the time goes

1. A CPU profile of the large form of `BenchmarkEvaluate`: 78% inside Go's `regexp` package, in its NFA (`machine.add`, `machine.step`).
2. Each request rule run alone, the others off, on 10 KB of prose:

   | Level | All rules | Rules of file 932 | Of which 932230, 932235, 932250, 932260 | Rules of file 942 | Rules of file 941 |
   | --- | --- | --- | --- | --- | --- |
   | 1 | 59.4 ms | 51.5 ms | 47.1 ms | 6.5 ms | 5.5 ms |
   | 4 | 131.7 ms | 90.0 ms | 47.4 ms | 37.5 ms | 6.4 ms |

3. The four Unix command rules of file 932 are 7,000 to 10,000 characters each. They allow quotes, backslashes and `$` variables between every letter of every command (`c'a't`, `c\at`, `c$@at`), so they have no fixed word: of the 268 request expressions, 124 have no word prefilter, and the shared word scan of [development-plan-faster-matching.md](development-plan-faster-matching.md) cannot pass them over.
4. Go's `regexp` has no DFA. On a long value it runs its NFA, which carries every live state of the pattern from byte to byte; for these patterns that is thousands of states a byte. RE2 and Rust's `regex` build a DFA lazily and keep the states they have built, so most bytes cost one table look-up.

### 1.3. The engines tried

1. Three engines, on the 258 request expressions that do not name bytes above 0x7F, each run alone over a value (no prefilter):

   | Engine | The four 932 rules, 10 KB of prose | All 258, 10 KB of prose | All 258, 10 KB comment | All 258, 10 KB of base64 |
   | --- | --- | --- | --- | --- |
   | Go's `regexp` | 47.5 ms | 210 ms | 164 ms | 147 ms |
   | coregex v0.12.24 (pure Go, lazy DFA) | 138 ms | 2,120 ms | 1,875 ms | 2,386 ms |
   | RE2 through `go-re2` v1.13.0 | 0.14 ms | 5.2 ms | 5.4 ms | 5.6 ms |

2. By length, all 258 on prose:

   | Length | Go's `regexp` | RE2 |
   | --- | --- | --- |
   | 16 bytes | 0.36 ms | 0.07 ms |
   | 256 bytes | 5.5 ms | 0.22 ms |
   | 1 KB | 21.6 ms | 0.65 ms |
   | 4 KB | 86 ms | 2.3 ms |
   | 16 KB | 351 ms | 8.7 ms |
   | 64 KB | 1,410 ms | 34 ms |

   RE2 was faster at every length tried. Its README says RE2 is slower than Go's `regexp` for small expressions and inputs; CRS's expressions are large.
3. `go-re2` (github.com/wasilibs/go-re2), from its README and module:
   1. Google's RE2, compiled to WebAssembly and then to Go code (wasm2go), so no cgo is needed and the programs stay static. A build tag `re2_cgo` uses an installed RE2 instead, about 30% faster.
   2. MIT licence; one dependency, `golang.org/x/sys`; needs Go 1.26.0 (this machine has 1.26.10).
   3. The same API as `regexp`, except the `Reader` methods.
   4. One documented difference: "Invalid utf-8 strings are treated differently. The standard library silently replaces invalid utf-8 with the unicode replacement character. This library will stop consuming strings when encountering invalid utf-8."
   5. Its own benchmark, CRS run through Coraza with its expressions on RE2: a POST of 10,000 bytes from 150.65 ms to 19.90 ms, of 100,000 bytes from 1,511 ms to 172 ms.
   6. Each compiled expression may use up to 128 MiB for its DFA's cache, an upper bound rather than an allocation; the public `Compile` does not let it be lowered. All of RE2's memory sits in one WebAssembly memory of at most 4 GiB.
4. coregex is out: slower than Go's `regexp` on CRS's expressions, and its newest versions (0.12.25 and later) need Go 1.27.1.
5. Not tried: Hyperscan or Vectorscan, the fastest (Suricata uses them), need cgo and a C++ library and would break the release's static programs; a DFA of our own would be large and risky work; inspecting only part of a long value would let an attack hide behind filler.

### 1.4. Does RE2 find the same?

1. Whether it matches: all 258 expressions on the 37,411 values of CRS's request tests (targets, headers and bodies), 9,652,038 comparisons: 0 differences.
2. The matched text and every group, on all 477,019 of those that match: the same positions, 0 differences.
3. Values that are not valid UTF-8 (every fourth value with a stray byte at its start, middle or end): RE2 as it is differs in 102,157 of 6,369,246 comparisons, so a single stray byte would hide an attack from a rule. With each such byte first turned into U+FFFD, the character Go's `regexp` reads it as: 0 differences.

### 1.5. A prototype

In a throwaway copy of the repository: RE2 answered whether a value matches, for every value, with invalid bytes turned into U+FFFD; Go's `regexp` still found the matched text when it matched. The engine's tests passed, CRS's 5,174 tests among them.

| Request | Level 1 before | Level 1 with RE2 | Level 4 before | Level 4 with RE2 |
| --- | --- | --- | --- | --- |
| A form with a comment of 1 KB | 3.09 ms | 0.81 ms | 9.06 ms | 1.57 ms |
| A form with a comment of 10 KB | 24.1 ms | 3.19 ms | 75.3 ms | 5.51 ms |
| A form with a comment of 100 KB | 236 ms | 24.7 ms | 737 ms | 46.2 ms |
| A form with 10 KB of English prose | 61.7 ms | 2.95 ms | 135 ms | 17.8 ms |
| JSON with 10 KB of text | 61.4 ms | 2.76 ms | 135 ms | 17.5 ms |
| A form with 10 KB of base64 | 45.5 ms | 8.27 ms | 102 ms | 13.3 ms |
| A form with 400 small fields | 16.6 ms | 10.9 ms | 44.1 ms | 23.6 ms |
| A GET with a query of 4 KB | 25.9 ms | 1.86 ms | 56.6 ms | 8.51 ms |

| `BenchmarkEvaluate`, level 1 | Before | With RE2 |
| --- | --- | --- |
| An ordinary GET | 0.76 ms | 0.48 ms |
| An ordinary form POST | 1.01 ms | 0.57 ms |
| An ordinary JSON POST | 1.40 ms | 0.72 ms |
| A GET with an attack | 0.94 ms | 0.54 ms |
| A form of 9 KB | 22.4 ms | 2.82 ms |

1. RE2 only above a length was tried too (256, 1,024 and 4,096 bytes): every threshold was slower than none.
2. The matched text: on a value of 100 KB with an attack at its end, Go's `regexp` takes 121 to 157 ms per rule of the four to find it, RE2 0.35 to 0.75 ms, with the same text. With Go's `regexp` finding the text, an attacker could still tie up a worker by sending long values that match.
3. The cost: a small program grows from 2.4 MB to 8.5 MB; compiling the 258 expressions takes 150 ms instead of 37 ms; the whole experiment, both engines and four threads at once, peaked at 32 MB of memory.
4. Hostile values: 200 values of 64 KB of random letters, digits and shell and SQL punctuation, all 258 expressions on each: at most 182 ms a value (Go's `regexp`: 1,410 ms for 64 KB of prose), and 33 MB of memory at the peak.

## 2. What follows

1. Almost all the time of a long value is in Go's NFA on expressions that can't be passed over. A faster engine for those expressions fixes it at its cause; the prefilters stay in front of it.
2. RE2 gives the same answers on everything tried, once bytes that aren't UTF-8 are given to it as Go's `regexp` reads them.
3. It is a new dependency in the engine, which until now used Go's own `regexp`. That, and how much it is trusted, are the user's choice.

## 3. Decisions

Approved by the user on 8 December 2026, each as its recommendation says.

### O1. The approach

1. A: RE2 through `go-re2` runs the `@rx` expressions; Go's `regexp` stays for what RE2 can't do (O5, choice 2 of section 4).
2. B: a lazy DFA of our own over Go's `regexp/syntax`: no dependency, but weeks of work and our own bugs to find.
3. C: no new engine; long values inspected only in part. An attack could hide behind filler.

Recommendation: A.

### O2. Which values

1. A: every value.
2. B: only values from some length on; shorter ones as today.

Recommendation: A. RE2 was faster at every length tried, and every threshold tried was slower than none.

### O3. The matched text

1. A: RE2 only answers whether a value matches; Go's `regexp` finds the matched text and groups, as in the prototype.
2. B: RE2 finds the matched text and groups too; where bytes were turned into U+FFFD (O4), the positions are mapped back to the value as received, so the text is the received bytes.

Recommendation: B. The same text in all 477,019 matches, and a long value that matches no longer takes Go's time (section 1.5, item 2).

### O4. Bytes that are not UTF-8

1. A: each such byte is given to RE2 as U+FFFD, as Go's `regexp` reads it.
2. B: a value with such a byte goes to Go's `regexp`, as today.

Recommendation: A. With B, one stray byte would send a long value back to the slow path.

### O5. The 10 expressions that name bytes above 0x7F

All are request expressions (none in the response files). Today, on a value that isn't pure ASCII, they match byte by byte (`byteMode` in `operator/rx.go`).

1. A: on a value that isn't pure ASCII they stay on Go's `regexp`, as today; on a pure ASCII value RE2 runs them like any other.
2. B: RE2's byte mode (`experimental.CompileLatin1`) for them, with its own proof.

Recommendation: A. They are few, and `experimental` has no promise of a stable API.

### O6. A way back

1. A: a setting in the machine file that switches RE2 off, so that Go's `regexp` runs everything as today; RE2 is on unless the setting says otherwise.
2. B: no setting; a problem would be fixed by a new release.

Recommendation: A. It costs little, the tests run both ways anyway (O8), and it lets an installation go back without waiting for a release.

### O7. The goal

1. A: at level 1, 10 KB of text in a form or JSON at most 5 ms (now 60 ms), a comment of 100 KB at most 35 ms (now 226 ms); at level 4, 10 KB of text at most 25 ms (now 132 ms); an ordinary request no slower than now (a GET 0.76 ms); a response no slower than after the faster matching (a page of 512 KB, 8.5 ms).
2. B: no fixed goal.

Recommendation: A. The prototype reached 3.0, 24.7, 17.8 and 0.48 ms.

### O8. Proof that nothing changes

1. A: the same matches, captured text, scores and records on everything checked today (CRS's 5,174 tests at four levels, the four Coraza references, the standard runs of `ids-offline` request by request, the lab's CSIC replay and leaks through Caddy); and differential tests:
   1. every CRS expression, request and response, both ways on CRS's test values, on long values made from them, and on values with stray bytes at the start, middle and end: whether it matches, and the matched text and groups;
   2. whole requests both ways at levels 1 and 4, as for the faster matching;
   3. fuzzing: each CRS expression both ways on random values (60 s).
2. B: the existing checks only.

Recommendation: A. The prefilter of plan F and the shared scan were accepted on the same kind of proof.

### O9. Limits

1. A:
   - memory: `ids-live` with RE2 at most 64 MB more than without it, at load and after the hostile values of section 1.5;
   - time: no hostile value slower than with Go's `regexp`.
2. B: no limits.

Recommendation: A.

## 4. Choices of how

Approved with the decisions on 8 December 2026.

1. Each `@rx` expression is compiled by both engines when the rules load, with the same `(?s)` in front, so the old path stays callable in tests (`RuleSet.noRE2`, as `noShared`).
2. An expression RE2 refuses to compile, which none of CRS's does, stays on Go's `regexp` for that rule. The count is given where the rules' statuses are, so an own rule in the dashboard shows it.
3. The word prefilters and the shared scan stay in front of the expressions, unchanged.
4. The turning of stray bytes into U+FFFD is made once a value: for a value of 4 KiB or more it is kept with the shared scan for the transaction; a valid UTF-8 value, almost all of them, is passed as it is.
5. At most 10 groups are kept, as today (`maxCaptures`).
6. The engine benchmarks get the long values of section 1.1 (`BenchmarkEvaluateLong`).
7. The release archive's `licenses/` gets `go-re2`'s licence and RE2's, with those of any library compiled into `go-re2`. While writing this plan it was found that it also lacks those of `brotli` and `klauspost/compress`, which the response rules added on 7 December 2026; they are added in the same stage.

## 5. Stages

1. The plan: this document; after the decisions, the main plan's section 11.51, `context.md` and the documents' index.
2. The measurement: `BenchmarkEvaluateLong` (choice 6), before any change.
3. RE2 in the `@rx` operator (O1–O6, choices 1–5): the dependency, both compilations, the stray bytes, the matched text with mapped positions, the setting of O6 in the machine file and its documentation (`docs/engine/policy-format.md`).
4. The proof and the limits (O8, O9): the differential tests, the fuzzing, the memory and hostile-value measurements.
5. Measured against the goal (O7).
6. The full checks: CRS's tests at four levels, the Coraza references, the standard runs, the lab through Caddy, `go test -race` run alone, the release built and its size noted (choice 7).
7. The close: `crs-4.30.0-ruleset.md` (the speed), `context.md` (sections 2.3, 2.4 and 3.2), the main plan, `docs/project-history.md`, the index, and the notes below.

## 6. Checks

1. Nothing changes in what is found: O8.
2. The times of O7, before and after, on the same machine.
3. The limits of O9.
4. `gofmt -l .`, `go vet ./...`, `go test ./...`; `go test -race` for the packages changed, run alone.

## 7. Progress

| Stage | Status |
| --- | --- |
| Decisions O1–O9 | Approved by the user on 8 December 2026, all as recommended |
| Choices 1–7 | Approved with them |
| 1. The plan | Written 8 December 2026 |
| 2. The measurement | Done 8 December 2026, not committed |
| 3. RE2 in the `@rx` operator | Done 8 December 2026, not committed |
| 4. The proof and the limits | Done 8 December 2026 |
| 5. Measured against the goal | Done 8 December 2026: met |
| 6. The full checks | Done 8 December 2026 |
| 7. The close | Done 8 December 2026, not committed |

## 8. Notes from the work

1. Stage 1, 8 December 2026. The decisions recorded here, in the main plan's section 11.51, `context.md` and the index.
2. Stage 2, the measurement, 8 December 2026: `BenchmarkEvaluateLong` in `internal/engine/bench_test.go`, the requests of section 1.1 at levels 1 and 4, with the request and response files. Its numbers before any change are in note 5.
3. Stage 3, RE2 in the `@rx` operator, 8 December 2026.
   1. `github.com/wasilibs/go-re2` v1.13.0 in `go.mod`, with `golang.org/x/sys`; `caddy-module/go.mod` lists it too, for its tests, which load the engine (the copier itself does not).
   2. `operator/rx.go`: every expression is compiled by RE2 and by Go's `regexp`, both with `(?s)` in front. RE2 runs it unless RE2 is off, RE2 refused it, or the expression is in byte mode and the value isn't pure ASCII (O5). As with Go's `regexp`, RE2 is first asked only whether the value matches, which needs only its DFA, and then, on a match, where the match and its groups are (O3). A value that isn't valid UTF-8 is given to RE2 with each such byte written as U+FFFD (`readableText`, O4); the positions RE2 gives are mapped back to the received value (`replaced.original`), so the matched text is the received bytes. For a value of 4 KiB or more that rules read unchanged, the text RE2 reads is made once and kept with the shared scan (choice 4).
   3. The switch (O6): `"regexp_engine": "go"` in the machine file sets `engine.Config.GoRegexp`, which `operator.NewWith` receives as `Options.GoRegexp`. `ids-config check` names the engine ("Regular expressions: RE2"); `ids-config import` keeps the setting; a value other than `re2` or `go` is refused with the reason. The machine file is not part of the fingerprint, and the results are the same either way; `ids-live` reloads its rules when the machine file changes, so the switch takes effect without a restart. Documented in `policy-format.md`, section 5.
   4. Choice 1 was done without a switch inside a loaded rule set: the tests load the rules twice, with and without `Config.GoRegexp`, which is the path the setting takes.
   5. Choice 2: an expression RE2 refuses sets `RuleStatus.RE2Refused` and gives a note among the rule set's `Notes`, which `ids-config check` prints. None of CRS's 320 expressions is refused. The dashboard shows neither yet; an own rule RE2 refuses still runs, on Go's `regexp`.
   6. Choice 7: `tools/licenses/` keeps the licences of what `go-re2`'s build compiles in and its module does not carry: RE2 (tag 2025-11-05), Abseil (20240722.0) and wasi-libc with its musl and cloudlibc parts; its README says where each came from. `tools/release.sh` copies them, `go-re2`'s own licence and cre2's notice, and the licences of `brotli` and `klauspost/compress`, missing since 7 December 2026.
4. Stage 4, the proof (O8) and the limits (O9), 8 December 2026.
   1. `TestRE2MatchesAsGo` (`operator/re2_test.go`): all 320 `@rx` expressions of CRS's request and response files, on RE2 and on Go's `regexp`, on the 38,719 values of CRS's tests and the response examples (targets, header values, bodies, response bodies): 1,096,266 matches, the same match and the same captured text each time.
   2. `TestRE2MatchesAsGoWithStrayBytes`: the same on values with a byte that isn't UTF-8 at the start, in the middle and before the end (a lone high byte, a lead byte alone, a character cut short). Run once on every third value, 34,404 values and 1,023,525 matches; kept in the tests on every tenth.
   3. `TestRE2MatchesAsGoOnLongValues`: on the long values of the faster matching's tests (CRS's bodies padded with a page, each expression's words planted at the start and the end, mixtures with letters outside ASCII), some with stray bytes. Run once on 516 values, 30,415 matches; kept on 173.
   4. `TestRE2ChangesNothing` (`engine/re2_test.go`): 5,664 whole requests, CRS's tests and the response examples, 243 of them made long and 230 with a stray byte in the body, give the same matches, captures, excerpts and TX variables both ways: 8,997 matches at level 1 and 31,957 at level 4.
   5. `FuzzRE2`, 60 s: 73,866 values, every expression both ways, no difference.
   6. Memory (O9): `ids-offline` on a machine file of each engine, the most memory it held: after loading the rules 63.4 MB with Go's `regexp`, 70.5 MB with RE2 (7.1 MB more); after 60 hostile requests (64 KB of random letters, digits and shell and SQL punctuation in a form and in JSON, 4 KB in a query) 87.6 MB and 108.0 MB (20.3 MB more). The limit was 64 MB more.
   7. Time (O9): each of the 60 hostile requests took on RE2 at most 0.23 times its time on Go's `regexp` at level 1 and 0.19 times at level 4; the slowest took 82.7 ms and 134.7 ms on RE2. Their results were the same both ways.
5. Stage 5, the goal (O7), 8 December 2026. `go test -bench`, the median of three runs, on this machine:

   | Benchmark | Before | Now |
   | --- | --- | --- |
   | An ordinary GET | 0.76 ms | 0.48 ms |
   | An ordinary form POST | 0.99 ms | 0.57 ms |
   | An ordinary JSON POST | 1.37 ms | 0.73 ms |
   | A GET with an attack | 0.95 ms | 0.51 ms |
   | A form of 9 KB | 22.23 ms | 2.88 ms |
   | Level 1, a form with a comment of 1 KB | 3.08 ms | 0.84 ms |
   | Level 1, a form with a comment of 10 KB | 24.21 ms | 3.07 ms |
   | Level 1, a form with a comment of 100 KB | 235.06 ms | 25.93 ms |
   | Level 1, a form with 10 KB of prose | 60.47 ms | 3.07 ms |
   | Level 1, a form with 10 KB of base64 | 43.69 ms | 8.48 ms |
   | Level 1, a form with 400 fields | 16.63 ms | 11.11 ms |
   | Level 1, JSON with 10 KB of text | 60.71 ms | 2.86 ms |
   | Level 1, a GET with a query of 4 KB | 25.49 ms | 1.94 ms |
   | Level 4, a form with a comment of 1 KB | 9.07 ms | 1.57 ms |
   | Level 4, a form with a comment of 10 KB | 75.21 ms | 5.64 ms |
   | Level 4, a form with a comment of 100 KB | 746.25 ms | 47.59 ms |
   | Level 4, a form with 10 KB of prose | 134.90 ms | 5.64 ms |
   | Level 4, a form with 10 KB of base64 | 101.65 ms | 13.83 ms |
   | Level 4, a form with 400 fields | 44.23 ms | 24.00 ms |
   | Level 4, JSON with 10 KB of text | 135.08 ms | 5.27 ms |
   | Level 4, a GET with a query of 4 KB | 55.98 ms | 3.56 ms |
   | A response of 2 KB | 0.97 ms | 0.70 ms |
   | A response of 50 KB | 1.61 ms | 1.32 ms |
   | A response of 50 KB with an SQL error | 15.20 ms | 1.99 ms |
   | A response of 512 KB | 8.81 ms | 8.37 ms |
   | A response of 512 KB, gzip | 9.32 ms | 8.86 ms |

   The goal is met: at level 1, 10 KB of text 3.07 and 2.86 ms (at most 5), 100 KB 25.9 ms (at most 35); at level 4, 10 KB of text 5.64 and 5.27 ms (at most 25); ordinary requests and responses faster, not slower. Level 4 did better than the prototype (17.8 ms) because RE2 now also finds the matched text (O3): the text of section 1.5 matches rule 932235 at level 4, and Go's `regexp` took 13 ms to find where. What remains slow is many small values (400 fields: 11 ms at level 1), where the time is per value, not per byte.
6. Stage 6, the full checks, 8 December 2026.
   1. `ids-offline -json -show-values` with the program of `648ad74` and the new one gives the same output, request by request, on the CRS request tests (5,072 requests, 4,623 flagged), the CSIC requests with `crs-first-engine.json` (272 of 1,000) and with `csic-shop.json` (172), the attack variants with a copy of `lab-site.json` (799 of 1,300), the 119 requests with a response (112), and the 60 hostile requests (60). The CRS run took 4.1 s instead of 5.9 s, the hostile one 5.7 s instead of 20.5 s.
   2. The lab through Caddy (`lab/lab.sh build equality responses leaks`): the 396 CSIC requests give the same request records live as offline, 396 copies analysed, none dropped; the response scenario's types, sizes and upgrade as before; the 27 leaks give their rules in every encoding, all as expected.
   3. `go test -race`, run alone: `internal/engine` passed in 45 minutes (2,722 s), with RE2 in every test that loads rules and with `TestRE2ChangesNothing`; `internal/config` passed. `internal/engine/operator` did not finish in 30 minutes, because under the race detector the long comparison tests of note 4, which take 71 of the package's 93 seconds without it, run many times slower; with `-short`, which leaves them out, it passed in 139 s. Those tests run in one goroutine, so the race detector can find nothing in them. The full run, with a limit of 300 minutes, passed in about 30 minutes: `TestRE2MatchesAsGo` alone took 783 s, the tests on long values and on stray bytes 331 s and 309 s.
   4. `gofmt` and `go vet` find nothing, in the module and in `caddy-module`.
   5. The release (choice 7), built from the working tree as 0.2.0-rc.1 to test and then removed: 39.0 MB, against 30.7 MB for 0.1.0 of 7 December 2026, which had neither the response rules nor RE2. Built the release's way, each program is about 3 MB larger with RE2 than at `648ad74`: `ids-live` 9.4 MB instead of 6.3, `ids-offline` 9.4 instead of 6.3, `ids-config` 8.2 instead of 5.3, `ids-dashboard` 18.1 instead of 14.8. Its `licenses/` folder has the 13 files: the six of 0.1.0 and `brotli`, `klauspost/compress`, `go-re2`, cre2, RE2, Abseil and wasi-libc.
   6. `tools/release.sh -commit` of a commit before RE2 fails at the licences: the script of the working tree looks for `go-re2` in that commit's modules. A release is made with the script of its own commit, so this is no fault in use.
7. Stage 7, the close, 8 December 2026: this section, the progress, the main plan's section 11.51, `context.md`, the index and the project history.
