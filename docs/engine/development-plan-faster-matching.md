# Development plan: faster matching of large values

Written: 7 December 2026, when the user asked to make the response rules faster ("Lets make it faster do a plan /plan"), after the response rules' lab measured their cost ([development-plan-response-rules.md](development-plan-response-rules.md), note 9).

Status: decisions J1–J6 approved by the user on 7 December 2026, all as recommended, with the choices of section 4 ("go ahead and start i approve your recomendattions"); the user asked for the response rules' work to be committed and pushed first. Work started the same day.

## 1. What was measured (7 December 2026)

### 1.1. The cost

`go run ./lab/resptime`: one worker's time for one copy, 400 runs a case, with `configs/crs-first-engine.json` at level 1.

| Response | Median | 99th percentile |
| --- | --- | --- |
| None, the request alone | 0.3 ms | 0.7 ms |
| A page of 2 KB | 0.5 ms | 1.3 ms |
| A page of 50 KB | 4.3 ms | 5.2 ms |
| A page of 50 KB with an SQL error | 18.8 ms | 20.6 ms |
| A page of 512 KB | 40.0 ms | 42.1 ms |
| A page of 512 KB, gzip | 40.4 ms | 43.4 ms |

### 1.2. Where the time goes

1. A CPU profile of those runs: 62% in the phrase matcher (`operator.pm.Match`), 15% in the check that a value is ASCII (`isASCII`), about 15% in Go's regular expressions.
2. Each phrase list alone is quick: over the 512 KB page, CRS's lists take 0.7 to 1.7 ms each, 1.5 to 3.3 ns a byte.
3. Each of the 60 response detection rules, run alone, adds 1 to 2 ms on the 512 KB page, whatever its test: an anchored expression such as `^<title>PHP Web Shell</title>` adds 1.1 ms, and `@contains <title>punkholicshell</title>` 1.4 ms. So the cost is not in the tests but in what every rule does before its test.
4. The cause: 51 of the 52 response regular expressions have a word prefilter (`operator/prefilter.go`, plan F of the request rules): before the expression runs, the phrase matcher looks for its words in the value. On a short request value that made the engine two to three times faster. On a body, each rule makes its own full pass: with the 7 `@pmFromFile` rules, 58 passes of the phrase matcher and 52 ASCII checks over the same 512 KB, before any expression runs.

| Side | Regular expressions | With a word prefilter | `@pm` and `@pmFromFile` |
| --- | --- | --- | --- |
| Request files | 268 | 144 | 18 |
| Response files | 52 | 51 | 8 |

### 1.3. How others do it

| Who | How |
| --- | --- |
| Hyperscan (Intel; used by Snort and Suricata) | Splits each pattern into fixed strings and the rest; the strings of all patterns are found together, and a pattern's expensive part runs only when its strings were found. Its multi-string matchers (FDR, Teddy) use SIMD |
| Rust's `aho-corasick` crate | Keeps all states in one block of memory (the "contiguous NFA"), and offers a DFA, faster but often much larger, that maps the 256 byte values to fewer classes to stay small |
| Coraza | One Aho-Corasick per `@pm` rule, from a library; its own write-up and a later library's notes say most of its time goes to regular expressions, not to `@pm` |

## 2. What follows

1. The largest waste is the same work repeated: 58 passes over one body to find out, rule by rule, whether its words are there. Hyperscan's answer is one pass that finds the words of all rules at once.
2. Each pass could also be faster (a table for the first steps, one block of memory), but a full table of every step for CRS's lists would take about 42 MB (83,000 states, 45,000 of them for `php-errors.data` alone).
3. A short request value is already fast; the request side was tested at length (Coraza, CRS's tests, fuzzing). The change should reach large values only, and change no result.

## 3. Decisions

Approved by the user on 7 December 2026, each as its recommendation says.

### J1. The approach

1. A: one shared scan per large value: the words of every rule's prefilter and the phrases of every `@pm` and `@pmFromFile`, in one automaton, run once over the value; a rule none of whose words are in the value is passed over, and a rule whose words are runs its test as today.
2. B: a faster phrase matcher for every pass: one block of memory, a full table for the first steps, byte classes.
3. C: A first; then B only if the goal of J4 is not met.

Recommendation: C.

### J2. Which values the shared scan covers

1. A: values of at least 4 KiB (in practice bodies and very large fields); shorter values as today.
2. B: every value.

Recommendation: A. A short value gains little, and the request side stays as tested.

### J3. The ASCII check

1. A: once per large value, kept with the shared scan's result.
2. B: a faster check (eight bytes at a time), still made by every rule.

Recommendation: A, with B for the values under the threshold too if it costs nothing to keep.

### J4. The goal

1. A: at level 1, a response of 512 KB at most 10 ms at the median (now 40 ms), one of 50 KB at most 1.5 ms (now 4.3 ms); a request alone no slower than now (0.3 ms).
2. B: no fixed goal; as fast as stage 3 makes it.

Recommendation: A.

### J5. Proof that nothing changes

1. A: the same matches, captures, scores and records on everything that is checked today (CRS's 5,174 tests at four levels, the four Coraza references, the four standard runs of `ids-offline`, the lab's leaks), and a differential test: every rule run both ways, with and without the shared scan, on large values made for it (CRS's test bodies padded, the response examples, text with each rule's words planted at the start, the middle and the end), and fuzzing of the shared scan.
2. B: the existing checks only.

Recommendation: A. The prefilter of plan F was accepted on the same kind of proof.

### J6. A memory limit

1. A: the shared automaton at most 16 MB for CRS 4.30.0 at load, and at most 64 KB a large value while a copy is analysed.
2. B: no limit.

Recommendation: A.

## 4. Choices of how

Approved with the decisions on 7 December 2026.

1. The shared automaton is built when the rules are loaded, from the words of every active rule that has them (the first rule of a chain and its chained rules alike), all in lower case as the prefilter keeps them; each rule keeps the numbers of its words.
2. A scan of a value records which words occur, following the dictionary links so that every word that ends at a position is seen, not only the longest.
3. The result is kept for the transaction, by the value's identity (where its bytes are and its length): every rule that reads the body without a transformation shares one scan. A value that a transformation made (`t:lowercase`) is another value; when it is large it gets a scan of its own, once.
4. A rule passed over behaves exactly as when its test does not match: the same trace entry, nothing set. A negated test (`!@pmFromFile sql-errors.data`, CRS rule 951100) is treated as its negation: no word found means it matches.
5. A rule's test still runs, as today, whenever one of its words is found, so its captures and `Match.Excerpt` come from the test itself.
6. The old path stays callable in tests, so that every rule can be run both ways.
7. `lab/resptime` gets a report per rule (`-per-rule`), from the measurement of section 1.2, item 3.

## 5. Stages

1. The plan: this document; after the decisions, the main plan's section 11.50, `context.md` and the documents' index.
2. The measurement: Go benchmarks of a request, and of responses of 2 KB, 50 KB and 512 KB, plain and with a leak; `lab/resptime -per-rule`.
3. The shared scan (J1 A, J2, J3): built at load, kept for the transaction, used by the regular expressions' prefilters and by `@pm` and `@pmFromFile`. Checks: the differential test (J5), the existing tests, the memory (J6).
4. Measured against the goal (J4). If it is met, stage 5 is left out, with the numbers.
5. Only if the goal is not met: the phrase matcher's per-byte cost (J1 B), with the same differential test against the matcher of today.
6. The full checks: CRS's tests, the Coraza references, the four standard runs, the lab's leaks through Caddy, `go test -race` run alone, fuzzing of the shared scan (60 s).
7. The close: `crs-4.30.0-ruleset.md` (the speed), the response rules' plan, the main plan, `context.md`, `docs/project-history.md`, the index.

## 6. Checks

1. Nothing changes in what is found: J5.
2. The times of J4 with `lab/resptime`, before and after, on the same machine.
3. The memory of J6, measured at load and for a 512 KB response.
4. `gofmt -l .`, `go vet ./...`, `go test ./...`; `go test -race` for the packages changed, run alone.

## 7. Progress

| Stage | Status |
| --- | --- |
| Decisions J1–J6 | Approved by the user on 7 December 2026, all as recommended |
| Choices 1–7 | Approved with them |
| 1. The plan | Written 7 December 2026 |
| 2.–7. | Not started |

## 8. Notes from the work

None yet.

## 9. Sources

1. The measurements of section 1: `lab/resptime`, a CPU profile of it, and two measurements made for this plan in temporary tests (each phrase list over 512 KB; each response rule alone), on 7 December 2026 on this machine.
2. [Hyperscan: A Fast Multi-pattern Regex Matcher for Modern CPUs (NSDI 2019)](https://usenix.org/system/files/nsdi19-wang-xiang.pdf): patterns split into strings and automata, the strings found first as a prefilter.
3. [Harry: SIMD multi-literal matching (Teddy, FDR, Aho-Corasick compared)](https://haoxufd.github.io/files/Harry.pdf).
4. [Rust `aho-corasick`, DESIGN.md](https://docs.rs/crate/aho-corasick/0.7.6/source/DESIGN.md) and [its DFA](https://docs.rs/crate/aho-corasick/latest/source/src/dfa.rs): the contiguous NFA, the DFA, byte classes, prefilters.
5. [go-aho-corasick (wasilibs)](https://www.github.com/wasilibs/go-aho-corasick) and [How OWASP Coraza improved performance by 100x](https://medium.com/@jptosso/how-owasp-coraza-improved-performance-by-100x-38d982371ea9): Coraza's `@pm`, and that its time goes mostly to regular expressions.
