# Development plan: response rules (K8)

Written: 7 December 2026, when the user asked to implement the response rules ("Lets implement response rules /plan"). K8 (main plan, section 11.16) held them back until a proxy gave copies of responses; Caddy's copier has done so since 18 November 2026 (T4), and C6 of the proxy plan left the unzipping of response bodies to this step.

Status: decisions B1–B11 approved by the user on 7 December 2026, all as recommended ("Approve all and start", after the four critical ones, B4, B5, B9 and B2, were put to the user apart); the choices of section 4 with them. Work started the same day.

## 1. What was checked first (7 December 2026)

### 1.1. The code today

1. The engine refuses a rule of phase 3, 4 or 5: "phase N is not supported; only request phases 1 and 2 are" (`internal/engine/compile.go`).
2. A rule set is the setup file and every `rules/REQUEST-*.conf` of its version, in name order (`internal/config/config.go`); no `RESPONSE-*.conf` file is loaded.
3. The copier sends the response's status and headers always, and its body for `text/plain`, `text/html` and `text/xml`, up to 512 KB (T4, `docs/live/copy-format.md`).
4. `ids-live` puts the response's status, type, encoding and sizes in the record, but not its body, and runs no rule on it (`docs/records/records-format.md`, `response`).
5. Behind Caddy's `reverse_proxy`, a client that accepts gzip gets a compressed body, and so does the copier (`copy-format.md`, section 4.3). Browsers accept gzip, so most responses a browser gets from a compressing application arrive compressed.
6. The request files of `ids-offline`, the Test tab, the Sandbox and Analyse files have no response part (`testdata/requests/README.md`).
7. The score is the inbound score, and an alert is that score at its threshold or a profile in `alert` mode that found something (`internal/result/result.go`).

### 1.2. CRS 4.30.0's response files

| File | Rules | Detection rules | At level 1 | At level 2 | CRS tests |
| --- | --- | --- | --- | --- | --- |
| 950 data leakages | 15 | 4 | 3 | 1 | 14 |
| 951 SQL errors | 25 | 16 | 16 | 0 | 22 |
| 952 Java | 9 | 1 | 1 | 0 | 10 |
| 953 PHP | 12 | 4 | 3 | 1 | 19 |
| 954 IIS | 13 | 5 | 4 | 1 | 7 |
| 955 web shells | 35 | 27 | 26 | 1 | 10 |
| 956 Ruby | 10 | 2 | 1 | 1 | 17 |
| 959 outbound score | 28 | 0 | 0 | 0 | 3 |
| 980 correlation | 21 | 0 | 0 | 0 | 3 |

1. The 59 detection rules read `RESPONSE_BODY` (59 times), `RESPONSE_STATUS` (2) and `RESPONSE_HEADERS` (1), with operators the engine already has (`@rx`, `@pmFromFile`, `@pm`, `@contains` and the number comparisons) and seven data files (`sql-errors.data`, `php-errors.data`, `web-shells-php.data` and four more). None runs at levels 3 or 4.
2. They add to an outbound score (`tx.outbound_anomaly_score_pl1` to `pl4`), apart from the inbound one. File 959 adds it up and compares it with `tx.outbound_anomaly_score_threshold`, 4 by default (file 901), so one rule of severity error (4) or critical (5) is enough.
3. Rule 950020 skips every response rule when `Content-Encoding` names gzip, compress, deflate, br or zstd: a compressed body can't be read by the rules.
4. `tx.crs_skip_response_analysis=1` turns the response rules off. `crs-setup.conf.example` warns that they are on by default and that an application can be attacked with a "Response Filter Denial of Service": an attacker makes the application show text the rules match (a stored comment with an SQL error message, for example), and a WAF then blocks those pages for everyone.
5. File 980 runs at phase 5 and only writes ModSecurity's log line with both scores.
6. CRS's 105 response tests send a request to `/reflect` of its test backend with a JSON body saying what the response is: `body` (77 tests), `status` (4) and `headers` (2).

### 1.3. How others inspect responses

| Product | Response bodies | Compressed bodies |
| --- | --- | --- |
| ModSecurity | Only with `SecResponseBodyAccess On`; it costs memory and response time | Version 2 as a reverse proxy can ask the application not to compress (`SecDisableBackendCompression`); version 3 can't |
| CRS's decompress plugin | For ModSecurity | gzip only, into a variable of its own, with Lua |
| Suricata | Rules read the response body (`file_data`, `http.response_body`) | Unzipped before the rules; over HTTP/2, gzip, deflate and brotli, with a limit on how much a body may grow |
| Cloudflare Sensitive Data Detection | Text, HTML, JSON and XML responses up to 1 MB, outside the response path | No matched text is logged |

What they share: a separate response score or rule set; a size limit; inspection after unzipping where the product can; and a way to turn response inspection off for an application.

### 1.4. What follows for this IDS

1. The IDS never blocks, so the RFDoS of section 1.2, item 4, can't take a page down here; it can only make alerts, one per view of such a page. Marks and exceptions handle it as for any false positive.
2. A client chooses the encoding with `Accept-Encoding`. If the IDS unzipped only gzip and deflate (T4), an attacker who reads leaked data could ask for br or zstd and the response rules would never see it.
3. The response rules need a response in every place a request is analysed today: live copies, request files (CRS's tests, the Test tab, the Sandbox, Analyse files) and the Coraza reference.

## 2. Decisions

Approved by the user on 7 December 2026, each as its recommendation says. The user asked for the critical ones only ("Are there any critic decision to ask me just ask critic ones"): B4 (two new libraries), B5 (it changes T4), B9 (what a record keeps of a leak) and B2 (it changes the installed IDS); then approved all eleven ("Approve all and start").

### B1. Which response files run

1. A: files 950–956 and 959; file 980 left out with a reason ("phase 5, only ModSecurity's log line"), as the record already carries both scores.
2. B: all of them, 980 included, which needs a phase 5.

Recommendation: A.

### B2. On by default

1. A: on for every policy that names CRS, as CRS ships them; off for every application or one with CRS's own setting `tx.crs_skip_response_analysis`, an exception the dashboard already makes (a CRS setting). Every configuration's fingerprint changes once, and `ids-live` starts a new run after the update.
2. B: off unless the policy turns them on with a new field.

Recommendation: A.

### B3. Where responses come from

1. A: both inputs: the live copies, and an optional `response` (status, headers, body) in request files, so CRS's tests, the Test tab, the Sandbox and Analyse files can run response rules.
2. B: live copies only.

Recommendation: A.

### B4. Compressed bodies

1. A: gzip and deflate unzipped (T4, Go's standard library); br and zstd not analysed and counted.
2. B: gzip, deflate, br and zstd unzipped, with two new libraries: `github.com/andybalholm/brotli` (MIT) and `github.com/klauspost/compress` (BSD-3-Clause and Apache-2.0; already in the module graph of our Caddy build).

Recommendation: B, as with A a client asking for br or zstd hides a leak from the IDS (section 1.4, item 2).

### B5. Which response types the copier copies by default

1. A: as T4: `text/plain`, `text/html`, `text/xml`; a site adds others in its `ids_copy` block.
2. B: also `application/json`, which APIs answer with, and in which an SQL error or a stack trace is as readable as in HTML.

Recommendation: B. It changes T4's default, and copies a little more of each API response.

### B6. The score and the alert

1. A: as CRS: a separate outbound score with its own threshold (CRS's, 4 by default); a record is an alert when either score reaches its threshold, and `alert_by` names "response rules".
2. B: one score for both.

Recommendation: A.

### B7. One record or two

1. A: one record per request and its response; each finding says its side (`request` or `response`); a response finding alone makes a record, as any finding does.
2. B: a record of its own for the response.

Recommendation: A.

### B8. A response that is not fully analysed

1. A:
   1. not analysed by design (a type that is not copied, no body, no response because the client left): counted only;
   2. cut at the limit, or not finished when copied: "partly inspected", counted, and shown in a record that is written anyway;
   3. can't be read (an encoding the IDS doesn't know, broken compressed data): counted, and a record of its own as an incomplete analysis (M05).
2. B: all of them only counted.

Recommendation: A. With B4's B, case 3 is rare, so its records can't flood the folder.

### B9. What a response finding keeps

1. A: the part of the body that matched, with the bytes around it, within the record's 200-byte limit; never the start of the body or the whole body. `full_requests` never keeps response bodies.
2. B: no matched text for a response finding, only the rule (as Cloudflare does).

Recommendation: A. The matched text is what an analyst judges the alert by, and the client has already received it.

### B10. The dashboard in this step

1. A: all of it: the side of each alert, shown and filtered; the alert page with the response, its findings and the outbound score; the response files on Rules; the outbound threshold and the response switch on Settings; the response counts on the Engine page; a response in the Test tab, the Sandbox and Analyse files.
2. B: alerts, the alert page and Rules now; the Test tab, the Sandbox and Analyse files later.

Recommendation: A.

### B11. Own rules and profiles

1. A: they stay request-only in this step; conditions on a response wait for decisions of their own.
2. B: own rules may also test a response's status, headers and body now.

Recommendation: A.

## 3. What changes, by part

| Part | Change |
| --- | --- |
| Engine | Phases 3 and 4; the response variables; the outbound score; file 959 protected like 949; exceptions, try-out and the trace on response rules |
| Rule set | The `RESPONSE-*.conf` files of B1 in the version's files, so in the fingerprint and in `ids-config upgrade` |
| Unzipping | gzip, deflate (and br, zstd with B4's B), up to the body limit |
| `ids-live` | The copy's response into the analysis; response counts every minute |
| Request files | An optional `response` |
| CRS tests | The response tests converted into request files with responses |
| Records | Findings' side, the outbound score, the response's analysis status |
| Reference | Coraza's phases 3 and 4 on the same requests and responses |
| Copier | The default types (B5) |
| Dashboard | As B10 says |
| Lab | Responses that leak, plain and compressed, and their cost |
| Install | The release with response rules, installed on this machine as an update after the user's approval |

## 4. Choices of how

Approved with the decisions on 7 December 2026.

1. One transaction runs phases 1, 2, 3 and 4 in that order, as ModSecurity does; the response phases run whatever the inbound score, as nothing is blocked.
2. The variables: `RESPONSE_STATUS`, `RESPONSE_PROTOCOL`, `RESPONSE_HEADERS`, `RESPONSE_HEADERS_NAMES`, `RESPONSE_CONTENT_TYPE`, `RESPONSE_CONTENT_LENGTH` and `RESPONSE_BODY`, each as Coraza fills it, checked against the reference.
3. After unzipping, the rules see the plain body and the headers without `Content-Encoding`, which is what Caddy gives a client that does not accept compression; so rule 950020 skips only a body the IDS could not unzip. The record keeps the encoding the client got and says the body was unzipped.
4. Unzipping stops at the body limit (512 KB) of plain bytes, so a small compressed body can't grow without end; a body that goes on is "partly inspected".
5. A rule of file 959 can't be left out or tried as a group, as with 901 and 949; a tried response rule puts back its outbound points too, so it never makes an alert.
6. A response rule takes the exceptions a request rule takes: a rule off, a variable skipped (such as `RESPONSE_BODY`), a group, a tag, an application's paths.
7. The request file's `response`: `status` (200 when left out), `headers` (a list of name and value pairs, as for the request), `body` or `body_base64`. The expectations stay as they are; `expect_ids` may name a response rule.
8. The CRS converter turns a test that sends a JSON body to `/reflect` into a request with that response; file 980's tests are left out with the reason. The files go to `testdata/requests/crs/` beside the request tests, one per rule.
9. The records: findings get `side` only when it is `response`, so request findings stay as they are; `outbound_score` (`total`, `threshold`, `exceeded`) only when a response was analysed; `response` gets `analysis` (`inspected`, `partly inspected`, `not inspected`), `reason`, and `decoded` when it was unzipped.
10. The live counts record gets response counts: analysed, partly analysed, and not analysed by reason.
11. The Coraza reference feeds the same response to Coraza's phases 3 and 4; generated response variants (each leak type, plain and compressed, cut at the limit) compare the two engines rule for rule.
12. The lab's test application gets pages that leak (an SQL error, a directory listing, a PHP error, a Java stack trace, a web shell's page), each plain, gzip, br and zstd, and one over the limit; the lab measures the time a response adds in `ids-live`, at the median and the 99th percentile, with and without the response rules.
13. On the Rules page the response files are a group of their own, "Responses", with 959 shown as the outbound score.
14. Settings shows the outbound threshold and "Analyse responses" per application, both written as CRS settings.

## 5. Stages

1. The plan: this document; after the decisions, the main plan's section 11.49, `context.md` and the documents' index.
2. The engine: phases 3 and 4, the variables, the outbound score, 959 protected, exceptions, try-out and the trace. Checks: CRS's response tests pass (102: the 105 without 980's 3); the request side gives the same results on CRS's 5,072 request tests, the CSIC requests and the lab's 1,300 requests.
3. Unzipping: gzip, deflate (br and zstd with B4's B), the limit, the headers the rules see. Checks: each encoding, a cut stream, a stream that would grow past the limit, broken data.
4. The inputs: the request file's `response`, the CRS converter, `ids-offline`; `ids-live` with the copy's response and the new counts. Checks: the converted tests; a live copy gives the same findings as the same request and response from a file.
5. The records: the new fields, the matched part of a body, `records-format.md`. Checks: old records still read; a response finding alone makes a record; B8's cases.
6. The reference: Coraza on responses, the generated response variants. Checks: the same rules match in both engines.
7. The dashboard (B10). Checks: every page as each role; a browser round with `tools/spacing-check.js`.
8. The copier's default (B5), `copy-format.md`, and the lab. Checks: the lab's leaking pages give their alerts live, in every encoding; the measured cost.
9. The close: the documents, the full checks; a release, and the update of this machine after the user approves it.

## 6. Checks

1. `gofmt -l .`, `go vet ./...`, `go test ./...`; `go test -race` for the packages changed, run alone.
2. The request side is unchanged: the same findings and counts on the CRS request tests, the CSIC requests and the lab's requests; only fingerprints change, as the rule set has more files.
3. Every converted CRS response test passes, and every rule left out has a reason.
4. Coraza and the engine agree on every generated response.
5. Tests never write the user's `records/`, `configs/lab-site.json` or dashboard state, and never touch the installed IDS.

## 7. Progress

| Stage | Status |
| --- | --- |
| Decisions B1–B11 | Approved by the user on 7 December 2026, all as recommended |
| Choices 1–14 | Approved with them |
| 1. The plan | Written 7 December 2026 |
| 2. The engine | Done 7 December 2026 |
| 3. Unzipping | Done 7 December 2026 |
| 4. The inputs | Done 7 December 2026 |
| 5. The records | Done 7 December 2026 |
| 6. The reference | Done 7 December 2026 |
| 7. The dashboard | Done 7 December 2026 |
| 8. The copier's default and the lab | Done 7 December 2026 |
| 9. The close | Done 7 December 2026; committed and pushed with stages 2–8 as the user asked |

## 8. Notes from the work

1. Stage 1, 7 December 2026. The decisions and choices recorded here, in the main plan's section 11.49, `context.md` and the documents' index.
2. Stage 2, the engine, 7 December 2026.
   1. Phases 3 and 4 run after phases 1 and 2, only for a request with a response (`httpmodel.Request.Response`), whatever the request's score. The TX variables as phase 2 left them are kept (`Result.Inbound`), as CRS's file 951 also adds to the request's category score `sql_injection_score`; the record's score is read from them, so a request's score never changes because of its response. The outbound score is `tx.blocking_outbound_anomaly_score`, as file 959 adds it up, against `tx.outbound_anomaly_score_threshold`.
   2. The variables `RESPONSE_STATUS`, `RESPONSE_PROTOCOL`, `RESPONSE_HEADERS`, `RESPONSE_HEADERS_NAMES`, `RESPONSE_CONTENT_TYPE`, `RESPONSE_CONTENT_LENGTH` and `RESPONSE_BODY`, filled as Coraza fills them (read in Coraza v3.8.1's `transaction.go`): the content type is the last `Content-Type` up to its `;`; the body and its length have a value only from phase 4 on.
   3. A rule of phase 5 in a CRS file is left out with its reason (`engine.LoggingReason`); in any other file it is an error, as before. File 980's 8 rules of phases 1 and 2 are its level gates and run. With the response files, a configuration runs 611 rules at level 1 (456 before) and leaves out 17 (4 before).
   4. File 959 is protected like 901 and 949: no group or tag exception touches it, and a rule exception on it is refused with the reason. `outbound_anomaly_score_threshold` (a number) and `crs_skip_response_analysis` (0 or 1) are CRS settings an exception may give (choice 14).
   5. A match in `RESPONSE_BODY` keeps an excerpt: the matched text with the bytes around it, at most 200 (`Match.Excerpt`, B9). Where it matched comes from the first capture of `@rx` and `@pm`, or the text of `@contains` and its kind, which two web-shell rules of file 955 use. The trace counts a response rule's points on the outbound score.
   6. A rule set by version loads `RESPONSE-*.conf` after `REQUEST-*.conf`. `ids-config convert` of a format 0 file says that the rule set by version also loads the response files, and leaves them out of its check that the same files load.
   7. Checks. CRS's response tests, converted (stage 4), pass with the request tests at all four levels: 5,174 tests, of which 102 of response rules; a test runs at the level of the highest rule it expects (950020-2 expects rule 950100, of level 2). The tuning tests compare per-application exceptions with exclusions made at load over all 5,174, with an exception on a response rule of each kind (`951120` skips `RESPONSE_BODY`, `953120` off). The request side is unchanged: with the program of `a529722` and the new one, `ids-offline -json -show-values` gives the same output, request by request, on the 5,072 CRS request tests (4,623 flagged at level 4), the 1,000 CSIC requests with `crs-first-engine.json` (272) and `csic-shop.json` (172), and the 1,300 attack variants with a copy of `lab-site.json` (799).
3. Stage 3, unzipping, 7 December 2026 (`internal/httpmodel/response.go`).
   1. `httpmodel.NewResponse` unzips gzip (and `x-gzip`), deflate (a zlib stream, and a bare one when that fails), br and zstd, in the reverse order of the `Content-Encoding` header's codings; `identity` changes nothing. It reads at most the limit, 512 KiB, plus one byte, so a small body can't grow without end (a gzip body of 64 MiB of zeros reads 512 KiB); a zstd body may not ask for a window over 8 MiB, the most RFC 9659 lets an HTTP sender use.
   2. A body the copier cut is read up to the cut ("partly inspected"); a body over the limit too. An unknown encoding or broken data is "not inspected" and `Unreadable`, the headers as received, so rule 950020 skips the response rules as CRS does. After unzipping, the rules read the headers without `Content-Encoding` and `Content-Length`. Each status has a short cause for counting (`Cause`).
   3. The two libraries were added (B4): `github.com/andybalholm/brotli` v1.3.0 (MIT) and `github.com/klauspost/compress` v1.20.1 (BSD-3-Clause and Apache-2.0), the version our Caddy build already has. The Caddy module's tests reach them; the Caddy build does not, as the copier uses only the frame format.
4. Stage 4, the inputs, 7 December 2026.
   1. A request file's example takes `response` (`status`, `version`, `headers`, `body` or `body_base64`); `testdata/requests/README.md` says so.
   2. `tools/convert_crs_tests.py` converts a response file's tests: their request goes to `/reflect` of CRS's test backend, albedo, whose JSON body is the response. The script follows albedo's `server/server.go`, read for this: a body that is not a JSON object gets status 400 and "Invalid JSON in request body" (CRS tests 953100-1 to -7 send plain text on purpose), a field it does not know is ignored and names match without regard to case (956100-10 sends `fileuploaderror`), and a non-empty `body` wins over `encodedBody`. go-ftw's `retry_once` is dropped. File 980 is not converted: its tests expect phase 5. 34 files, 102 tests, in `testdata/requests/crs/`; converting the request files again gives the same 290 files byte for byte.
   3. `testdata/requests/responses.json`, 17 requests with a response, written by `go run ./tools/response-examples`: an Oracle error, a directory listing and a normal page, plain and in each of gzip, deflate, br and zstd; an unknown encoding and data said to be gzip that is not; a leak after and before 560,000 bytes. All 17 meet their expectations with `ids-offline`.
   4. `ids-live` gives a copy's response to the analysis (`live.Response`): the copy's status, headers and body; "not finished" makes the body unfinished; "type not copied", "upgraded" and "handler error" say it was left out. Through the socket, 1,437 requests, 119 of them with a response, give the same records as from files.
   5. The minute counts have `responses`: inspected, empty, and partly or not inspected by cause; left out when no request had a response. A response that can't be read counts as incomplete.
5. Stage 5, the records, 7 December 2026.
   1. A record has `outbound_score` when the response was read, and is an alert when its score or its outbound score reaches the threshold; `alert_by` names "response rules". A finding of a response rule has `side: "response"`. Its `matched` is the excerpt, never the start or the whole of the body; `full_requests` keeps no response body.
   2. `response` has, besides what the live input knew, `analysis`, `reason`, `unreadable` and `decoded`; a request file's response gets one from its own headers. An unreadable body makes `analysis.complete` false, with an issue of part "response", and makes a record of its own.
   3. Every place that decided an alert from the score alone also counts the outbound score (`result.Record.RulesAlert`): `ids-offline`'s summary, Analyse files, the Sandbox. `ids-offline`'s text output has a line for the response and its outbound score. At level 1, `ids-offline` flags 2,998 of the 5,174 CRS tests: the 2,916 of the request tests as before, and 82 of the 102 response tests.
6. Stage 6, the reference, 7 December 2026. `tools/coraza-reference` reads a policy of format 1 (the rule set by version, as the IDS loads it), patterns in `-requests`, and a request's `response`, which it gives to Coraza's phases 3 and 4 with the copier's types and limit and `ctl:forceResponseBodyVariable`. Coraza does not unzip, so the program unzips as the IDS does and the comparison is of the rules. `testdata/reference/coraza-responses.json` and `-pl4.json`, 119 requests each: no difference in the response rules of files 950 to 956, rule 959100 or the outbound score, at level 1 (92 with a match) and level 4 (117). Two of CRS's response tests send a `text/plain` body, which Coraza reads as a form, so its rule 920240 looks at `REQUEST_BODY`: the known difference of a body without a reader, now allowed for that rule with its reason. The 980 rules are left out on both sides.
7. Stage 8, the copier's default (B5), 7 December 2026: `application/json` joins `text/plain`, `text/html` and `text/xml` in `ids_copy`'s `response_types`; `copy-format.md`, section 6.2, says so. (Until stage 7 the Sandbox and the Test tab skipped the response tests in their own checks; they take them since.)
8. Stage 7, the dashboard (B10), 7 December 2026.
   1. The alerts list: a "Response" badge on a record in which a response rule found something, its tooltip the outbound score; a filter "Found in", the request or the response (`side`), kept in the page's address and shown as a chip. The response files' rules have groups of their own in the attack-group filter: Data leakage, SQL error leakage, Java error leakage, PHP leakage, IIS leakage, Web shell, Ruby error leakage; 959 is "Outbound score" and 980 "Correlation", which count as no attack.
   2. An alert's page: "Response score" in the Decision card and in the summary line; the response's findings in a card of their own below the request's, each with the part of the body that matched; the Response card for every record with a response, files too, with how far the rules read the body and whether the IDS unzipped it.
   3. The Rules page: the response files under a heading "Responses", the others under "Requests", when the sections are in file order (choice 13). Settings: the two CRS settings, `outbound_anomaly_score_threshold` and `crs_skip_response_analysis`, are in the list an exception may give, as every CRS setting is (choice 14).
   4. The Engine page: "Responses in the last hour", from the live run's counts: read whole, without a body, read in part and not read, by cause.
   5. The Test tab and the Sandbox: a box "Response" beside the request, raw HTTP text (`offline.ParseRawResponse`, `offline.RawResponse`: a status line, headers, an empty line, the body; a compressed body can't be written so). A CRS response test opened from the picker fills it. The Test tab's answer has the response's findings in a table of their own and the response score; a mix's request keeps its response, and the mix's and the IDS's outcome show the response score. The Test API takes the response at the end of the body, its length in bytes in the query (`response=N`), so no separator can meet the request's text. Analyse files reads request files with responses as `ids-offline` does.
   6. The preview of a change works out the outbound score of a record from its response findings, as it works out the score: switching a response rule off takes away the alert it made.
   7. Checks. `go test ./...`; new tests for the list and the side filter, the preview of a response rule switched off, and the Test API with a response; the Sandbox's checks over every CRS test now take the 102 response tests (5,168 tests, 2,993 alerts; 4,116 expectations of single rules checked, none unmet). A browser round on a dashboard of scratch records (the response examples, CRS's 950 and 951 tests, a live run with response counts): the side filter (41 records), an alert unzipped from gzip with its two response findings and the response score 9 of 4, the Rules page's headings, the Engine page's counts, a CRS response test on the Test tab (response score 10 of 4, the expectation met), a mix's request with a response (the mix and the IDS: an alert, response 5 of 4); no script error. `tools/spacing-check.js`, 25 pages in 3 views: the response box touched the request's text box on the Test tab (0 px), now 12 px, as a form's parts; the box is 8 rem high, not the 18 of a request. The one finding left is the Engine page's banner (install plan, note 8), which waits for the user.
9. Stage 8, the lab (choice 12), 7 December 2026.
   1. The test application answers `/lab/leak?kind=…&enc=…&pad=…`: an Oracle error with a Java exception (status 500), a directory listing, PHP source, a web shell's page or a normal page, compressed by the application with gzip, deflate, br or zstd, after a filler of `pad` kilobytes. `lab/lab.sh leaks` sends each kind in each encoding through Caddy with `ids_copy`, and two Oracle pages after 600 KB of filler, and checks every record. All 27 as expected: each leak gives its rules in every encoding, the record says which coding the IDS undid, a normal page gives nothing, and a leak after 600 KB is not read (the copier's 512 KB) while rule 950100 still finds the status 500.
   2. Found on the way: the client must send `Accept-Encoding`, as a browser does; without it Caddy's proxy asks the application for gzip itself and unzips the answer (`copy-format.md`, 4.3), so a gzip body never reaches the IDS compressed. The lab's site without the copier listens on `LAB_PLAIN_PORT`, 8443 by default, which is taken where the IDS is installed (its dashboard listens there); `tools/csic_to_examples.py` finds the CSIC files where `ids-model` keeps them now, `archive/`.
   3. The time a response adds, `go run ./lab/resptime` (the engine as one worker of `ids-live` runs it, 400 runs a case, the median and the 99th percentile), with `crs-first-engine.json`:

      | Response | Median at level 1 | 99th percentile at level 1 | Median at level 4 |
      | --- | --- | --- | --- |
      | None, the request alone | 0.3 ms | 0.7 ms | 0.8 ms |
      | A page of 2 KB | 0.5 ms | 1.3 ms | 1.1 ms |
      | A page of 50 KB | 4.3 ms | 5.2 ms | 5.2 ms |
      | A page of 50 KB with an SQL error | 18.8 ms | 20.6 ms | 19.7 ms |
      | A page of 512 KB, the copier's limit | 40.0 ms | 42.1 ms | 44.4 ms |
      | A page of 512 KB, gzip | 40.4 ms | 43.4 ms | 44.8 ms |

      A CPU profile puts 62% of the time in the phrase matcher of `@pm` and `@pmFromFile` (seven response rules run one over the whole body, 8 ns a byte) and 15% in the check that a value is ASCII before each regular expression. A response of 50 KB costs a worker about as much as 14 requests; the site never waits (T2), and copies past the queue are dropped and counted. Making it faster was decided by the user the same day: [development-plan-faster-matching.md](development-plan-faster-matching.md), which found that most of the time is the same body scanned once per rule; with one shared scan, a 512 KB page takes 8.5 ms and a 50 KB one 1.17 ms (its note 4).
10. Stage 9, the close, 7 December 2026. `policy-format.md` (the rule set loads the response files; the switch to turn them off), `profile-format.md` (the two settings), `crs-4.30.0-ruleset.md`, `copy-format.md`, `records-format.md`, `testdata/requests/README.md`, `testdata/reference/README.md`, `context.md`, the main plan's section 11.49, `docs/project-history.md` and the documents' index. Checks: `gofmt` and `go vet` find nothing; `go test ./...` and the Caddy module's tests pass; `go test -race` passes for the packages changed, each run alone.

## 9. Sources

1. CRS 4.30.0, in this repository: `rules/RESPONSE-950` to `980`, `rules/REQUEST-901-INITIALIZATION.conf` (the outbound threshold), `crs-setup.conf.example` (`tx.crs_skip_response_analysis` and the RFDoS warning), `tests/regression/tests/RESPONSE-*`.
2. [CRS: anomaly scoring](https://coreruleset.org/docs/2-how-crs-works/2-1-anomaly_scoring/): the outbound score, its threshold of 4, and the order of the request and response rules.
3. [CRS: known issues](https://coreruleset.org/docs/7-known-issues/): libmodsecurity3 does not support `SecDisableBackendCompression`.
4. [ModSecurity v2 reference manual: configuration directives](https://github.com/SpiderLabs/ModSecurity/wiki/Reference-Manual-%28v2.x%29-Configuration-Directives).
5. [CRS body-decompress plugin](https://github.com/coreruleset/body-decompress-plugin): gzip only, Lua, a variable of its own.
6. [Suricata issue 308](https://redmine.openinfosecfoundation.org/issues/308): `file_data` reads the unzipped response body; [Suricata's HTTP/2 decompression](https://docs.rs/crate/suricata/8.0.5/source/src/http2/decompression.rs): gzip, deflate and brotli with a growth limit.
7. [Cloudflare Sensitive Data Detection](https://developers.cloudflare.com/waf/managed-rules/reference/sensitive-data-detection): the types and size it reads, outside the response path, no matched payload logged.
8. [Response Filter Denial of Service](https://blog.sicuranext.com/response-filter-denial-of-service-a-new-way-to-shutdown-a-website/), named by `crs-setup.conf.example`.
