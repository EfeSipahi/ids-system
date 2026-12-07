# Example requests

| Path | Content |
| --- | --- |
| `path-traversal.json` | Hand-picked starter examples: four CRS cases and two normal requests |
| `secrets.json` | Seven requests with a secret in each place a secret can be (form, cookie, Authorization, Proxy-Authorization, token parameter, JSON, multipart, Referer), each carrying an attack so that CRS rules match right at the secret. Used by the masking test of the records (R4); every secret contains `S3CR3T` |
| `common-exceptions.json` | Hand-written examples for rule file 905, which has no CRS tests: the exceptions for Apache's own health-check requests |
| `crs/` | The CRS 4.30.0 regression tests of all request rule files, at all paranoia levels: 290 files, one per rule, 5,072 tests; and of the response rule files 950 to 959: 34 files, 102 tests, each with its response (added 7 December 2026). All must pass with `testdata/crs-tests.json` |
| `responses.json` | 17 requests with a response that leaks or must not match, plain and in each encoding the IDS unzips (gzip, deflate, br, zstd), one the IDS can't read, and leaks before and after the 512 KiB limit. Written by `go run ./tools/response-examples` (docs/engine/development-plan-response-rules.md) |
| `generated/` | 1,300 generated requests without expectations, used to compare our engine with a reference engine: path traversal, file access, and SQLi/XSS variants. Written by the three `tools/generate_*_variants.py` scripts |

What a request can expect:

| Field | Meaning |
| --- | --- |
| `expect_ids` | Rules that must match |
| `no_expect_ids` | Rules that must not match |
| `expect_log` | A pattern that the log line of at least one match must contain |
| `no_expect_log` | A pattern that no log line may contain |

A log line is built from a match in the bracket form of ModSecurity:
`[id "930110"] [msg "Path Traversal Attack (/../)"] [data "Matched Data: ..."]`.

A body is given as text in `body`, or in base64 in `body_base64` when it is
not UTF-8 text.

A request may carry the application's answer in `response` (added 7 December
2026, B3 of `docs/engine/development-plan-response-rules.md`); the rules of
phases 3 and 4 then run on it:

| Field of `response` | Meaning |
| --- | --- |
| `status` | The status code, 200 when left out |
| `version` | The protocol, the request's when left out |
| `headers` | A list of [name, value] pairs, as for the request |
| `body`, `body_base64` | The body, as for the request; a compressed body goes with its `Content-Encoding` header, and the rules read it unzipped |

A request may say who sent it and when:

| Field | Meaning |
| --- | --- |
| `remote_addr`, `remote_port` | The client's address and port |
| `server_addr`, `server_port` | The address and port the request was sent to |
| `time` | When the request reached the server, RFC 3339, such as `2026-11-18T14:02:31Z`. Only `ids-offline -replay` uses it: the records then carry this time instead of the moment of the analysis. No rule reads it. Added 20 November 2026 |

None of the files here has a `time`; a replay needs a copy with times.

## The `crs/` directory

These files are generated. Do not edit them by hand; change the script and
run it again from the project directory:

```
python3 tools/convert_crs_tests.py --files 901 911 913 920 921 922 930 931 932 933 934 941 942 943 944 949
python3 tools/convert_crs_tests.py --files 950 951 952 953 954 955 956 959
```

A response file's test sends its request to `/reflect` of CRS's test backend,
albedo, whose JSON body says what the response is; the script writes that
response as `response`, following albedo's code (a body that is not a JSON
object gets status 400). File 980 is not converted: its three tests expect
its rules of phase 5, which the IDS leaves out.

The script reads `coreruleset-4.30.0/tests/regression/tests/` and applies the
same steps to each request that the CRS test runner (go-ftw) applies before
it sends one, for example adding a `Content-Type` header to a body that has
none. The steps are listed at the top of the script.

22 CRS tests are not converted. They expect only an answer of the web server
(a status code), which an offline engine does not have. All are in files 920
and 921. `tools/crs-test-overrides.yaml` changes two tests, each with a reason.

The CRS tests are written for a test setup: paranoia level 4 and rule 900005
of the CRS test README, which sets limits such as the length of arguments.
`testdata/crs-tests.json` is the product configuration plus that rule (in
`testdata/crs-test-setup.conf`). To see how many tests of each rule the engine
passes:

```
go run ./cmd/ids-offline -config testdata/crs-tests.json -requests testdata/requests/crs -summary
```

All rules are active and all 5,174 tests pass, 5,072 of request rules and 102 of response rules. (File `944000` is named after no rule; its one test is about a `text/plain` body.) A test would count as "not
inspected" if its expectation were not met and its body could not be read to
its end.
