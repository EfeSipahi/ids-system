# Record format

Written: 23 October 2026. Updated 25 October 2026: applications and profiles (A04, decisions F1–F11), only as optional fields. Updated 18 November 2026: the live input `ids-live` (A01, decisions T1–T12), as optional fields and the new record type `gap`. Updated 23 November 2026: own rules ([development-plan-own-rules.md](../engine/development-plan-own-rules.md)), two optional fields of `rules[]`. Updated 9 December 2026: `ids-alerts` reads the files too and sends the live input's alerts by syslog and webhook ([development-plan-alerts-out.md](../alerts/development-plan-alerts-out.md)); the format did not change. Updated 6 December 2026: exceptions of groups, tags and paths, and rules tried out ([development-plan-config-format.md](../engine/development-plan-config-format.md), Q4 and Q5), as optional fields. Updated 7 December 2026: the response rules ([development-plan-response-rules.md](../engine/development-plan-response-rules.md), B6 to B9), as optional fields. Updated 17 December 2026: the ML layer ([development-plan-ml-layer.md](../ml/development-plan-ml-layer.md), ML1–ML12; [build-plan-ml-layer.md](../ml/build-plan-ml-layer.md), section 6), as optional fields that appear only when the policy has an `ml` section. Checked against the code and the lab's records on 19 November 2026; the request version and response encoding of the live input are described more exactly. Schema version: **1**.

This is the contract between the programs that write records and the programs that read them. Readers never change a record file: the dashboard keeps people's marks on records, its users and its change log in its own state folder ([dashboard-state.md](../dashboard/dashboard-state.md)).

```
files:   request files ──▶ ids-offline ──writes──▶ records/*.jsonl ──reads──▶ ids-dashboard
live:    proxy copies  ──▶ ids-live ─────writes──▶ (same files)    ──reads──▶ ids-alerts ──sends──▶ syslog, webhooks
later:                                                             ──reads──▶ MCP (I1)
```

The decisions behind it are R1–R7 and V4 (main plan, section 11.22). The code is in `internal/record`. Four golden tests pin the format of a request record: `internal/record/testdata/request-record.json` without applications, `request-record-profile.json` for a request of an application with a profile, `request-record-live.json` for a request of the live input, and `request-record-ml.json` for a request with the ML layer (added 17 December 2026). Without an `ml` section in the policy, records are byte for byte what they were before the ML layer. The profile files themselves are described in `docs/engine/profile-format.md`.

## 1. Files

| File | Content |
| --- | --- |
| `records.jsonl` | The file being written now |
| `records-<UTC time>.jsonl` | A full file, renamed at rotation, for example `records-20261023T193646.751485264Z.jsonl`. The names sort from oldest to newest |
| `hash.key` | The installation key for cookie hashes (32 random bytes, hex). Made on the first run. Deleting it changes every later cookie hash |
| `records.lock` | Empty. The writer locks it while it runs (Linux only). It stays when the writer ends |

1. **Folder and permissions.** The folder is set in the product configuration (`records.dir`) or with `ids-offline -records DIR`. A folder the writer makes has permission 0700 and its files 0600, because records hold personal data such as IP addresses. Files follow their folder (since 7 December 2026): in a folder whose group may read, or read and write, every file gives the group the same, 0640 or 0660, whatever the umask, also after a rotation and after the dashboard deletes records. An installed IDS makes its records folder 2770 for the group `ids`, so that `ids-live` and the dashboard both read and write it ([development-plan-install.md](../install/development-plan-install.md), choice 4).
2. **Rotation (R5).** When `records.jsonl` would grow beyond `max_file_mb` (default 10 MB), it is renamed and a new one is started. The `start` record of the run is written again at the top of the new file, so each file can be read alone. The newest `keep_files` files are kept (default 10, the current one included); older ones are deleted. With `max_age_days` (added 21 November 2026), the full files closed more than that many days ago are deleted too, when a file is started and once a day; the dashboard's Records page can also delete a run or every record older than a date while no program writes the folder (W19 of [development-plan-dashboard-control.md](../dashboard/development-plan-dashboard-control.md)).
3. **Writing.** Each record is written as one whole line with a single write. One writer per folder: on Linux the writer takes a lock on `records.lock` (`flock`), and a second writer fails with "the records folder is in use by another writer". The lock ends with the writer, also when it crashes. Other systems have no lock, and the rule is not enforced there.

## 2. Lines

1. Each line is one JSON object in UTF-8, ending with `\n`.
2. The characters `<`, `>` and `&` are written as `<`, `>` and `&`. So a line can't be read as HTML by mistake.
3. Every line has `"type"` (`start`, `request`, `counts` or `gap`) and `"schema": 1`.
4. **Rules for readers:**
   - A last line without `\n` is still being written. Read it on a later pass.
   - Ignore fields you don't know.
   - Skip a line whose `type` you don't know (added 18 November 2026, with `gap`). `ids-dashboard` skips them and shows their number on its Engine page.
   - Skip, and count, lines that can't be read.
   - A `start` record appears again at the top of each rotated file; keep one per `run`.
   - A record's `id` is unique; a reader that meets it twice keeps the first.
5. **Schema changes.** New optional fields may be added under schema 1. Renaming or removing a field, or changing its meaning, needs schema 2.

## 3. `start`: one per run

A run usually starts with a program. Since 21 November 2026 `ids-live` also starts a new run, in the same file, when it takes a changed configuration without stopping (W13 of [development-plan-dashboard-control.md](../dashboard/development-plan-dashboard-control.md)): it writes the old run's last `counts` record, then the new run's `start` record with the new `engine.config` fingerprint. A record written in the moment of the switch may still carry the old run's ID after the new `start` record.

Written when `ids-offline` or `ids-live` starts writing records.

| Field | Content |
| --- | --- |
| `run` | Random ID of this run (26 lower-case letters and digits) |
| `time` | Start time, UTC (RFC 3339). In a replay, the time of its first request |
| `engine.version` | Version of the program, now `0.1.0-dev` |
| `engine.revision` | Git commit of the build, with `-modified` when the working tree had changes. Left out when unknown, for example with `go run` |
| `engine.crs` | Rule set signature, for example `OWASP_CRS/4.30.0` |
| `engine.paranoia_level` | Paranoia level of the configuration, 1–4. Requests of an application with its own level run at that level instead; see `application.paranoia_level` (F11) |
| `engine.config` | Fingerprint: `sha256:` over the configuration file, every rule file it loads, the paranoia level, each application's name and profile file (R7), and, with an ML layer, the `model.json` of the model and of the try model, which holds the SHA-256 of each of the package's files. It changes when any of these changes. Without applications it is the same as before profiles existed, and without an ML layer as before the ML layer |
| `engine.model` | With an ML layer only: the model's name and version, such as `lorica 6`. Added 17 December 2026 |
| `rules[]` | Every rule: `id`, `file` (base name), `line`, `phase`, `paranoia_level` (left out when the rule has none), `msg` (the rule's `msg` text as written in its file, macros such as `%{MATCHED_VAR}` not expanded; left out when the rule has none; added 24 October 2026), `active`, and `reason` when it is excluded. An own rule also has `own` (true) and, when it is not for every request, `applications`: the applications it is for, `none` standing for requests of no application (both added 23 November 2026, left out for CRS's rules). A rule the policy tries out for every request has `try_out` (true) and `try_out_reason`; a rule the policy leaves out by a group or a tag has that exception's reason as its `reason` (added 6 December 2026) |
| `applications[]` | Only when the configuration has applications. Per application: `name`, `hosts`, `paths` (left out when every path belongs to it), `profile` (file base name), `mode` (`monitor` or `alert`), `paranoia_level` (the level its requests run at), `exceptions[]` and `notes[]`. An exception is written as in the profile: `setting` and `value`, or what it names (`rule`, `group` or `tag`) with its change (`off`, `skip` or `try_out`) and, when it is for some paths only, `paths`; with `reason`, the author's `note`, `no_effect` when it changes nothing at the moment, saying why (for example a rule above the level), and for a group or a tag `rule_ids`, the active rules it covers. Added 25 October 2026; `group`, `tag`, `try_out`, `paths` and `rule_ids` added 6 December 2026 |
| `require_profile` | `true` when a request of no application gets a `no_profile` finding (F7). Left out otherwise |
| `ml` | With an ML layer only (added 17 December 2026): `model` (`lorica 6`), `engine` (the engine that runs it, `ngram-logreg`), `sha256` (of its `model.json`), `threshold` (the model's own), `mode` (the policy's: `off`, `monitor` or `alert`, for requests of no application and of applications whose profile gives none), `max_chars` (the budget of characters the model reads per request, ML7), `histogram` (`from`, `to`, `width` of the score histograms in `counts`), and `try` (the try model's `model`, `engine`, `sha256`, `threshold` and `histogram`, ML12; left out without one) |
| `input` | Where the run's requests come from: `kind` `live` and the `socket` they arrive on (`ids-live`), or `kind` `replay` and `replayed`, the real time the replay ran (`ids-offline -replay`, added 20 November 2026). Left out for request files read the ordinary way (`ids-offline`). Added 18 November 2026 |

## 4. `request`: one per request with a finding or an incomplete analysis (R1)

| Field | Content |
| --- | --- |
| `id`, `run`, `time` | Random ID of the record, the run, the time of the analysis (UTC). In a replay (`input.kind` `replay`), the time the request file gives the request instead: the requests are analysed in that order, as if they arrived then, and the `counts` records follow the same clock |
| `alert` | `true` when the score reached the threshold (R2), when the response's `outbound_score` reached its own (B6, since 7 December 2026), when the application's profile is in `alert` mode and found something (F6), or when the ML layer is in `alert` mode for the request and found something (ML3, since 17 December 2026) |
| `alert_by` | When `alert` is true and the configuration has applications or an ML layer: what made it an alert, any of `"rules"`, `"response rules"` (since 7 December 2026), `"profile"` and `"ml"` (since 17 December 2026), in that order. Left out otherwise |
| `found_by` | With an ML layer only (added 17 December 2026): every layer whose own condition was met, whatever its mode: `"rules"` (the score reached the threshold), `"response rules"`, `"profile"` (a finding), `"ml"` (the ML score over the threshold in force, or a side rule's hit). It always holds `alert_by`. Left out when empty |
| `decided_by` | `"rule layer only"`, or `"rule and profile layers"` for a request of an application whose profile is in `alert` mode. A profile in `monitor` mode does not take part in the decision. With the ML layer in `alert` mode for the request, `"rule and ML layers"` or `"rule, profile and ML layers"` (since 17 December 2026). The decision mechanism (K3) replaces this later |
| `application` | Only when the configuration has applications (F9): `name` (or `none` for a request of no application), `paranoia_level` (the level its rules ran at, F11) and `mode` (left out for `none`). The name is not an input of the ML layer |
| `profile` | Only for a request of an application, or with a `no_profile` finding: `findings[]` (`kind`, `location`, `message`; never a value of the request), `omitted` (findings beyond the first 64, when there are more), `body_checked` (`false` when the body was not read to its end, so its parameters were not judged, M05). The finding kinds are listed in `docs/engine/profile-format.md` |
| `proxy.request_id`, `proxy.received` | Live input only: the proxy's ID of the request (for Caddy, its request UUID), to find it in the proxy's logs, and when the proxy received it (UTC). `time` above is when the IDS analysed it. Added 18 November 2026 |
| `client.ip`, `client.port` | Who sent the request. For request files: the file's `remote_addr`/`remote_port`. For the live input: the client as the proxy determined it, the connection's address or the one a trusted proxy in front gave (T5). Never taken by the IDS from `X-Forwarded-For` or any other header the client sends. Left out when unknown |
| `connection.ip`, `connection.port` | Live input only: the address the proxy's connection came from. It differs from `client` when a trusted proxy is in front. Added 18 November 2026 |
| `server.host`, `server.ip`, `server.port` | The `Host` header, and the address and port the request came to |
| `tls` | Live input over TLS only (T10): `version` (for example `TLS 1.3`), `cipher`, `server_name` (SNI, left out when the client sent none), `alpn` (for example `h2`, left out when none was agreed). Record fields only, not an input of any layer. Added 18 November 2026 |
| `request.method`, `path`, `query`, `version` | The request line. Secret parameters in `query` are masked by name, and secret path parts of a profile by place: `/reset/[masked]`. For the live input, `version` is the protocol as the proxy received it: `HTTP/1.1`, `HTTP/2.0` or `HTTP/3.0` |
| `request.user_agent`, `referer`, `content_type` | These headers. Secret parameters in the Referer's query are masked |
| `request.body_length` | Body size in bytes, as the client sent it. It can be more than was inspected: see `analysis.body` |
| `request.header_names` | Header names in order, without values. For the live input, Caddy gives them in Go's canonical form (`Cache-Control`), `Host` first and the rest sorted by name (`docs/live/copy-format.md`, section 4.3) |
| `request.cookies[]` | `name` and `hash`: the first 12 hex digits of HMAC-SHA256 of the value with `hash.key`. The same session gives the same hash; the value can't be found from it |
| `response` | When the application answered: `status`, `content_type` and `encoding` (its `Content-Type` and `Content-Encoding` headers, left out when absent), `body_length` (bytes the application sent), `body_copied` (bytes the copier copied, T4), `note` (`type not copied`, `not finished`, `upgraded` or `handler error`, left out otherwise; see `docs/live/copy-format.md`, section 4.2). `encoding` is what the client got: behind Caddy's `reverse_proxy`, a client that does not accept gzip gets a plain body, which Caddy unzipped (`docs/live/copy-format.md`, section 4.3). Added 18 November 2026 for the live input. Since 7 December 2026 also for a request file's response, and with how far the response rules read the body (B8): `analysis` (`empty`, `inspected`, `partly inspected` or `not inspected`), `reason`, `unreadable` (true for an encoding the IDS can't unzip or broken compressed data) and `decoded` (the codings the IDS undid, such as `["gzip"]`). The response body itself is never recorded (B9) |
| `outbound_score` | The response's anomaly score, as CRS's file 959 adds it up: `total`, `threshold` (4 by default), `exceeded`. Only when the response rules ran. Added 7 December 2026 (B6) |
| `analysis` | `complete`, `body` (`empty`, `inspected`, `partly inspected` or `not inspected`), `body_format`, `body_reason`, `issues[]` (M05). Since 7 December 2026, `complete` is also false when the response's body could not be read, with an issue of part `response` |
| `findings[]` | `rule_id`, `severity`, `message`, `location` (for example `ARGS:id`), `matched` (the matched value; for `RESPONSE_BODY` only the part that matched with the bytes around it, at most 200, never the body itself, B9), `data` (the rule's log data), `action`, `tags`; `side` (`"response"` for a rule of the response's phases, left out for the request's; added 7 December 2026); and `try_out` (true) for a finding of a rule tried out, which added nothing to the score and can't make the record an alert (added 6 December 2026). A record whose only findings are tried out is still written |
| `score` | `total`, `threshold`, `exceeded`, `categories` (score per attack group, for example `sql_injection`). The request's score as its phases left it: a response rule that adds to a category, as CRS's file 951 adds to `sql_injection`, does not change it |
| `engine` | The `engine` fields of the run's `start` record (R7) |
| `full` | Only when `full_requests` is on, and only for alerts: `headers` (`[name, value]` pairs in order) and `body`. Off by default |
| `ml` | With an ML layer, in every request record, below the threshold too (ML4), unless the layer is `off` for the request's application. Added 17 December 2026; see section 4.1 |

### 4.1. The `ml` section

```json
"ml": {
  "model": "lorica 6",
  "mode": "alert",
  "score": 10.8108,
  "threshold": 1.2164,
  "exceeded": true,
  "field": { "location": "query", "name": "q" },
  "grams": [["'", 6.333], [" ", 1.178], ["or ", 1.045]],
  "excerpt": "1' or '1'='1",
  "rules": [{ "rule": "path", "name": "vcs" }],
  "skipped": [{ "location": "cookie", "name": "mq" }],
  "inspected": "complete",
  "try": { "model": "lorica 7", "score": 9.1, "threshold": 1.3, "exceeded": true, "field": { "location": "query", "name": "q" } }
}
```

| Field | Content |
| --- | --- |
| `model`, `mode` | The model, and the mode in force for the request: the application's, or the policy's |
| `score`, `threshold`, `exceeded` | The request's score, the highest of its fields' scores; the threshold in force (the application's own, or the model's, ML5); and whether the score is over it (strictly). `score` is left out when no field was long enough to score; `exceeded` is then false |
| `field` | Where the score came from: `location` (`path`, `query`, `body-form`, `body-json`, `body-raw`, `header`, `cookie`, `referer`, `referer-host`, `referer-path`, `referer-query`), `name` (left out for `path`, `body-raw` and the whole Referer) and `base64` (true when the score came from the readable text inside the field's base64) |
| `grams` | Up to 8 pieces of the field's text that raised the score most, each `[text, share]`: the piece, and the score it added (3 decimals). A piece is at most 64 bytes |
| `excerpt` | The field's text as the model read it (decoded, lower-cased, runs of spaces made one), at most 200 bytes, around its strongest piece |
| `masked` | `true` when the field is a secret place or holds a secret: `grams` are then left out and `excerpt` is `[masked]` (section 6, item 8) |
| `rules` | The side rules' hits: `{"rule": "path", "name": …}` for a sensitive path, such as `vcs` or `env`; `{"rule": "deser", "format", "check", "decoding", "field"}` for a serialized object (Java, .NET, PHP, Python pickle, JSON `$type`, Node). A hit counts as found whatever the score |
| `skipped` | The fields the application's ML exceptions skipped (ML8); a skipped field is not scored and not read by the side rules |
| `inspected`, `reason` | `complete`, or `partly inspected` with the reason when the request had more text than `max_chars`; the record's `analysis.complete` is then false, with an issue of part `ml` |
| `try` | The try model's `model`, `score`, `threshold` (its own), `exceeded`, `field` and `rules`; it never makes an alert (ML12) |

A request whose only finding is the ML layer's gets a record in every mode but `off` (ML4), so `monitor` shows what `alert` would do.

**Maximum lengths.** Longer text is cut at a character boundary and ends with `…`.

| Field | Maximum |
| --- | --- |
| `matched`, `data` | 200 bytes |
| `message` | 512 bytes |
| `path`, `query` | 2 kB each |
| `user_agent` | 512 bytes |
| `referer` | 1 kB |
| header value in `full` | 8 kB |
| `body` in `full` | 64 kB |
| headers, cookies | 64 and 32 entries |
| `profile.findings` | 64 entries; `location` 128 bytes |
| `ml.grams`, `ml.excerpt` | 8 entries of 64 bytes; 200 bytes |

Control characters and invalid UTF-8 are written as escapes, as in the terminal output.

## 5. `counts`: what was analysed

| Field | Content |
| --- | --- |
| `run` | The run |
| `from`, `to` | The period counted |
| `analysed` | Requests analysed, with or without a record |
| `recorded`, `alerts`, `incomplete` | Of these: request records written, alerts, analyses that could not inspect everything |
| `no_profile` | Of these, requests of no application, when the configuration has applications. Left out when 0. Added 25 October 2026 |
| `unknown_applications` | Live input only: per name, the requests for which the proxy named an application that the configuration does not have (T6), for example `{"shop2": 3}`. They count as requests of no application. Left out when there are none. Added 18 November 2026 |
| `copiers` | Live input only: the most copiers that were connected at the same time in the period. `0` means no proxy was sending, which tells "nothing arrives" from "nothing happens". Added 18 November 2026 |
| `ml_scores` | With an ML layer only: per application (`none` for no application) a histogram of the ML scores of every request analysed in the period, so a threshold can be tried on all traffic (ML5): `from`, `width`, `bins` (each counts the scores from `from` + i × `width`, included, to the next), `under` (below `from`), `over` (at or above the last bin's end) and `unscored`. Requests of an application in mode `off` are not counted. Added 17 December 2026 |
| `ml_try_scores` | The same for the try model |
| `responses` | The responses of the requests analysed: `inspected`, `empty`, and `partly_inspected` and `not_inspected` by cause (`type not copied`, `upgraded`, `handler error`, `not copied`, `not sent yet`, `unknown encoding`, `broken data`, `cut by the copier`, `not finished`, `over the limit`), for example `{"inspected": 41, "empty": 3, "not_inspected": {"type not copied": 12}}`. Left out when no request had a response. Added 7 December 2026 |

A `counts` record is written when a request comes a minute or more after the start of the period being counted, and at the end of a run. `ids-live` also writes one every minute when no request comes. This is how requests without a record are still counted (R1).

### 5.1. `gap`: requests of the live input that were not analysed

Added 18 November 2026 (T7, T8). Copies that are dropped are never lost without a count: each count becomes a `gap` record.

| Field | Content |
| --- | --- |
| `run` | The run |
| `from`, `to` | The first and last time the proxy received one of the requests (UTC) |
| `missed` | How many requests, 1 or more |
| `reason` | Why. From the copier: `queue full` (its queue was full), `not connected` (`ids-live` could not be reached), `refused by the IDS` (the copy does not fit into `max_frame_mb` even without its bodies). From `ids-live`: `queue full` (its own queue was full), `IDS stopped` (still queued when a stop's deadline passed) |
| `source` | Who did not pass the copies on: `copier` or `ids` |

A copier's gap is written when its `missed` frame arrives; for `not connected`, that is after it reconnects. `ids-live`'s gaps are written every minute and at the stop.

## 6. Masking (R4, M11)

1. **Never recorded:** the values of `Cookie`, `Authorization` and `Proxy-Authorization`, not even in `full`. Cookies appear only as name and hash.
2. **Secret names.** A parameter whose name contains one of these (any case) is secret:

   `pass`, `pwd`, `secret`, `token`, `session`, `sessid`, `auth`, `csrf`, `xsrf`, `apikey`, `api_key`, `api-key`, `access_key`, `private_key`, `card`, `cvv`

   This covers query, form, JSON (the last part of the name, for example `json.user.password`) and multipart fields. `records.secret_names` adds names.
3. **Findings at a secret place**, such as `ARGS:password`, `REQUEST_COOKIES:sid` or `REQUEST_HEADERS:Authorization`:
   - the rule and the location are kept;
   - `matched` and `data` become `[masked]`;
   - a message that can carry request content becomes `[hidden: contains request content]`.
4. **Clean-up pass.** Every secret value of the request is collected as received, decoded and lower-cased. These forms are replaced by `[masked]` in all recorded text, which also catches a password inside the User-Agent, a message or a Referer.
   - Values shorter than 4 characters are left out of this general pass, because a value like `1` would mask unrelated text everywhere.
   - They are still masked in a **whole text**: a finding at `QUERY_STRING`, `REQUEST_BODY`, `REQUEST_LINE`, `REQUEST_URI`, `REQUEST_URI_RAW`, `FULL_REQUEST` or `XML`, and the `full` body. Such a text holds every parameter, for example a three-digit card code.
5. **Profiles (F8).** For a request of an application, its profile adds secrets of its own, for that application only:
   - parameters marked `secret`, by their whole name as ARGS has it (`pwd`, or `json.card.number`; in `json.items.*.cvc` the `*` stands for any list index). They are masked like the secret names above;
   - headers marked `secret`: their values are never written, as with `Authorization`;
   - path parts marked `secret`: the part becomes `[masked]` in `request.path`, and its text joins the clean-up pass. When decoding changed the number of path parts, the whole path becomes `[masked]`.
   Cookies need nothing more: no cookie value is ever recorded.
6. **JSON bodies in `full`.** A JSON string can spell a value with escapes (`\u0070` for `p`), so a secret can be in the body as received in a form the clean-up pass does not know. A JSON body with a secret field is therefore written again, compact, with that field's value `[masked]` (a whole object or list under a secret name too). A JSON body without a secret field is kept exactly as received. When the body stops being valid JSON after a secret field, the rest is left out and the text ends with `…`. (Found by the fuzz test of 25 October 2026; before that the body was always written as received.)
7. **Tests.** `TestNoSecretReachesTheDashboard` runs the real CRS configuration on `testdata/requests/secrets.json` and checks the record files, every API answer and every page, also with the ML layer. `FuzzSecretsAreMasked` checks the same property for any secret and request around it, with the ML layer, and `FuzzProfileSecretsAreMasked` for a profile's secret path part, JSON fields and header.
8. **The ML layer's explanation (ML6, added 17 December 2026).** The model reads a value decoded up to three times, lower-cased, with runs of spaces made one and from base64, forms of a secret that the clean-up pass does not know. So `grams` and `excerpt` are left out (`"masked": true`, `"excerpt": "[masked]"`) when the field is a secret place as for a finding (a cookie, a secret header, a parameter with a secret name, also in the Referer's query or a JSON body), or when the field as received holds a secret value of the request. Field names pass the clean-up pass.

**Known limits:**

1. A secret in the path itself, such as `/reset/8f3a…`, is recorded unless a profile marks that path part as secret, and the path fits an endpoint of the profile. A secret path part shorter than 4 characters is masked in `path` and in whole texts only, as in item 4.
2. A secret that a rule has transformed beyond decoding and lower-casing, or captured only in part, can remain in a finding at a place that is not secret. Example: a `TX.0` capture that holds half of a password, found within `REQUEST_BODY`.
3. Masking can be wider than needed. A secret value of 4 or more characters is masked wherever it appears; in the CRS tests a password `test` turns the User-Agent `OWASP CRS test agent` into `OWASP CRS [masked] agent`. A short secret can do the same inside a whole text. This is the safe direction for M11.

## 7. Example

A request record, shortened (`internal/record/testdata/request-record.json` has the whole one):

```json
{"type":"request","schema":1,"id":"ohzuckaji67xdhha5g5mx5i7nw","run":"aaqrrwyoxmretmywstso33umqx",
 "time":"2026-10-23T19:36:59.1Z","alert":true,"decided_by":"rule layer only",
 "client":{"ip":"203.0.113.9","port":51234},"server":{"host":"shop.example.com"},
 "request":{"method":"POST","path":"/login","content_type":"application/x-www-form-urlencoded",
            "body_length":47,"header_names":["Host","User-Agent","Content-Type","Content-Length"]},
 "analysis":{"complete":true,"body":"inspected","body_format":"form"},
 "findings":[{"rule_id":942100,"severity":"CRITICAL","message":"SQL Injection Attack Detected via libinjection",
              "location":"ARGS:password","matched":"[masked]","data":"[masked]","action":"pass"}],
 "score":{"total":5,"threshold":5,"exceeded":true,"categories":{"sql_injection":5}},
 "engine":{"version":"0.1.0-dev","crs":"OWASP_CRS/4.30.0","paranoia_level":1,"config":"sha256:bae5…"}}
```
