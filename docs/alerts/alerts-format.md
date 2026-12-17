# Event format of `ids-alerts`

Written: 8 December 2026, with stage 3 of [development-plan-alerts-out.md](development-plan-alerts-out.md). Schema version: 1.

This is the contract between `ids-alerts` and the systems that receive its events: SIEMs over syslog, webhook receivers and chat tools. The events are made from the record files ([records-format.md](../records/records-format.md)); a SIEM that reads the record files themselves with a file agent doesn't need this document. The code is in `internal/alerts`. Two golden tests pin an alert in each form: `internal/alerts/testdata/event-summary.json` and `event-record.json`; `ml.txt` pins an alert with an ML section, and one of the ML layer alone, in the summary, in CEF and in the chat text.

## 1. Rules for readers

1. An event is one JSON object, of ASCII only: every other character is written as a `\u` escape, and `<`, `>` and `&` too, as in the records.
2. Every event has `schema` (1), `type`, `id`, `time` and `host`.
3. Ignore fields you don't know, and events of a `type` you don't know.
4. An event may arrive twice: after a crash of `ids-alerts`, after a failed try that the receiver had in fact taken. Keep the first of an `id`.
5. Events arrive in the order of the records, per destination. A summary of a minute arrives after that minute's alerts.
6. New optional fields may be added under schema 1; renaming or removing a field, or changing its meaning, needs schema 2.

## 2. Fields of every event

| Field | Content |
| --- | --- |
| `schema` | 1 |
| `type` | `alert`, `summary`, `health`, `heartbeat` or `test` |
| `id` | An alert's record `id`; for the other types a new random ID of the same form, 26 lower-case letters and digits |
| `time` | An alert's record time (UTC, RFC 3339 with up to nanoseconds), also when it is sent late; for the other types, when the event was made |
| `host` | The IDS machine's name: the setting `alerts.hostname`, or the machine's own name |
| `message` | A sentence for a person: of a health event, a summary, a heartbeat or a test |
| `link` | The event's page in the dashboard, when `alerts.dashboard_url` is set; it needs a sign-in |

## 3. `alert`

An alert of the live input (AO3): a request record with `"alert": true` of a run whose `input.kind` is `live`. Each destination gets it in one of two forms (AO6).

### 3.1. Summary form, `"form": "summary"`

| Field | Content |
| --- | --- |
| `application` | The record's application, left out without one |
| `client.ip`, `client.port` | Who sent the request |
| `server.host` | The `Host` header |
| `request.scheme`, `method`, `path` | `https` when the request came over TLS, else `http`; the method; the path without the query |
| `score.total`, `score.threshold` | The request's score and its threshold |
| `outbound_score` | The response's score and threshold, only when it is above 0 |
| `alert_by` | What made it an alert: `rules`, `response rules`, `profile`, `ml` |
| `found_by` | Since 17 December 2026, with an ML layer: every layer that found something, whatever its mode: `rules`, `profile`, `ml` ([records-format.md](../records/records-format.md)). Left out in a run without the layer |
| `rules[]` | `id`, `severity`, `message`, `side` (`response` for a response rule): each rule that found something, once. The main rule comes first: the first finding of the highest severity. Scoring rules (tag `anomaly-evaluation`, such as 949110 and 959100) and rules tried out are left out |
| `rules_omitted` | How many rules were left out to fit the destination's size (section 3.3) |
| `profile[]` | The profile's findings: `kind`, `location`. Never a value of the request |
| `ml` | Since 17 December 2026, when the record has an ML section: `model` (such as `lorica 6`), `score` (left out when no field was scored), `threshold`, `exceeded` (the score is over the threshold), `location` (where the score came from, such as `query` or `cookie`) and `rules` (the side rules that hit, each once: `path`, `deser`). Never the field's name, the excerpt or the pieces of text, which come from the request |

No matched value, query, cookie, header or User-Agent is in the summary.

### 3.2. Record form, `"form": "record"`

| Field | Content |
| --- | --- |
| `record` | The request record as the record format describes it, without `full` |

### 3.3. Made smaller, `shortened`

Each destination has a size limit (AO12): 1,452 bytes for syslog over UDP (one Ethernet datagram; 2,048 until 9 December 2026), 8,192 over TCP and TLS, 20,480 for a webhook, unless it sets another. An event over it is made smaller in these steps, until it fits; `shortened` names the last step taken.

| `shortened` | What was done |
| --- | --- |
| `texts` | The record's `matched` and `data` were cut to 64 bytes, `ml.excerpt` too, and `analysis.body_reason` to 256, at a character boundary, ending with `…` |
| `lists` | Also left out: the record's `request.header_names`, `request.cookies`, `analysis.issues`, each finding's `tags`, `engine`, and `ml.grams` and `ml.skipped` |
| `summary` | The summary form was sent in place of the record form |
| `rules` | The summary's last rules were left out and counted in `rules_omitted`; when no rule is left, the path is cut too |

An event is never cut in the middle. One that doesn't fit even as a summary without rules is not sent, and is counted in a `not_sent` health event.

## 4. `summary`

The alerts of a minute past a destination's limit (AO8), in one event, after the minute's last alert that was sent.

| Field | Content |
| --- | --- |
| `from`, `to` | The minute, by the alerts' own times |
| `alerts` | How many alerts were not sent one by one |
| `top_clients[]` | `ip`, `alerts`: the three clients with the most of them |
| `top_rules[]` | `id`, `alerts`: the three rules with the most of them |

## 5. `health`

The IDS's health, and the sender's own (AO2). A problem has a `state`; a single event has none.

| Field | Content |
| --- | --- |
| `check` | Which check, below |
| `state` | `began`, `continues` (a reminder every 4 hours while it lasts, AO16) or `ended` |
| `since` | When the problem began |
| `destination` | For `not_sent` and `destination_failing`: the destination's name. A `destination_failing` event is not sent to the destination it names |
| `from`, `to`, `missed` | For `gap`: the first and last time the proxy received one of the requests, and how many per reason (the gap records' `reason`) |
| `not_sent`, `from`, `to` | For `not_sent`: how many events were lost, and the times of the first and last |
| `late` | For `destination_failing` that `ended`: how many events came late |

| `check` | Begins when | Ends when |
| --- | --- | --- |
| `ids_silent` | No new record of a live run has been read for 2 minutes, counted on `ids-alerts`'s own steady clock, once a live run was seen | A record of a live run arrives |
| `no_copier` | Two `counts` records in a row have `copiers` 0 | A `counts` record has `copiers` 1 or more |
| `gap` | A single event: the `gap` records of a minute, added up | |
| `not_sent` | A single event: events past the destination's age limit, refused by it, too large for it, or in record files deleted before they were sent | |
| `destination_failing` | Every try to send to a destination has failed for 5 minutes | Its next success |
| `config` | The alerts settings or secrets changed and don't load; the old settings stay | They load again |

## 6. `heartbeat` and `test`

1. `heartbeat`: sent every `heartbeat_minutes` to a destination that asks for it (AO17), so its receiver can raise its own alert when they stop. `message` says how many events the destination got since the last one.
2. `test`: sent by `ids-alerts -test NAME` and the dashboard's "Send a test" button. Nothing else in it is real.

## 7. How the events travel

The examples are in section 6 of the plan; the fields of syslog and CEF in its section 7.

1. Syslog (RFC 5424): facility `local0` unless set; severity `warning` for an alert, a summary or a gap, `error` for a problem that began, `notice` for one that ended, `info` for a heartbeat or a test; APP-NAME `ids`; MSGID the event's type; structured data `[origin software="ids-alerts" swVersion="…"]` and `[meta sequenceId="N"]`, counted per destination. The message is the event's JSON, or a CEF line. In CEF, an alert has its rules in `cs2` and `msg`, its score in `cn1` and the event's `id` in `externalId`; with an ML section also `found_by` in `cs6`, the model in `cs5`, the model's score and threshold in `cfp1` and `cfp2` (4 decimals), and, when the layer found something, a sentence in `msg` ("ml lorica 6: score 4.3512 over the threshold 1.2164, in query"); an alert of the ML layer alone has the signature `ml` and the name "ML finding: lorica 6"; a summary its count in `cnt` and its minute in `start` and `end`; a health event its check in `cs5`, its state in `cs6`, the destination it is about in `destinationServiceName`, how many events or requests it counts in `cnt`, and its time span in `start` and `end`. TCP and TLS put the message's length in front of it (octet counting, RFC 5425); UDP sends one message per datagram.
2. A webhook: an HTTPS POST whose body is the event's JSON, or for a chat tool `{"text": "…"}` (with a line "ML lorica 6: score 4.35 over the threshold 1.22, in query" when the ML layer found something). A signed one has the Standard Webhooks headers: `webhook-id` (the event's `id`), `webhook-timestamp` (the time of the try, in seconds) and `webhook-signature` (`v1,` and the base64 of HMAC-SHA256 over `id.timestamp.body`). Any 2xx answer is a success.
