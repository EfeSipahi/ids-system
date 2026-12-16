# Development plan: alerts sent out by syslog and webhook

Written: 8 December 2026, when the user asked for it ("okay lets write plan for integrating syslog and webhook"), after asking whether webhook and syslog are for other systems such as a SIEM. It is the next step of the order the user set on 23 October 2026 (main plan, section 11.22, R6): the response rules, then alerts sent by webhook and syslog.

Extended the same day, when the user asked whether the plan was comprehensive before approving it ("yes extend the plan with all of them"). The first version had the decisions only. Added:
- the measurements (section 3);
- six decisions (AO12–AO17);
- examples of every message and of the settings (section 6), and how each field is mapped (section 7);
- the health events' rules (section 8) and the failure cases (section 9);
- security (section 10), the dashboard (section 11) and the installer's paths (section 12);
- the tests (section 13), the stages with their sizes (section 14), the risks (section 16) and what is left out (section 17).

Status: decisions AO1–AO17 approved by the user on 8 December 2026, all as recommended ("i approve all decisions"); the choices of how come with them (section 5). Stages 1 to 8 done on 8 December 2026, stages 9 and 10 on 9 December 2026, committed and pushed on 9 December 2026: the plan is finished. On 9 December the user set UDP's size limit to 1,452 bytes (AO12). What is left open is in note 7. Every single letter already names decisions elsewhere, so this plan uses two: AO, "alerts out".

## 1. What there is today

1. An alert is a request record with `"alert": true` (`docs/records/records-format.md`, section 4).
   - It is an alert when the request's score reached its threshold, when the response's outbound score reached its own, or when the application's profile is in `alert` mode and found something.
   - Each record has an `id`, the application, the client, the request line, the findings with their rules and messages, and the score.
2. Alerts reach a person only through the dashboard, when someone has it open. Nothing leaves the machine.
3. The record files were made to be read by other programs.
   - The format's own drawing has "later: reads: webhook, syslog, MCP (I1)".
   - The rules for readers are written down: read complete lines only, follow a rotation, skip what is unknown, keep the first of a record seen twice.
4. The dashboard already follows the files as they grow (`internal/dashboard/store.go`). It notices a rotation by the file's identity (`os.SameFile`), reads a last line only once it is complete, and forgets files that were deleted.
5. `ids-live`, which writes the live records, has no network on purpose.
   - Its unit has `PrivateNetwork=yes` and `RestrictAddressFamilies=AF_UNIX` (`install/systemd/ids-live.service`).
   - It reaches only its socket and the records folder.
   - It reads its configuration again every 3 seconds and takes a change without stopping (W13).
6. The machine file holds the settings of this machine: `records`, `live`, and since today `regexp_engine` (`docs/engine/policy-format.md`, section 5).
   - The dashboard's Settings page already changes its `records` and `live` sections through the change path: pending changes, preview, apply by an admin, versions, undo.
7. On an installed IDS, two folders are open to the group `ids`:
   - `/etc/ids` belongs to `ids-dashboard` and the group `ids` (2750);
   - the records folder `/var/lib/ids/records` belongs to `ids-live` and the group `ids` (2770).

   Whoever is in `ids` can read the settings and the records.
8. The dashboard can delete records (W19): `record.Rewrite` writes each file again without the lines dropped, into a new file renamed over the old one. The file keeps its name but gets a new identity, and its lines move.
9. Without this plan, a SIEM can already read the alerts.
   - Its file agent (Filebeat, Fluent Bit, Splunk's forwarder, Wazuh's agent) can follow `/var/lib/ids/records/*.jsonl`.
   - What it can't do is tell a person at once, or send to a SIEM that only takes syslog or HTTP.

### 1.1. How others do it

1. Suricata writes its events (EVE JSON) to a file, to syslog, to a Unix socket or to Redis; a SIEM usually reads the file or the syslog.
2. Coraza and ModSecurity write audit logs to a file, or send them over HTTP to a collector (main plan, section 11.27, from the proxy plan).
3. Chat tools take a webhook.
   - Slack and Mattermost take a JSON body with `text`.
   - Discord takes one with `content`, or Slack's form at its `/slack` address.
4. Signed webhooks follow the Standard Webhooks specification (version 1.0.0, read on 8 December 2026):
   - the headers `webhook-id`, `webhook-timestamp` and `webhook-signature`;
   - the signature is `v1,` and the base64 of HMAC-SHA256 over `id.timestamp.body`, with a secret written `whsec_` and the base64 of 24 to 64 random bytes;
   - `webhook-id` stays the same when a message is tried again; the timestamp is the time of the try;
   - any 2xx answer is a success; a 3xx is a failure, and the sender should not follow it;
   - 410 means the receiver wants no more; 429, 502 and 504 ask the sender to slow down, honouring `Retry-After`;
   - a timeout of 15 to 30 seconds is advised, and payloads under about 20 KB;
   - the header may carry several signatures separated by spaces, so a secret can be changed without a pause.
5. Syslog over the network is RFC 5424 for the message, sent over one of three transports:
   - UDP (RFC 5426, port 514);
   - TCP (RFC 6587);
   - TLS (RFC 5425, port 6514).

   Go's own `log/syslog` writes the older RFC 3164 form, has no TLS and is frozen, so it doesn't fit.
6. A SIEM such as QRadar or ArcSight also reads CEF (ArcSight's Common Event Format) inside the syslog message: `CEF:0|vendor|product|version|signature|name|severity|key=value …`. Its rules, from the standard (version 25):
   - In the header, a `|` and a `\` are escaped with `\`.
   - In the extension, a `=` and a `\` are escaped with `\`, and a new line is written `\n`.
   - The severity is 0–10: 0–3 Low, 4–6 Medium, 7–8 High, 9–10 Very-High.
   - The keys come from a fixed dictionary, each with a length:

     | Key | Length |
     | --- | --- |
     | `msg` | 1,023 characters |
     | `request` | 1,023 characters |
     | `cs1`–`cs6` | 4,000 characters |
     | `externalId` | 40 characters |
     | `act` | 63 characters |

   - `src` is an IPv4 address only; an IPv6 source goes in `c6a2`, labelled "Source IPv6 Address".

## 2. What follows

1. A new small program, `ids-alerts`, follows the record files as the dashboard does.
2. It turns each alert, and each sign that the IDS isn't working, into an event.
3. It sends each event to the destinations an admin set: syslog servers and webhook addresses.
4. It keeps its place in the files, so an alert written while it was stopped, or while a destination was down, is sent later.
5. `ids-live` stays as it is, without network.
6. Nothing is sent until an admin adds a destination.

## 3. Measurements

Measured on 8 December 2026 on this machine, from the record files of today's work (the lab, the RE2 comparison runs) and the repository's records. Only alert records were counted. No record had `full`.

### 3.1. How large an alert record is

Sizes are in bytes, of one record line.

| Records | Alerts | Median | 90th percentile | Largest | Over 2,048 bytes | Over 8,192 bytes |
| --- | --- | --- | --- | --- | --- | --- |
| Live, through Caddy (the lab's runs) | 95 | 2,775 | 6,027 | 7,463 | 95 of 95 | 0 of 95 |
| Request files (CRS tests, CSIC, the hostile set; `ids-offline`) | 12,269 | 2,354 | 5,631 | 65,580 | 7,330 of 12,269 | 544 of 12,269 |
| A replay (the repository's lab-site variants) | 799 | 1,936 | 3,281 | 7,354 | 367 of 799 | 0 of 799 |

1. Findings per alert, at the median: 3 (live), 4 (request files), 3 (replay).
2. The most findings in one alert: 12 (live), 37 (request files), 13 (replay).
3. The summary form of AO6 (section 6.1) is much smaller.

   The sizes below were estimated from the same records, with each rule's number and message and a link:

   | Records | Median | Largest | Over 2,048 bytes |
   | --- | --- | --- | --- |
   | Live | 547 | 1,254 | 0 of 95 |
   | Request files | 618 | 2,979 | 52 of 12,269 |
   | Replay | 524 | 917 | 0 of 799 |

4. Making a record smaller (AO12) works.

   The two steps:
   - step 1: cut `matched` and `data` to 64 bytes, `body_reason` to 256;
   - step 2: also leave out the header names, cookies, issues, tags and `engine`.

   The record form still fits in 8,192 bytes after these steps for:
   - 12,225 of 12,269 request-file alerts (as they are: 11,725);
   - every live and replay alert.

   It fits in 2,048 bytes after them for 48 of 95 live alerts (as they are: 0).

### 3.2. How many alerts come at once

| Run | Alerts | Most in one minute | Most in one second |
| --- | --- | --- | --- |
| The lab: the 396 CSIC requests one at a time through Caddy | 65 | 65 | 34 |
| `ids-offline` at full speed on one file of the CRS tests | 2,903 | 2,903 | 1,331 |
| A replay at the requests' own times (lab-site variants) | 799, in 215 different minutes | 30 | 3 |

1. `ids-live` runs the same engine, so a scanner through Caddy can make alerts at about the second row's rate: around a thousand a second on this machine.
2. A webhook limited to 30 a minute (AO8) would already summarise the lab's first run: 30 alerts and one summary of 35.

### 3.3. What receivers take

1. rsyslog takes at most 8 KB in a message by default (`global(maxMessageSize)`), and cuts what is longer.
   - Its documentation adds that about 4 KB is the usual most for UDP, and 2 KB the least a receiver must take.
2. RFC 5426 (UDP): every receiver should take 2,048 bytes; a sender should keep a datagram within the network's MTU, to avoid fragments (section 3.2). Added on 9 December 2026 with AO12's change.
3. RFC 5425 (TLS): every receiver must take 2,048 bytes and should take 8,192.
4. Standard Webhooks: payloads should stay under about 20 KB.
5. A cut message is no longer valid JSON, and its CEF loses its last fields.

So whole records don't fit UDP at all, and 4 in 100 of the request-file alerts don't fit an rsyslog left as it is. AO12 decides what to do.

### 3.4. Found while measuring

1. `analysis.body_reason` of a record has no length limit and no masking.
   - One CRS test request's record is 65,580 bytes because of it.
   - It holds Go's multipart error, which quotes 64,173 bytes of the request body ("malformed MIME header: missing colon: "1111…").
   - `internal/record/build.go` copies the analysis as it is (`result.NewAnalysis`), while every other text field is cut (records format, section 4) and cleaned of secrets.
2. This is a fault of the records, older than this plan. Events would cut the field (AO12, step 1), but the record files keep it. It is asked about separately, after the decisions.
3. rsyslog is not installed on this machine; `logger` is. podman is, with the Fedora and Debian test containers of the install plan.

## 4. Decisions

### AO1. Where the sending runs

1. A: a new program, `ids-alerts`, with its own unit and user, that reads the record files.
   - `ids-live` keeps no network.
   - A slow destination can never slow the analysis.
   - The dashboard can be stopped without stopping the alerts.
2. B: inside `ids-live`. It would need network, which its sandbox now forbids, and sending would share its process with the analysis.
3. C: inside the dashboard, which already reads the files and has network. Alerts would stop whenever the dashboard stops or restarts.
4. D: no sender; a guide for reading the record files with a SIEM's file agent. Nothing for a person or a webhook.

Recommendation: A. The guide of D is added anyway (choice 11).

### AO2. What is sent

1. A: alerts only.
2. B: alerts, and the IDS's health (section 8):
   - `ids-live` wrote nothing for over two minutes (the dashboard's rule since 18 November 2026);
   - no copier connected;
   - copies dropped (a `gap` record);
   - events not sent;
   - a destination that has failed for over five minutes (told to the other destinations).
3. C: every request record, alerts or not.

Recommendation: B. An IDS that stops is otherwise silent; C would send mostly what isn't an alert. Each destination can then narrow what it gets (choice 7): only some applications, or only alerts.

### AO3. Which runs

1. A: only the live input's runs (`input.kind` `live`).
2. B: live runs and replays (`ids-offline -replay`).
3. C: every run written in the records folder, request files included.

Recommendation: A. A replay or a run of request files is a test; its alerts would look like real ones at the destination. `ids-alerts -test` (choice 10) sends a test event without them.

### AO4. Syslog: transports and formats

1. Transports: TLS, TCP and UDP.
   - With TLS, the server's certificate is checked against the system's CAs or a given CA, and a client certificate can be given.
   - UDP carries at most its destination's size (AO12), and it can't tell a lost message.
2. Formats:
   - A: RFC 5424 with the event as JSON in the message (section 6.4);
   - B: A, and CEF in the message, for SIEMs that read CEF (sections 6.5 and 7.2);
   - C: B, and LEEF, QRadar's own format.

Recommendation: all three transports, and formats B. LEEF waits for a user who needs it: QRadar also reads CEF.

### AO5. Webhook: body and signature

1. Bodies:
   - A: the event as JSON only (section 6.1);
   - B: A, or a chat message: a short text in `text`, for Slack, Mattermost and Discord's `/slack` address (section 6.6);
   - C: B, and Microsoft Teams' card format.
2. Signature: each request is signed with a secret of the destination, in the Standard Webhooks headers (section 1.1, item 4); a destination without a secret sends unsigned.

Recommendation: B, signed. Teams' card format waits for a user who needs it.

### AO6. What an event holds, and personal data

The records hold personal data: client addresses, paths, matched values. A destination outside the machine spreads it further.

1. A: always a summary (section 6.1).
   - It holds the time, the application, the client's address, the method and the path without the query, the score, each rule's number and message, the record's `id`, and a link to its page in the dashboard.
   - It holds no matched value, query, cookie hash or header.
2. B: always the whole request record, as written, without `full` (the headers and body that `full_requests` adds) (section 6.2).
3. C: chosen per destination: the summary of A, or the record of B.
   - A chat webhook gets the summary by default.
   - A syslog destination gets the record by default.

Recommendation: C. A SIEM needs the matched values to judge an alert; a chat channel doesn't. `full` is never sent.

### AO7. Delivery

1. A: best effort. Events are sent from the program's start on and kept in memory; they are lost when it stops or when a destination is down too long.
2. B: at least once. Each destination keeps its place in the record files on disk.
   - After a stop, a restart or a destination's outage, what was written meanwhile is sent, in order.
   - The age limit is one hour by default, per destination. Older events are counted as not sent, and that count is sent as a health event.
   - A failed send is tried again, waiting longer each time, up to five minutes between tries.
   - An event may arrive twice after a crash; it carries the record's `id`, so the receiver can tell.

Recommendation: B. UDP syslog stays best effort by its nature; the dashboard says so beside such a destination.

### AO8. Many alerts at once

A scanner can make hundreds of alerts a second (section 3.2); a chat channel can't be read at that rate, and webhooks have rate limits.

1. A: every alert, at any rate.
2. B: a limit per destination, in alerts per minute.
   - Past it, the rest of the minute becomes one summary event: "312 more alerts in the last minute; the top three clients and rules" (section 6.3).
   - Health events are never limited.
3. C: per client: the first alert of an address at once, then one summary for that address every five minutes.

Recommendation: B. Syslog, whose SIEM wants every alert, has no limit by default; a webhook has 30 a minute by default.

### AO9. Where the settings and secrets are kept

1. A: an `alerts` section of the machine file, secrets included.
   - A webhook's address is often itself a secret, as Slack's is.
   - So are a signing secret and a TLS client's key.
2. B: the `alerts` section of the machine file without secrets, and the secrets in a file of their own, `/etc/ids/alerts-secrets.json`.
   - Only `ids-alerts` and the dashboard can read that file.
   - A webhook's whole address counts as a secret; the machine file and the dashboard show only its scheme and host (`https://chat.example.org/…`).
   - The dashboard writes a secret but never shows it again: it says "set", and an admin can replace it.
3. C: systemd's credentials. They hide a secret well, but the dashboard couldn't change one.

Recommendation: B. The machine file is read by everyone in the group `ids`, `ids-live` too, which never needs these secrets.

### AO10. In the dashboard

1. A: settings, a test and the state (section 11).
   - Destinations are added, changed and removed on the Settings page, through the change path (preview, versions, undo, the change log).
   - Each destination has a "Send a test" button.
   - Each destination shows its state: last sent, last error, events waiting, events not sent.
2. B: the state only; destinations are set in the files by hand.
3. C: nothing; `ids-config check` and the journal only.

Who may change them: admins only, with their password again, as for the widest changes (W10), since a destination sends data off the machine.

Recommendation: A, admins only, with the password.

### AO11. Unencrypted connections

1. A: TLS or HTTPS is required, except to the machine itself (loopback).
   - A plain connection to another machine needs `"insecure": true` on that destination.
   - The dashboard and `ids-config check` show such a destination as a warning.
2. B: any connection, with a warning only.

Recommendation: A. Events carry addresses and paths; most SIEMs and every chat tool take TLS.

### AO12. An event larger than its destination takes

Whole records don't fit UDP, and 4 in 100 of the request-file alerts don't fit an rsyslog left as it is (section 3). A receiver cuts what is too long, which breaks the JSON and the CEF.

1. A: each destination has a size limit, and an event over it is made smaller in fixed steps until it fits.
   - Default limits:

     | Destination | Limit |
     | --- | --- |
     | Syslog over UDP | 1,452 bytes; 2,048 until 9 December 2026 (below) |
     | Syslog over TCP and TLS | 8,192 bytes |
     | A webhook | 20,480 bytes |

   - The steps:
     1. The record's long texts are cut: `matched` and `data` to 64 bytes, `body_reason` to 256.
     2. Its lists are left out: the header names, the cookies, the analysis's issues, each finding's tags, and `engine`.
     3. The summary form is sent instead.
     4. The summary's last rules are left out, and counted in `rules_omitted`.
   - The event says how far it was made smaller: `"shortened": "texts"`, `"lists"`, `"summary"` or `"rules"`.
   - Nothing is ever cut in the middle.
   - Measured: at 8,192 bytes, 12,225 of 12,269 request-file alerts keep the record form; at 2,048 bytes, 48 of 95 live alerts do.
   - Changed by the user on 9 December 2026, in stage 9 ("1452 bytes, go with your recommendation"): over UDP, 1,452 bytes in place of 2,048, one Ethernet datagram over IPv4 and IPv6 (1,500 bytes less 40 of IPv6 and 8 of UDP). RFC 5426, section 3.2, recommends that "syslog senders restrict message sizes such that IP datagrams do not exceed the smallest MTU of the network in use": a larger message is split into fragments, and lost when one of them is lost or a firewall drops them. Of the lab's 2,332 alerts, 332 leave out some rules at 1,452 bytes (the main rule is always kept), against none at 2,048 and 914 at 1,180; at 480 bytes, the RFC's size for a network whose MTU is not known, none fits. The dashboard's preview warns of a UDP limit over 1,452 bytes (stage 9, note 6).
2. B: no shortening.
   - UDP always gets the summary.
   - TCP, TLS and webhooks get the whole form.
   - The guide says how to raise the receiver's limit.
3. C: sent as it is; the receiver cuts.

Recommendation: A. The limit can be raised per destination for a receiver that takes more.

### AO13. Webhook redirects

1. A: never followed.
   - A 3xx answer is a settings error, shown with the host it pointed to.
   - The destination keeps its place and is tried again every five minutes, until an admin changes its address.
   - The Standard Webhooks specification says the same.
2. B: followed up to three times, to the same host only.
3. C: Go's default.
   - Go follows up to 10 redirects, to any host.
   - After a 301, 302 or 303 it turns the POST into a GET without the body.

Recommendation: A. A redirect could carry signed events to another host.

### AO14. A company's HTTP proxy

1. A: no proxy.
   - Every destination is reached directly.
   - `HTTPS_PROXY` and `HTTP_PROXY` in the environment are ignored; Go's default client would use them.
2. B: one `proxy` address in the `alerts` section, used by webhooks only (syslog can't go through an HTTP proxy); empty by default.
3. C: the environment, as Go does by default, set with a systemd drop-in.

Recommendation: A. Nobody here needs one yet, and B is a small addition when someone does. A stray variable in the environment then never sends events through another machine.

### AO15. Addresses a destination may point to

An admin chooses the address, with the password again. The danger is an address that was never meant to receive events:
- the cloud's metadata address (169.254.169.254) on a cloud machine;
- another service's API on the machine or the local network.

Events carry text the attacker chose (paths, matched values). Our own Caddy's admin API is on a Unix socket, so it can't be reached this way.

1. A: any address.
2. B: some addresses are refused, and checked on the address actually connected to, after the name is resolved, so a name can't lead around the rule.
   - Refused: link-local addresses (169.254.0.0/16 and fe80::/10, which hold the cloud metadata addresses), multicast, and the unspecified address.
   - Allowed: loopback (a local rsyslog or relay), private addresses (where SIEMs usually are) and public ones.
3. C: B, and loopback and private addresses too, unless the destination says `"local": true`.

Recommendation: B. C would make nearly every SIEM need the flag.

### AO16. When a health event is sent, and again

The hold times are in section 8: each problem must last a while before it is told.

1. A: once when a problem begins, and once when it ends.
2. B: A, and a reminder every 4 hours while it lasts. Prometheus's Alertmanager repeats every 4 hours by default.

Recommendation: B. A message in a busy chat channel is easily missed, and an IDS that stays down is the worst case.

### AO17. Showing that `ids-alerts` itself runs

1. A: nothing more.
   - systemd starts it again after a crash.
   - The dashboard shows when it last wrote its state.
2. B: A, and a heartbeat event that a destination can ask for (`heartbeat_minutes`, off by default).
   - A SIEM can then raise its own alert when the heartbeats stop.
   - It is the only way to notice that `ids-alerts`, or the whole machine, is gone.

Recommendation: B.

## 5. Choices of how

These come with the decisions as recommended; any can be asked about.

1. Users and permissions.
   - `ids-alerts` runs as the user `ids-alerts` in the group `ids`.
   - Its unit may reach the network (AF_INET, AF_INET6, AF_UNIX).
   - It reads the records folder and `/etc/ids` only (`ReadOnlyPaths`).
   - It writes only its own folder, `/var/lib/ids/alerts` (2750 `ids-alerts:ids`): its places in the files and a state file the dashboard reads.
   - The rest of the sandbox is `ids-live`'s.
2. The following of the record files moves from the dashboard into `internal/record`, as one follower that both use, so they read the files by the same rules. The dashboard behaves as before; its tests show it.
3. Polling.
   - It looks for new lines every second. An alert leaves about one to two seconds after its record is written; no file watching (inotify) is needed.
   - It reads the machine file and the secrets file again every 3 seconds, as `ids-live` does (W13).
   - A change that doesn't load is reported once (a `config` health event, section 8), and the old settings stay.
4. Syslog is written by our own code; no new dependency.
   - Octet counting on TCP and TLS, as RFC 5425 has it; one message per UDP datagram.
   - The header fields and severities are in section 7.1.
   - The JSON in the message is ASCII only: other characters are written as `\u` escapes, so there is no byte-order mark and no receiver changes it.
5. A webhook is an HTTPS POST with a 15-second limit, the least the specification advises. Any 2xx is a success. What follows a failure:

   | Answer | What happens |
   | --- | --- |
   | Network error, timeout, 408, 429, 5xx | Tried again, waiting 1 second, then twice as long each time, up to 5 minutes, with a random part; when the answer has `Retry-After`, at least what it asks |
   | 3xx, 401, 403, 404, 410 | A settings error: the destination keeps its place and is tried again every 5 minutes; the dashboard shows it |
   | 400, 413, 422 and any other 4xx | That event is refused: counted as not sent, and the next one is tried, so one bad event can't block the rest |

6. The contract.
   - The event is a contract of its own, `docs/alerts/alerts-format.md`, with `"schema": 1`, as the record format has it.
   - It has five types: `alert`, `summary`, `health`, `heartbeat` and `test`.
   - It has rules for readers.
7. Each destination can be narrowed: by the types it gets, to some applications, or from a score on.
8. The machine file gets `alerts` (section 6.7).
   - It holds the destinations, `dashboard_url` (the dashboard's address as people reach it, for the links in events), `hostname`, and the secrets file's path.
   - `ids-config check` checks it without the secrets; an address it can't use is refused with the reason.
   - `ids-alerts -check` checks the secrets too, run as the user `ids-alerts`.
   - `docs/engine/policy-format.md` describes them.
9. The installer adds the unit, the user and the folder; an update restarts `ids-alerts` like the others (section 12). It runs on every install and waits quietly while there is no destination.
10. `ids-alerts -test NAME` sends one test event to a destination and says what came back. The dashboard's button does the same through the same code.
11. `docs/install/install.md` gets a short part on reading the record files with a SIEM's file agent (AO1's D), and one on receiving the events in rsyslog: its TLS input and `mmjsonparse` in its `find-json` mode.
12. On a development machine, `ids-alerts -config FILE -secrets FILE -state DIR` runs on a machine file of the repository, with its places in a folder of one's own.
13. Each destination's place is kept on disk (section 9).
    - The file's identity and the offset in it.
    - The `id` of the last record handled at that offset.
    - The time of the last record sent.
    - The ids sent in the last ten minutes.

    It is written after each batch, to a new file renamed over the old one.
14. Memory and new destinations.
    - A destination that is behind reads the files again from its own place, and holds at most one batch (100 events) in memory. A dead destination costs no memory. Stage 9 made the batch 16 events, with a soft memory limit of 20 MiB: seven destinations catching up at once held 55 MB with 100 (note 6).
    - A new destination starts at the end of the files: it gets no history. The preview says how many events it would have had (section 11).
15. The main rule of an alert.
    - It is the first finding of the highest severity.
    - It leaves out the scoring rules (tag `anomaly-evaluation`, such as 949110 and 959100) and rules tried out.
    - For an alert made by the profile only, it is the first profile finding.
    - It names the event in CEF and in the chat text.
16. Event ids.
    - An alert event's `id` is its record's `id`: 26 characters, which fits CEF's `externalId` (40).
    - The other types get a new random id of the same form.
    - A webhook's `webhook-id` is the event's `id`.

## 6. Examples

Every example uses documentation addresses (203.0.113.0/24, example.org). The alert is a real one from the lab (CSIC, through Caddy), with its addresses changed.

### 6.1. An alert, summary form

```json
{"schema":1,"type":"alert","form":"summary","id":"65eq3fm2b5c7jhhkttmwuuztgr",
 "time":"2026-12-08T13:44:52.162593Z","host":"ids-1","application":"csic-shop",
 "client":{"ip":"203.0.113.9","port":47930},"server":{"host":"shop.example.org"},
 "request":{"scheme":"https","method":"GET","path":"/tienda1/publico/pagar.jsp"},
 "score":{"total":10,"threshold":5},"alert_by":["rules"],
 "rules":[{"id":932240,"severity":"CRITICAL","message":"Remote Command Execution: Unix Command Injection evasion attempt detected"},
          {"id":942130,"severity":"CRITICAL","message":"SQL Injection Attack: SQL Boolean-based attack detected"}],
 "link":"https://ids.example.org:8443/alerts/65eq3fm2b5c7jhhkttmwuuztgr"}
```

`host` is the IDS machine's name, so a SIEM that receives from several IDSs can tell them apart. The scoring rule 949110 is not listed.

### 6.2. An alert, record form

```json
{"schema":1,"type":"alert","form":"record","id":"65eq3fm2b5c7jhhkttmwuuztgr",
 "time":"2026-12-08T13:44:52.162593Z","host":"ids-1",
 "link":"https://ids.example.org:8443/alerts/65eq3fm2b5c7jhhkttmwuuztgr",
 "record":{"type":"request","schema":1,"id":"65eq3fm2b5c7jhhkttmwuuztgr", … the record as written, without full …}}
```

When it had to be made smaller (AO12), it has `"shortened": "texts"` or `"lists"` beside `record`.

### 6.3. A summary of a minute past the limit, and a health event

```json
{"schema":1,"type":"summary","id":"r4m2…","time":"2026-12-08T13:46:00Z","host":"ids-1",
 "from":"2026-12-08T13:45:00Z","to":"2026-12-08T13:46:00Z","alerts":312,
 "top_clients":[{"ip":"203.0.113.9","alerts":290},{"ip":"203.0.113.40","alerts":15},{"ip":"198.51.100.7","alerts":7}],
 "top_rules":[{"id":942100,"alerts":120},{"id":941100,"alerts":96},{"id":930120,"alerts":41}],
 "link":"https://ids.example.org:8443/alerts?from=2026-12-08T13:45:00Z&to=2026-12-08T13:46:00Z"}

{"schema":1,"type":"health","id":"x7d3…","time":"2026-12-08T14:02:00Z","host":"ids-1",
 "check":"no_copier","state":"began","since":"2026-12-08T13:59:41Z",
 "message":"No proxy has sent copies to ids-live for 2 minutes: the IDS sees no traffic."}
```

`state` is `began`, `continues` (the reminder of AO16) or `ended`.

### 6.4. Syslog, RFC 5424 with JSON

Over TLS or TCP, with its length in front (octet counting): 776 bytes follow, the whole message with the summary of section 6.1.

```
776 <132>1 2026-12-08T13:44:52.162593Z ids-1 ids - alert [origin software="ids-alerts" swVersion="0.3.0"][meta sequenceId="4711"] {"schema":1,"type":"alert","form":"summary",…}
```

### 6.5. Syslog with CEF

```
<132>1 2026-12-08T13:44:52.162593Z ids-1 ids - alert [origin software="ids-alerts" swVersion="0.3.0"][meta sequenceId="4712"] CEF:0|ids-system|ids|0.3.0|932240|Remote Command Execution: Unix Command Injection evasion attempt detected|9|rt=1796737492162 src=203.0.113.9 spt=47930 dhost=shop.example.org requestMethod=GET request=https://shop.example.org/tienda1/publico/pagar.jsp app=HTTPS act=alert cs1Label=application cs1=csic-shop cn1Label=score cn1=10 cn2Label=threshold cn2=5 cs2Label=rules cs2=932240 942130 externalId=65eq3fm2b5c7jhhkttmwuuztgr cs3Label=link cs3=https://ids.example.org:8443/alerts/65eq3fm2b5c7jhhkttmwuuztgr msg=932240 Remote Command Execution: Unix Command Injection evasion attempt detected; 942130 SQL Injection Attack: SQL Boolean-based attack detected
```

In the record form, `request` also has the query, and `requestClientApplication` (the User-Agent) and `cs4` (the matched values, labelled `matched`) are added.

### 6.6. A chat message

The JSON body is `{"text": "…"}`; the text:

```
IDS alert on ids-1: csic-shop, score 10 (threshold 5)
`GET /tienda1/publico/pagar.jsp` from `203.0.113.9`
932240 `Remote Command Execution: Unix Command Injection evasion attempt detected`
942130 `SQL Injection Attack: SQL Boolean-based attack detected`
<https://ids.example.org:8443/alerts/65eq3fm2b5c7jhhkttmwuuztgr|Open in the dashboard>
```

Everything that comes from the request, or from a message that can carry request content, is in a code span (section 10, item 8).

### 6.7. The settings

In the machine file:

```json
"alerts": {
  "dashboard_url": "https://ids.example.org:8443",
  "hostname": "ids-1",
  "secrets": "/etc/ids/alerts-secrets.json",
  "destinations": [
    {"name": "siem", "kind": "syslog", "address": "siem.example.org:6514", "transport": "tls",
     "format": "cef", "form": "record", "ca_file": "/etc/ids/alerts/siem-ca.pem",
     "max_bytes": 8192, "heartbeat_minutes": 5},
    {"name": "team-chat", "kind": "webhook", "shown_as": "https://chat.example.org/…",
     "body": "chat", "form": "summary", "per_minute": 30, "max_age_minutes": 60,
     "only": {"types": ["alert", "summary", "health"], "applications": ["csic-shop"], "score_from": 10}}
  ]
}
```

In `/etc/ids/alerts-secrets.json`:

```json
{"schema":1,"destinations":{
  "team-chat":{"url":"https://chat.example.org/hooks/EXAMPLE","signing_secrets":["whsec_EXAMPLE"]},
  "siem":{"client_key_pem":"-----BEGIN PRIVATE KEY-----\n…"}}}
```

`signing_secrets` is a list: while a receiver moves to a new secret, both sign (section 1.1, item 4).

## 7. How each field is written

### 7.1. Syslog header

| Field | Value |
| --- | --- |
| PRI | Facility `local0` (16) by default, set per destination; severity: an alert, a summary or a gap `warning` (4); a problem that began `error` (3); one that ended `notice` (5); a heartbeat or a test `info` (6). `local0` and `warning` give `<132>` |
| VERSION | `1` |
| TIMESTAMP | The event's time in UTC, with microseconds. For an alert, its record's time, also when it is sent late |
| HOSTNAME | `alerts.hostname`, or the machine's name; printable ASCII, at most 255 characters |
| APP-NAME | `ids` |
| PROCID | `-` |
| MSGID | The event's type: `alert`, `summary`, `health`, `heartbeat`, `test` |
| STRUCTURED-DATA | `[origin software="ids-alerts" swVersion="…"]` and `[meta sequenceId="N"]`, both registered with IANA by RFC 5424. `sequenceId` counts per destination from 1 to 2,147,483,647 and starts again at 1, so a receiver can see a UDP message lost |
| MSG | The event as JSON (format A), or the CEF line (format B) |

### 7.2. CEF

| CEF | From the event |
| --- | --- |
| Vendor, product, version | `ids-system`, `ids`, the release's version |
| Signature ID | The main rule's number (choice 15); for a profile-only alert, `profile:` and the finding's kind; for the other types, the type (`health:no_copier`) |
| Name | The main rule's message; for the other types, the event's message |
| Severity | An alert by its main rule's severity: CRITICAL 9, ERROR 7, WARNING 5, NOTICE 3, none 5; a summary 7; a problem that began 7, that ended 3; a heartbeat or a test 0 |
| `rt` | The event's time, milliseconds since 1970 |
| `src` or `c6a2` | The client's address: IPv4 in `src`; IPv6 in `c6a2` with `c6a2Label=Source IPv6 Address` |
| `spt` | The client's port |
| `dhost` | The `Host` header |
| `requestMethod`, `request` | The method; the URL with its scheme (`https` when the record has `tls`), the path, and in the record form the query; at most 1,023 characters |
| `app` | `HTTPS` or `HTTP` |
| `act` | `alert`: the IDS only watches |
| `cs1` | The application |
| `cn1`, `cn2` | The score and its threshold |
| `cs2` | Every rule's number, separated by spaces |
| `externalId` | The event's `id` |
| `cs3` | The link to the dashboard |
| `msg` | Each rule's number and message, separated by `; `, at most 1,023 characters |
| `requestClientApplication`, `cs4` | Record form only: the User-Agent; the matched values, separated by `; `, at most 4,000 characters |
| `cnt` | A summary: how many alerts it stands for; a `not_sent` event: how many events were lost; a `gap` event: how many requests were not analysed, all reasons together |
| `start`, `end` | A summary's minute; the first and last time of a `gap` or `not_sent` event |
| `cs5`, `cs6` | A health event's check and state |
| `destinationServiceName` | The destination a `not_sent` or `destination_failing` event is about. Added in stage 9 (note 6), with the counts in `cnt`: without them a SIEM's rule had only the sentence in `msg` |

## 8. Health events

| Check | Begins when | Ends when |
| --- | --- | --- |
| `ids_silent`: `ids-live` writes nothing | No new record of a live run has been read for 2 minutes, counted on `ids-alerts`'s own clock, after one was seen | A record of a live run arrives |
| `no_copier`: no proxy sends copies | Two `counts` records in a row have `copiers` 0 | A `counts` record has `copiers` 1 or more |
| `gap`: copies dropped | A `gap` record; those of one minute become one event, with `missed` added up per reason | Nothing: it is a single event |
| `not_sent`: events lost | Events passed the age limit, were refused (choice 5), or were in files deleted before they were sent (section 9) | Nothing: it is a single event, with the count and the time span |
| `destination_failing`, told to the other destinations | Every try has failed for 5 minutes | The next success, with how many events came late |
| `config`: the settings don't load | The machine file or the secrets file changed and doesn't load; the old settings stay | It loads again |

1. A problem that began is reminded every 4 hours while it lasts (AO16).
2. The open problems are kept in the state file, so a restart of `ids-alerts` doesn't tell them twice.
3. On a machine where no live run has written anything yet, `ids_silent` and `no_copier` stay quiet.
4. Health events pass the per-minute limit of AO8, but not a destination's filter: a destination that asks for alerts only gets none.

## 9. Failure cases

| Case | What happens |
| --- | --- |
| `ids-alerts` stopped, the files still there | It goes on from each destination's place; events past the age limit are counted (`not_sent`) |
| A rotation while it was stopped | The old file is found by its identity under its new name; it goes on there, then in the newer files in name order |
| Files deleted while it was stopped, by `keep_files` or `max_age_days` | What they held can't be sent. A `not_sent` event gives the time span lost: from the last record sent to the oldest record still there |
| The dashboard deleted records (W19): files written again, with new identities | The places no longer fit. It starts again from the oldest file and skips each record whose time is more than a minute before the last one sent, or whose id was sent in the last ten minutes. Nothing is sent twice, and nothing still in the files is skipped |
| A new run in the same file (W13) | Its `start` record gives the run's kind. Records of the old run written after it keep the old run's kind, found by their run ID |
| A restart in the middle of a file | The `start` records before the place are read again, to know each run's kind |
| A last line not finished | It waits. If the writer crashed, the next writer's first line is joined to it; that line can't be read, and is skipped and counted, as the records' rules say |
| A file's identity reused by a new file | The place has the `id` of the record at its offset; when it differs, it is treated like a rewrite |
| Records slightly out of time order (several workers) | Places are offsets, not times. Times are used only after a rewrite, with the one-minute margin and the ten minutes of ids |
| The clock jumps | `ids_silent` is measured on `ids-alerts`'s own steady clock, not by comparing a record's time with the time now |
| The state file can't be written (disk full) | Events are still sent; after a restart some are sent again (AO7); the error is in the journal and on the dashboard |
| A crash between sending and saving the place | Those events are sent again; same `id`, same `webhook-id` |
| A stop within a minute past a destination's limit | The minute's count (AO8) is saved with the place, written together: the alerts over the limit were moved past and only the summary tells them. After the start the minute goes on counting, so it doesn't get its limit twice, and its summary follows. Found by stage 9 (note 6) |
| A destination's secret missing (after an import) | That destination waits, with "secret not set"; the others go on |
| A destination renamed | It is a new destination: it starts at the end of the files; the old place is removed |
| One destination dead, others fine | Each reads the files on its own; the dead one costs no memory (choice 14) |

## 10. Security

1. Personal data.
   - The destination's form decides what leaves (AO6, AO12); `full` never does.
   - The records' masking (records format, section 6) has already run on everything an event takes from a record.
   - The dashboard link needs a sign-in.
2. Secrets. They are in `/etc/ids/alerts-secrets.json`, owned by `ids-dashboard` with the group `ids-alerts`, 0640.
   - `ids-dashboard` is a member of `ids-alerts`, so it can give a new file that group.
   - `ids-live` can't read it.
   - Secrets never appear in the journal, the state file, the change log, a preview, an API answer or a page.
3. Errors. Go's network errors print the whole address: `Post "https://chat.example.org/hooks/…": dial tcp …` (`net/url`, `Error.Error`).
   - Every error is written again from the destination's name, its host and the inner error before it goes anywhere.
   - A test looks for each secret in every line of output, as `TestNoSecretReachesTheDashboard` does for records.
4. TLS.
   - At least TLS 1.2. It is Go's default for a client, and is set anyway.
   - The certificate is checked against the system's CAs, or the destination's `ca_file`.
   - A client certificate is used for mutual TLS when given.
   - There is no setting to skip the check.
5. Where events may go: AO11 (TLS), AO13 (no redirects), AO14 (no proxy, the environment ignored), AO15 (refused addresses, checked after the name is resolved).
6. Signatures follow Standard Webhooks (section 1.1, item 4).
   - The dashboard makes a secret of 32 random bytes, shows it once so it can be given to the receiver, then only "set".
   - Two secrets can sign at once while a receiver changes over.
   - The receiver checks the timestamp; the specification gives no number, and the guide suggests 5 minutes.
7. Answers.
   - At most 4 KB of an answer is read, for the error, with control characters removed; the rest is dropped.
   - No cookies are kept.
8. Chat text.
   - A request's text could hold `@channel`, `<!channel>` or a link.
   - Everything from the request is put in a code span, with its backticks removed and `<`, `>` and `&` escaped, so it can't notify anyone or become a link.
   - Stage 5 checks this against Slack's, Mattermost's and Discord's own documentation; they can't be tried for real here.
9. Syslog and CEF.
   - Every value is escaped by its format's rules (section 1.1, item 6, and RFC 5424's `"`, `\` and `]` in structured data).
   - The header fields are printable ASCII; JSON escapes control characters.
   - Fuzz tests check that any text comes back the same through a parser (section 13).
10. The test button: admins only, at most one test per destination every 10 seconds.

## 11. In the dashboard

1. A new card on the Settings page, "Alerts sent out", under the records and live input.
   - It has a table of the destinations: name, kind, address (a webhook by its host only), format or body, form, filters, limit, and state.
   - Its buttons: "Add", "Change", "Remove", "Send a test".
   - The form shows only the fields of the chosen kind.
2. Secrets in the form are password fields.
   - After saving, a secret shows as "set", with "Replace".
   - "Make a signing secret" shows the new secret once.
3. The change path, as for the other settings.
   - A change waits as a pending change; the preview shows the four parts listed in item 4.
   - Apply asks for the admin's password (AO10).
   - Undo brings a removed destination back without its secrets ("secret not set"), because secrets are not kept in versions.
4. The preview of a destination shows:
   1. what changes in the `alerts` section, with secrets only as "set", "changed" or "removed";
   2. a sample event in the destination's form and format, made from the newest alert in the records, or a made-up one when there is none;
   3. how many events it would have got in the last 24 hours, from the records, with its filters and limit: alerts, summaries, and how many would have been made smaller (AO12);
   4. the warnings: a plain connection (AO11), UDP being best effort, an address refused (AO15).
5. The state of each destination, from `/var/lib/ids/alerts/state.json`, written every few seconds:
   - last sent, last error (written again without secrets), events waiting, events not sent, open health problems.
   - When the state file is older than 10 seconds, the card says `ids-alerts` is not running.
6. The Engine page gets one line: "Alerts sent out: 2 destinations, sending", or what is wrong, with a link to the card.
7. Viewers see the card and the state without the forms, as for the other settings.
8. A browser round with `tools/spacing-check.js`.

## 12. Install, update, uninstall, import

1. New files.
   - The unit `ids-alerts.service`.
   - In `sysusers.d`: the user `ids-alerts`, its membership of `ids`, and `ids-dashboard`'s membership of `ids-alerts`.
   - In `tmpfiles.d`: `/var/lib/ids/alerts` (2750 `ids-alerts:ids`).
2. The secrets file. The installer makes it empty when it is missing, with the owner, group and mode of section 10, item 2.
   - The permission pass of `install.sh` and `install.sh import` makes every file in `/etc/ids` group `ids`, 0640. It must set the secrets file back, or `ids-live` could read it.
   - The containers check it with `runuser -u ids-live`.
3. An update from 0.2.0: `install.sh` finds a new unit, enables it and starts it. With no destination, `ids-alerts` writes one line to the journal and waits.
4. Uninstall: the unit and the user go with the others. `--purge` also deletes `/var/lib/ids/alerts` and the secrets file, which are inside the folders it already deletes.
5. Import: `ids-config import` takes the `alerts` section of the setup's machine file, but secrets never come with a setup. Each imported destination that needs one waits with "secret not set" until an admin sets it, and the import says so.
6. The unit's sandbox is `ids-live`'s, with three changes:
   - network: `AF_INET`, `AF_INET6`, `AF_UNIX`, without `PrivateNetwork`;
   - read only: `/etc/ids` and `/var/lib/ids/records`;
   - written: `/var/lib/ids/alerts`.

   `systemd-analyze security` gives its score, noted with the others.
7. `tools/release.sh` adds `ids-alerts` to the programs. The licences don't change: no new dependency.

## 13. Tests

1. Golden files in `internal/alerts/testdata`: one record turned into each form and format: summary JSON, record JSON, RFC 5424, CEF, chat text, and an event of each AO12 step.
2. Fuzz tests.
   - `FuzzCEF`: any text in any field comes back the same through a small CEF parser; no raw `|` in the header, no new line anywhere.
   - `FuzzSyslog`: the same for the structured data.
   - `FuzzChatText`: no `<`, `>` or `&` unescaped, no backtick inside a span.
3. Receivers in Go, in the tests.
   - A syslog receiver over UDP, TCP and TLS. Its CA and certificates are made by the test with `crypto/x509`; no `openssl` is needed.
   - A webhook receiver that checks the signature with its own code, written from the specification.
4. The follower, with real files: a rotation, a rewrite by `record.Rewrite`, deletion, a new run in the same file, a line not finished, a file identity reused.
5. rsyslog, the real one, inside the Fedora test container; nothing is installed on this machine.
   - It receives over UDP, TCP and TLS, and parses the JSON with `mmjsonparse`.
   - It needs the user's OK when stage 4 starts: rsyslog and its TLS module are installed inside the container.
6. A lab scenario, `lab.sh alerts`.
   - It runs Caddy, `ids-live`, `ids-alerts` and the two receivers.
   - It sends the CSIC requests and the attacks.
   - It compares the ids received with the alerts in the records.
   - It stops `ids-alerts`, then a receiver, for 10 minutes each.
   - It makes a storm with the replay tool, and measures the delay and the memory.
7. A secrets test: secrets with marker values. The test runs everything, then looks for them in the output, the state, the change log, the API answers and the pages.
8. Races: `go test -race` for `internal/record`, `internal/alerts`, `cmd/ids-alerts` and the dashboard, each run alone.
9. The Fedora and Debian containers.
   - An update from the 0.2.0 archive to the new one.
   - The owners and permissions.
   - `ids-live` can't read the secrets.
   - An uninstall with `--purge`.

## 14. Stages

| Stage | What | Size | Why that size |
| --- | --- | --- | --- |
| 1. The plan | This document; after the decisions, the main plan's section 11.52, `context.md` and the documents' index | Small | Writing only |
| 2. The follower | Moved from the dashboard into `internal/record` (choice 2), with its tests; the dashboard's own tests unchanged and passing | Medium | The dashboard's store mixes following with its own index |
| 3. The events | `internal/alerts`: the forms, the steps of AO12, the main rule, the health checks of section 8; `docs/alerts/alerts-format.md` | Medium | Many fields, all pinned by golden files |
| 4. Syslog | RFC 5424, CEF, the three transports, AO11, AO15; the Go receiver and rsyslog in the container | Medium | Three transports, two formats, the escaping |
| 5. Webhook | The JSON and chat bodies, the signature, the answers of choice 5, AO13 | Medium | The retry rules and the chat escaping |
| 6. The program | `cmd/ids-alerts`: the settings and secrets, the places, catching up, the failure cases of section 9, the limits and summaries, the reminders, the heartbeat, the state file; `ids-config check`; `policy-format.md` | Large | Section 9 is most of the risk |
| 7. The installer | Section 12; the containers | Small | Three files and two changes to `install.sh` |
| 8. The dashboard | Section 11 | Large | Forms with secrets, a preview that reads 24 hours of records, the state |
| 9. The full checks | Section 15, with the lab through Caddy | Medium | A new lab scenario and ten-minute outages |
| 10. The close | `install.md` (choice 11), `records-format.md` (the drawing), `context.md`, the main plan, `project-history.md`, the index, the notes below | Small | Writing only |

## 15. Checks

1. Every alert of the lab's attacks through Caddy reaches rsyslog in the container and the Go webhook receiver, the same alerts as the records hold, each once. Each arrives within 5 seconds of its record, 2 seconds at the median.
2. Nothing is lost while it is still in the files.
   - With `ids-alerts` stopped for 10 minutes, and with a destination down for 10 minutes, every alert of that time arrives after.
   - An event older than the age limit is counted, and the count is sent.
   - After a rotation while stopped, and after the dashboard deletes a run, no alert is sent twice and none still in the files is skipped.
3. A storm of 1,000 alerts in a minute. The engine made 2,903 in a minute (section 3.2), so a scanner can.
   - A webhook with a limit of 30 gets 30 alerts and one summary that counts the rest.
   - Syslog gets all 1,000.
4. The health events of section 8: each is sent once when it begins and once when it ends. The reminder and the heartbeat come on time, checked with short times in a test.
5. A slow or dead destination doesn't hold up another one. `ids-live` is no slower: the lab's timing scenario, before and after.
6. Secrets: `ids-live` can't read the secrets file; no secret is in the journal, the state file, the change log, an API answer or a page.
7. Sizes: no message is larger than its destination's limit, and every message made smaller is still valid JSON or CEF.
8. At most 30 MB of memory for `ids-alerts` during the storm.
9. The install: an update from 0.2.0 and an uninstall, in both containers; the permissions of section 12.
10. `gofmt -l .`, `go vet ./...`, `go test ./...`; `go test -race` for the packages changed, run alone; the release built.

## 16. Risks

1. Moving the follower can change the dashboard. Stage 2 is done alone, and passes the dashboard's tests unchanged before anything else is built on it.
2. After a rewrite or a reused file identity, `ids-alerts` could send old alerts again or skip some. The margin and the recent ids of section 9 are tested with real rewrites.
3. Slack, Mattermost and Discord can't be tried here. Their formatting is followed from their documentation; the escaping of section 10, item 8 is strict, so a mistake shows as text too plain, not as a ping.
4. No ArcSight or QRadar is here. CEF follows the standard's dictionary and escaping; a SIEM may still map the custom fields (`cs1`–`cs4`) its own way, and its admin labels them.
5. The installer's permission pass could open the secrets file to the group `ids` (section 12, item 2). It is checked in the containers.
6. The dashboard stage is the largest. If it grows, its state part and its settings part can be split, and the state part done first.

## 17. Left out

| What | Why |
| --- | --- |
| Email (SMTP) | Another transport, with its own sign-in and delivery problems; a webhook to a mail relay or the SIEM covers it |
| Microsoft Teams cards, LEEF | AO5 and AO4: they wait for a user who needs them |
| Kafka, Redis, MQTT, Elasticsearch's own API | SIEMs take syslog, a webhook or a file agent |
| RELP, rsyslog's own reliable transport | TCP and TLS with places on disk do the same here |
| A proxy | AO14, if A |
| Several machines' records in one sender | Each IDS machine runs its own `ids-alerts`; `host` tells them apart |
| Marks | An alert marked as a false positive later is not taken back at the destination; the link shows the mark |
| Answers from the destination | No acknowledging an alert from the chat or the SIEM |
| MCP (I1) | A step of its own |
| Replays and request files | AO3 |
| A limit per client | AO8's C |

## 18. Progress

| Stage | Status |
| --- | --- |
| Decisions AO1–AO17 | Approved 8 December 2026, all as recommended |
| 1. The plan | Done 8 December 2026: written, extended, the main plan's section 11.52, `context.md` and the index; committed with the rest on 9 December 2026 |
| 2. The follower | Done 8 December 2026: `internal/record/follow.go` with its tests; the dashboard reads through it, its tests unchanged but one line that named a field of the store; its race run passed alone (about 20 minutes) |
| 3. The events | Done 8 December 2026: `internal/alerts` (`event.go`, `health.go`, `limit.go`) and `docs/alerts/alerts-format.md`, with golden files |
| 4. Syslog | Done 8 December 2026 with the Go receivers over UDP, TCP and TLS, and two fuzz tests; the real rsyslog in the Fedora container, after the user's OK, in stage 9 (note 6) |
| 5. Webhook | Done 8 December 2026: both bodies, the signature checked against the specification's own vector, every answer of choice 5, no redirect, no proxy; a fuzz test of the chat text |
| 6. The program | Done 8 December 2026: `cmd/ids-alerts` with `-check` and `-test`, the service (`service.go`, `reader.go`, `state.go`, `sender.go`, `config.go`), the `alerts` section in `internal/config` and `ids-config check`, `policy-format.md` section 5.1; the tests of section 9's cases; the race runs clean; an end-to-end run with the binary (note 2) |
| 7. The installer | Done 8 December 2026: the unit, the user and group `ids-alerts`, `/var/lib/ids/alerts`, the secrets file; `install.sh` (install, update, uninstall, import), the import's `alerts` section, `release.sh`; checked in the Fedora and Debian containers (note 4) |
| 8. The dashboard | Done 8 December 2026: the card "Alerts sent out" on the Settings page (the destinations with their state, Add, Change, Remove, Send a test, the links and the machine's name), three kinds of change through the change path, the preview (what changes, a sample event, the last 24 hours, the warnings), the Engine page's line; the secrets kept apart from the pending changes and the versions (note 5); `internal/dashboard/alerts_out.go` and `alerts_out_api.go` with their tests; a browser round, the spacing check without findings |
| 9. The full checks | Done 9 December 2026: `lab/lab.sh alerts` and `lab/lab.sh rsyslog`, every check of section 15 passed (note 6); four faults found and fixed; UDP's limit set to 1,452 bytes by the user; the lab's timing step corrected and run again (note 8) |
| 10. The close | Done 9 December 2026: `install.md` (sections 1 to 8, with receiving the alerts), `records-format.md`, `alerts-format.md`'s CEF fields, `context.md`, the main plan, `project-history.md` (section 4.24), the index (note 7) |

## 19. Notes from the work

1. 8 December 2026: the measurements of section 3, made with a script in the session's scratch folder over the record files there and the repository's `records/`, read only. The installed IDS's records (`/var/lib/ids/records`) were not read: this account is not in the group `ids`.
2. 8 December 2026, stage 6, an end-to-end run in the scratch folder: `ids-alerts` built, a machine file with a CEF syslog destination over TCP and a chat webhook, both to receivers on loopback. Four alert records of the repository's `records/` were appended with a live start record and the time moved to now (those records are replays, so none of them is of a live run). Both destinations got the four, in order; syslog's `sequenceId` 1 to 4; every webhook signed; both places at the end of the file; no secret in the journal or the state file. `ids-config check` lists the destinations; `ids-alerts -check` says which one isn't ready and why.
3. How the work went beyond the text of the plan, each within its decisions:
   - A place keeps the checksum of the line before it (`last_sum`), not only the `id` of the last alert: a place also moves past lines that are not alerts, such as counts, and a reused file identity is told by that line (section 9).
   - The ids kept for the way back after a rewrite are those handled within a minute of the last alert handled, at most ten minutes and at most 20,000. Ten minutes of every id would be 180,000 in a scanner's storm of 300 alerts a second, written to the state file every second; the ids of the last minute are the only ones the time rule doesn't already cover.
   - A minute past the limit (AO8) is closed early only when the destination has read every alert there is; while it catches up, the summary goes with the next minute's first alert. A later alert of a closed minute stays over the limit, in a summary of its own. The first version let a closed minute count afresh.
   - An alert is counted as not sent past the age limit only when the destination's filter would have passed it, and the `not_sent` event goes before the next alert sent. Alerts in a row not sent for one reason make one event, with the count and the time span.
   - `MachineState`, which tells `ids-live` that the machine file changed, leaves out `alerts`, so a change of the destinations doesn't start a new run.
   - Found by the tests: a health event made while a destination was being prepared (the span lost to deleted files) reached no one, since the destination was not yet listed; the events are now given out after the destinations start.
4. 8 December 2026, stage 7. A test archive built from the working tree (`tools/release.sh -working-tree 0.3.0-test`), with `bin/ids-alerts`, its unit and `doc/alerts-format.md`.
   - Fedora 44, a new install: all four services run; with no destination, `ids-alerts` says it waits. 34 of 35 checks passed at once; the one failure was the check script's order, fixed and passed on Debian: owners and modes (`/var/lib/ids/alerts` 2750 `ids-alerts:ids`, the state 0640, the secrets 0640 `ids-dashboard:ids-alerts`); `ids-live` can't read the secrets; `ids-alerts` can; the dashboard may write them and give a file the group `ids-alerts`; a change of the machine file and the secrets taken without a restart; `ids-config check` as `ids-live` and `ids-alerts -check` pass; `-test` reaches both destinations; four live alerts reached a syslog receiver over TCP and a webhook, each once, the webhook's signed; after a restart nothing was sent twice; no secret in the journal or the state.
   - The import of a setup whose machine file has `alerts`: the section came with this machine's secrets file, the secrets file kept its group `ids-alerts`, the old places were kept aside, and the destination waits with "secret not set". An uninstall with `--purge` removed the user and group `ids-alerts` and the folders.
   - Debian 13, an update from the 0.2.0 archive: `ids-alerts` enabled and started, the fingerprint kept (`8586b739…`), and all 35 checks passed; then `--purge`.
   - The sandbox. A rootless podman container doesn't apply `ProtectSystem` (a unit run as root with it could still write `/usr/local`), so there the records were writable by `ids-alerts`, through the group `ids`, which may write them. The same properties under this machine's own systemd, as a user service: its own folder writable, the records readable and read-only, the dashboard's state hidden, `/usr` read-only. The unit now names `/etc/ids` and the records in `ReadOnlyPaths` as well, as section 5 says. `systemd-analyze security`: 1.4 "OK", as `ids-dashboard`; `ids-live` is 0.7 with no network.
5. 8 December 2026, stage 8, the dashboard. How the work went beyond the text of section 11, each within AO10:
   - The secrets of a pending change are kept in the dashboard's state folder, in `alerts-secrets-pending.json` (0600), by change, apart from `pending.json`, which the API shows. Applying moves them into the secrets file; dropping the change deletes them. No version, change log line, preview or answer holds one: a test looks for each secret in every file of the state folder and in every answer.
   - Applying writes the secrets added before the machine file, so that `ids-alerts` finds a new destination's secrets with it, and deletes those of the destinations removed after it. Any change that takes a destination out of the section deletes its secrets, an undo too; the undo of a removal brings the destination back with "secret not set", as item 3 says.
   - A change of secrets alone, such as a new signing secret, leaves the machine file as it was; it is still a version, with no file in it, so the History tab and the change log have it. Its undo changes nothing, as secrets are not in versions.
   - A destination's name and kind can't change: a renamed destination is a new one (section 9). The form says to remove it and add another.
   - The form also sets the section's own `dashboard_url` and `hostname`, which section 11 did not list: without the first, events have no link.
   - The test button asks for no password: it changes nothing, and sends the fixed test event to a destination as it is on disk. It is an admin's, at most once in 10 seconds a destination (section 10, item 10), and the journal names who sent it.
   - A new signing secret is made by the dashboard (32 random bytes, `whsec_`), shown once in the form with a Copy button, and sent with the change. With one already set, the form keeps the old one signing too while the receiver changes over, and has "Remove the old one" for later.
   - The key of a client certificate is read from its file in the browser, never shown: a password field drops the key's line breaks. The CA and certificate files are given as full paths, in `/etc/ids`, which `ids-alerts` may read.
   - The dashboard reads `ids-alerts`'s state from `alerts_state` of `dashboard.json`; left out, the folder `alerts` beside `state_dir`, which is `/var/lib/ids/alerts` on an installed machine, so an update needs no new setting.
   - The preview counts the live runs' alerts of the last 24 hours through the destination's filter and limit, and checks the size of at most the 200 newest it would send. It is kept for a minute, as the changes panel asks for a preview every few seconds, and it resolves a host name at most once a minute. A change of the alerts alone shows only this part: the records' part would say nothing.
   - The dashboard takes every destination's secrets out of the errors and health messages it shows from the state file again, though `ids-alerts` writes them without.
   - The browser round: the Settings page at 1,366 and 1,920 pixels and in dark, as an admin and as a viewer (no buttons); a webhook added, previewed, applied with the password and tested against a receiver on loopback; a UDP destination's preview with a limit of 1 a minute; the Engine page's line. `tools/spacing-check.js` found two places first (the card's distance under the page's view, and a form's margin inside a stack) and none after they were fixed.
6. 9 December 2026, stage 9, the full checks of section 15.
   - The lab. `lab/lab.sh alerts` runs `ids-live` behind Caddy with `ids-alerts` and seven destinations:
     - syslog over TLS (JSON), over TCP (CEF, a heartbeat every minute) and over UDP, to `lab/alertsink`, a receiver that writes one line for each message it reads;
     - a syslog server that accepts the connection and never reads;
     - three signed webhooks: no limit, the default 30 a minute, and an age limit of 5 minutes.

     `lab/alerts-check.py` compares what each destination got with the live runs' alerts in the record files. The steps:
     1. the CSIC requests through Caddy;
     2. `ids-alerts` stopped for 10 minutes while requests come and the record files rotate;
     3. the webhooks' receiver down for 10 minutes;
     4. a storm;
     5. the requests' time through Caddy with `ids-alerts` stopped and sending, and the CPU seconds of each program;
     6. the secrets looked for where `ids-alerts` and `ids-live` write.

     `lab/lab.sh rsyslog` then sends every alert again to rsyslog in the Fedora test container.
   - Found and fixed:
     1. A stop within a minute past a destination's limit lost that minute's summary. The alerts over the limit had been moved past, and their count was only in memory. The minute's count is now saved with the place (`limit` in the state, with at most 50 clients and 50 rules), and a test stops and starts within such a minute (section 9).
     2. Memory. Seven destinations catching up after the 10-minute stop took `ids-alerts` to 55 MB, past check 8's 30 MB. Each held a batch of 100 parsed records, 21 MB together by a heap profile. A batch is now 16 records (13 MB), and `ids-alerts` sets Go's soft memory limit to 20 MiB unless `GOMEMLIMIT` is set (choice 14).
     3. Over CEF, a health event didn't say which destination it was about, so step 3 failed for the CEF destination: a SIEM's rule would have had only the sentence in `msg`. CEF now has `destinationServiceName`, and the counts in `cnt` (section 7.2 and `alerts-format.md`).
     4. UDP lost about 27 in 100 messages, to the lab's receiver and to rsyslog alike, even with 4 MB receive buffers. On this machine WSL's mirrored networking routes 127.0.0.1 through an interface with an MTU of 1,500, and the fragments of a larger datagram were never put together again: the kernel's `IpReasmFails` rose and `IpReasmOKs` stayed 0. `ids-alerts` sent every datagram. RFC 5426, section 3.2, recommends datagrams within the network's MTU, and the user set UDP's default limit to 1,452 bytes (AO12, 9 December 2026). After that, UDP lost no message: 3,730 of 3,730 in the lab, 2,586 of 2,586 to rsyslog.
     5. The lab's own. It keeps 1,000 record files, so that step 2's rotations delete none. Its storm went 8 requests at a time, about 3,000 a second, more than `ids-live`'s 2 workers analyse; the queue dropped the rest as it should (T7), 3,427 of the storm's 6,304 requests in the third run, and the storm had 800 alerts in its minute. It now sends one request at a time, and its check fails on a request of that minute not analysed. Two more faults of the lab's step 5 were found after the close (note 8).
   - The results of the last run (outages of 10 minutes): every check passed.
     - 3,730 live alerts in all. Every destination got every alert once, the stuck one aside, between 0.32 and 0.68 s after its record at the median and at most 1.10 s (check 1).
     - Step 2, a stop of 10 minutes with a rotation: nothing lost, nothing sent twice. While the receiver was down in step 3, the destination with a 5-minute age limit counted the older alerts in `not_sent` events (check 2).
     - Each failing webhook was told once when it began and once when it ended, to every other destination; heartbeats came 60.0 to 60.9 s apart (check 4).
     - The storm: 1,824 alerts in its minute, all its alerts; that every request was analysed was shown only by the run of note 8. The webhook limited to 30 got 30 and one summary counting 1,794; every other destination got all 1,824 (check 3). `ids-alerts` used at most 28 MB, 28,580 kB (check 8). The earlier runs: 23 to 25 MB.
     - No message was over its destination's limit, and every one made smaller was valid (check 7). No secret was in the state, the records or the logs (check 6).
     - Step 5, 3,960 requests a round through Caddy, 8 at a time. This run's figures were wrong (note 8): its gap check found no request not analysed, but the step's 1,583 alerts show that about 4 in 10 were not, and its CPU seconds held part of the catch-up of the round before. The corrected step's results are in note 8.
   - rsyslog 8.2604.0 in the Fedora test container, installed there, never on this machine, with the user's OK on 9 December 2026 ("yes install rsyslog in the container").
     - Its inputs: `imtcp` with `gtls`, plain `imtcp`, and `imudp`. ids-alerts's octet counting is `imtcp`'s default.
     - `mmjsonparse` in its `find-json` mode, as choice 11 says and rsyslog's documentation recommends. The first runs used the legacy cookie mode with an empty cookie.
     - Every alert of the last alerts run, 2,586, reached each of TLS, TCP (CEF) and UDP (at 1,452 bytes), each once. Every header was read right, and every JSON message was parsed. The longest message was 7,679 bytes, within rsyslog's 8 KB.
     - Before the UDP change: 1,698 of 2,332 over UDP at 2,048 bytes.
     - A template can't name `$parsesuccess`; a local variable carries it.
     - The configuration is `lab/rsyslog-ids.conf`. `install.md`, section 8.1, gives its input and `mmjsonparse` lines.
   - The install, again in both containers, with an archive of the working tree:
     - Fedora, a new install, and Debian, an update from 0.2.0: 39 of 39 checks each. These are stage 7's 35 and four more: the dashboard's card shows `ids-alerts` running with its two destinations and 4 sent to each; no secret is in the card; and `ids-alerts` used at most 11 MB.
     - The import: 7 of 7.
     - `uninstall --purge --yes` removed the programs, the units, the user and group `ids-alerts`, and the folders.
     - The file agent's ACL of `install.md`, section 8.3: 12 of 12, in a third container.
   - The tests:
     - `gofmt -l` and `go vet ./...` are clean, and `go test ./...` passes in 24 packages.
     - The race runs, each alone: `internal/record`, `internal/alerts` and `cmd/ids-alerts`, and `internal/dashboard` (1,127 s).
   - The stuck SIEM. A TCP receiver that never reads takes events until its socket's buffers are full. In the runs that was 1,567 to 2,170 events; then the writes time out, `ids-alerts` connects again and waits, and the other destinations go on. Its place holds the rest, 620 to 1,569 events waiting at the end.
7. 9 December 2026, stage 10, the close.
   - `install.md`: `ids-alerts` in the programs, paths, users and permissions; its commands; the update and the import; and a new section 8 on receiving the alerts. That section covers rsyslog over TLS with `mmjsonparse` (the lines tested in stage 9), UDP and its limit, and a SIEM's file agent reading the records, with an ACL checked in a container (note 6).
   - `records-format.md`: the drawing has `ids-alerts`; the format did not change. `alerts-format.md`: CEF's fields, so that a SIEM's rule writer needs only that file. The index lists `alerts-format.md`.
   - Left open, each for the user to take up:
     1. `analysis.body_reason` in the records has no length limit and no masking (section 3.4). Asked on 9 December 2026, the user chose to leave it for later.
     2. `ids-alerts`'s CPU in the last run's timing, twice the second run's: answered on 9 December 2026, a fault of the lab's measuring (note 8).
     3. The installed IDS on the development machine ran 0.2.0, without `ids-alerts`. The plan's work was committed and pushed on 9 December 2026, and at the user's request release 0.3.0 was installed there the same day: every service runs, and `ids-alerts` waits with no destination set.
8. 9 December 2026, after the close: the CPU of step 5, which the user asked to look at before the commit.
   - Two faults of the lab, not of `ids-alerts`:
     1. A round "sending" started `ids-alerts` again half a second before it was measured. `ids-alerts` first sent the alerts of the round it had been stopped for, so the round held part of them too: little on a fast machine, most on a slow one. The fourth run's machine was slower (its requests went at 2,156 to 2,310 a second with `ids-alerts` stopped, against 3,088 to 3,526 before), so its rounds counted about twice the alerts. The round now starts once every destination has every alert.
     2. `ids-live` writes its gap records once a minute, with its counts. Step 5 lasted less than a minute, and its check ran before they were written, so it found none. The lab now waits for `ids-live`'s counts after each round and after the storm. Each round then has a minute of its own, so a gap record never covers two rounds.
   - A run with outages of 60 s after the fixes: every check passed.
     - The storm: `ids-live` analysed 6,304 of its 6,304 requests.
     - Step 5, 3,960 requests a round, 8 at a time, about 3,000 a second. That is more than `ids-live`'s 2 workers take, and its queue dropped the rest (T7), the same share with or without `ids-alerts`:

       | Round | Analysed by `ids-live` | Alerts | Median time through Caddy | `ids-alerts`'s CPU seconds |
       | --- | --- | --- | --- | --- |
       | `ids-alerts` stopped | 2,177 of 3,960 | 362 | 1.87 ms | none, stopped |
       | `ids-alerts` sending | 2,153 of 3,960 | 351 | 2.00 ms | 1.17 |
       | `ids-alerts` stopped | 2,144 of 3,960 | 345 | 1.88 ms | none, stopped |
       | `ids-alerts` sending | 2,202 of 3,960 | 357 | 1.97 ms | 1.17 |

     - So `ids-live` is no slower (check 5), and the requests' median time was 5 to 7 in 100 higher while `ids-alerts` sent, on this machine's four CPUs shared by every program of the lab. `ids-alerts` used about 3.3 ms of CPU per alert for seven destinations, half a millisecond each; its receivers 0.22 and 0.24 CPU seconds a round, as in the second run (0.24 and 0.25).
     - The run before it, with only the first fix: 3.6 ms per alert, and its gap check counted one gap record in two rounds, which the second fix ended.
