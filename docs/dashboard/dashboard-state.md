# Dashboard state format

Written: 20 November 2026, with marks, roles and the change log (decisions G1–G6, [development-plan-marks-users.md](development-plan-marks-users.md)).

The dashboard reads the IDS's record files ([records-format.md](../records/records-format.md)) and never changes them. What it keeps itself is in its state folder, `state_dir` of `dashboard.json`: its users, its certificate, the log of logins, the change log and the marks. This document is the contract for those files, for backups and for tools that read them.

```
records/*.jsonl  ──read only──▶  ids-dashboard  ──writes──▶  dashboard-state/
(the IDS writes them)                                      users.json, auth.jsonl,
                                                           changes.jsonl, marks.jsonl, ...
```

## 1. Files

| File | Content | Written by |
| --- | --- | --- |
| `users.json` | The users, their roles and password hashes | the dashboard and the commands `-add-user`, `-reset-password`, `-remove-user` |
| `users.lock` | Empty. Held while `users.json` is changed (Linux `flock`), so that the dashboard and a command can't lose each other's change | both |
| `dashboard.lock` | Empty. Held while a dashboard runs; a second dashboard on the same folder refuses to start | the dashboard |
| `auth.jsonl` | The log of logins and of passwords asked again | the dashboard |
| `changes.jsonl` | The change log: every change made through the dashboard (G5) | the dashboard |
| `marks.jsonl` | The marks: one line per marked record per action (G6) | the dashboard |
| `cert.pem`, `key.pem` | The certificate the dashboard made for itself, when `dashboard.json` names none | the dashboard |
| `pending.json` | The pending changes to the IDS, per object (W7 of [development-plan-dashboard-control.md](development-plan-dashboard-control.md)); section 6 | the dashboard |
| `versions/` | A folder per applied change, with the files it replaced and wrote (W11); section 7 | the dashboard |
| `sandboxes/` | One file per user with the user's mixes of the rule sandbox, and a lock file beside it ([development-plan-rule-sandbox.md](development-plan-rule-sandbox.md)); section 8 | the dashboard |
| `alerts-secrets-pending.json` | The secrets of pending changes of the alerts sent out, by change ID, until the change is applied or dropped; there only while such a change waits (section 9.1) | the dashboard |
| `tokens.json` | The access tokens, since 9 December 2026: their hashes, never the tokens ([development-plan-mcp.md](../mcp/development-plan-mcp.md)); section 11 | the dashboard; `-remove-user` takes out the user's tokens |
| `tokens.lock` | Empty. Held while `tokens.json` is changed, as `users.lock` | both |
| `pseudonym.key` | 32 random bytes, made at the first start since 9 December 2026: the key of the pseudonyms that access tokens see in place of addresses (section 11). A new key changes every pseudonym | the dashboard |

1. The folder has permission 0700 and every file 0600: the files name users and client addresses.
2. The `.jsonl` files are JSON Lines, as the records: one JSON object per line, in UTF-8, ending with `\n`, written whole with one write. They are only appended to; the one exception is `marks.jsonl`, which the dashboard writes again without the marks older than `marks_max_age_days` when that setting is given (section 5). Readers skip, and count, a line they can't read, and ignore fields they don't know.
3. No file holds a password, temporary or chosen. A test searches every file of the folder for the passwords it used (`noSecretInState` in `internal/dashboard`). The one file with secrets is `alerts-secrets-pending.json`, while a change of the alerts sent out waits; no other file, version or change log line holds them (`TestAlertsOutChanges`).
4. On systems other than Linux the lock files do nothing, as `records.lock` for the records.

## 2. `users.json`

```json
{"users": [
  {"name": "admin", "salt": "…", "key": "…", "iterations": 600000, "created": "2026-10-23T20:31:05Z", "role": "admin"}
]}
```

| Field | Content |
| --- | --- |
| `name` | 1 to 64 letters, digits, `.`, `_` or `-` |
| `salt`, `key` | Hex: a random 16-byte salt and the 32-byte PBKDF2-HMAC-SHA256 key of the password (V5) |
| `iterations` | The PBKDF2 work factor the key was made with, 600,000 for new passwords (OWASP's recommendation) |
| `created` | When the user was added; a password reset keeps it |
| `role` | `viewer`, `analyst` or `admin` (G3). A user written before roles existed has none and is an admin; any change of the file writes every user's role |

The file is replaced whole through a temporary file and a rename, so a reader never sees half of it. The last admin can't be removed or given a lower role.

## 3. `auth.jsonl`

One line per login event: `time` (UTC), `user` (as typed, at most 64 bytes), `result`, `ip` (the browser's connection).

| `result` | Meaning |
| --- | --- |
| `ok`, `failed`, `wait` | A login: the password was right, wrong, or not checked because of the wait after five wrong passwords |
| `logout` | A logout |
| `confirm ok`, `confirm failed`, `confirm wait` | A user asked for their password again before a change (G4): the same three outcomes. Wrong passwords here and at the login count together (C8) |
| `token refused: …` | Since 9 December 2026: a request with an access token that was refused, and why (unknown, ended, its owner removed, or no Bearer token). `user` is the token's owner when the token is known, else empty. The token itself is never written |

## 4. `changes.jsonl`

One line per action (G5).

| Field | Content |
| --- | --- |
| `id` | Random ID of the entry; a mark line names the entry of its action |
| `time`, `user` | When, and who made the change |
| `action` | `mark`, `user_added`, `user_removed`, `role_changed`, `password_reset` or `password_changed`; since 21 November 2026 also `change_added`, `change_proposed`, `change_dropped`, `change_turned_down`, `changes_applied` (changes to the IDS), `records_deleted`, `marks_pruned` and `dashboard_settings` |
| `target` | The user a user change is about |
| `role`, `old_role` | The role given, and the earlier one for `role_changed`; for `user_removed`, the role the user had |
| `verdict`, `note` | A mark: the verdict and the note given |
| `records` | A mark: how many records it marked |
| `filter` | A mark of all records that matched the alerts list's filter: the filter, as the list's address query |
| `ids` | A mark of chosen records: their IDs |
| `before` | A mark: how many of the records had each verdict before, for example `{"not_reviewed": 7, "false_positive": 1}` |
| `object` | A change to the IDS: `global` (every application) or `app:` and an application's name |
| `what` | A change to the IDS: what each change does, with its reach, such as "Rule 942100 off for csic-shop" |
| `reason` | The reason given; for a proposal turned down, why |
| `version` | `changes_applied`: the version it made (section 7) |
| `via` | Since 9 December 2026: the name of the access token a change to the IDS was proposed or dropped with (section 11); empty for a login |

Since 9 December 2026 `action` may also be `token_created` (`target` the owner, `role` the token's, `what` its name, role, days and whether it shows addresses) and `token_revoked` (`user` who revoked it, `target` its owner).

## 5. `marks.jsonl`

One line per marked record per action (G2, G6). A record's newest line made by a person is its mark; the other lines are its history. A record without such a line is not reviewed.

| Field | Content |
| --- | --- |
| `record` | The record's `id` ([records-format.md](../records/records-format.md), section 4) |
| `verdict` | `not_reviewed`, `real_attack`, `expected`, `false_positive` or `undetermined` (G1). `not_reviewed` takes a mistaken verdict back |
| `note` | Optional, at most 1,000 characters |
| `user`, `time` | Who marked it, and when |
| `change` | The `id` of the action's entry in `changes.jsonl` |
| `alert` | A summary of the record, kept so that counts survive the records' rotation: `time`, `alert`, `score`, `rules` (the rule IDs that matched), `path` (as recorded, secrets masked), `application`, `client` (the client address) |
| `via`, `token` | Since 10 December 2026, on a mark made with an access token: the token's name and id. Such a mark is the assistant's ([development-plan-mcp-2.md](../mcp/development-plan-mcp-2.md), MA4) |

1. One action marks at most 10,000 records (C7), or 1,000 with a token; a line is about 250 bytes.
2. A record's review is its newest line without `token`. A line with `token` that is the record's newest is the assistant's mark: shown apart and counted nowhere as a review, until a person confirms it (a line of the person's with its verdict) or marks the record otherwise.
3. The `alert` summary keeps the client address after its record has rotated away, so the records' retention does not bound how long it is kept (C6). Since 21 November 2026, `marks_max_age_days` in `dashboard.json` bounds it: once a day the dashboard drops the marks of alerts older than that and writes the file again (W19); without it they are kept.
4. The dashboard reads the file at its start and keeps it in memory; being its only writer, it adds what it writes.

## 6. `pending.json`

The changes to the IDS that wait to be applied (W7), by object:

```json
{"objects": {"app:csic-shop": [
  {"id": "k2x…", "kind": "rule_off", "rule": 942100, "reason": "…", "user": "ana", "time": "…", "proposal": true, "what": "Rule 942100 off for csic-shop"}
]}}
```

A change has its `kind` and the fields of that kind (`internal/dashboard/control.go`); `proposal` marks an analyst's proposal (W9). The file is written whole, with a rename, at each change.

Since 9 December 2026 a change may also have `via` and `token_id`, the name and id of the access token it was proposed with (section 11), and `broad: true` when it reaches a whole application: a rule off, a setting, or an exception without paths. The dashboard sets all three; what a request says of them is not kept.

## 7. `versions/`

One folder per applied change (W11), named by its number and a random part, such as `000003-ov6ot7`:

| File | Content |
| --- | --- |
| `meta.json` | `id`, `seq`, `object`, `time`, `user`, `reason`, the `changes` applied, the `files` (each with its `path`, `before_sha256`, `after_sha256`, and `created` for a file the change made), the configuration's `fingerprint` after it, and `undoes` for an undo |
| `before-N`, `after-N` | The Nth file before and after the change; a file the change made has no `before-N` |

Undo writes the `before-N` files back, as a new version. The IDS's own files are written in place, each with one rename, while a hidden lock file beside the configuration (`.csic-shop.json.lock`) is held, so that two dashboards never write it at once.

## 8. `sandboxes/`

The rule sandbox's mixes, since 28 November 2026: `sandboxes/<user>.json`, private to that user, and `sandboxes/<user>.lock`, held while the file is changed. The user name is the one of `users.json`, so it is a safe file name. The file is written whole, with a rename:

```json
{"open": "3f9a01c2b7de", "mixes": [
  {"id": "3f9a01c2b7de", "name": "SQL injection", "config": "csic-shop.json", "pending": false,
   "rules": [942100, 942190], "threshold": 10, "settings": {"arg_length": "400"}, "skips": {"942100": ["ARGS:q"]},
   "requests": [{"name": "union", "text": "GET /?id=1 union select 1 HTTP/1.1\nHost: shop\n", "client": "203.0.113.5",
                 "expect": "alert", "expect_ids": [942100]}],
   "created": "…", "updated": "…"}
]}
```

| Field | Content |
| --- | --- |
| `open` | The mix the Rules tab adds to and the navigation names; empty when none is open |
| `id`, `name` | A random ID, and the name the user gave (one line, at most 80 characters) |
| `config` | The file name of a configuration of the Test tab; `pending` runs it with the pending changes for every application (the IDS's configuration only) |
| `rules` | The detection rules of the mix (rules with a paranoia level, CRS's and own); the other rules always run |
| `drafts` | At most 20 draft rules, written only in the sandbox and never applied: `id` (1,000 to 99,999; the form gives the highest free one from 99,999 down) and `text`, one own rule of that number, checked as own rules are. A draft always runs in its mix, after the configuration's own rules |
| `threshold`, `settings`, `skips` | The inbound threshold (0 keeps the configuration's), CRS settings a profile may change, and exceptions by rule number |
| `ml`, `ml_threshold` | Since 17 December 2026: `ml` true runs the configuration's ML layer on the mix's requests, as in `alert` mode for every request, without the applications' ML exceptions; `ml_threshold` (-1,000 to 1,000) takes the model's place, left out for the model's own. A configuration without an ML layer runs the rules alone, with a note ([build-plan-ml-layer.md](../ml/build-plan-ml-layer.md), stage 8) |
| `requests` | At most 50, each with `name`, `text` (at most 1 MiB), `client`, `body_crlf`, and what it should give: `expect` (`alert`, `no alert` or nothing), `expect_ids`, `no_expect_ids` |
| `via`, `changed_via` | Since 10 December 2026: the name of the access token that made the mix, and of the one that last changed it; left out when a person did. A mix with `via` is the assistant's: an access token changes and deletes only those, and copies a person's ([development-plan-mcp-2.md](../mcp/development-plan-mcp-2.md), note 6) |

The mixes of a user's access tokens are in the user's file. Only a person's action makes a mix `open`. A user has at most 20 mixes, and the file at most 4 MB. Removing a user leaves the file; adding a user of the same name later finds it.

"Propose as changes" (X12) writes nothing here: the changes a mix gives go to `pending.json` (section 6) as any change does, with the user, the reason and, for an analyst, `proposal`; `changes.jsonl` logs each. An analysis with a mix (X13) is kept in memory only, as every analysis is.

## 9. Settings of `dashboard.json` added on 21 November 2026

| Setting | Content |
| --- | --- |
| `ids_config` | The product configuration `ids-live` runs (W12). Without it, the dashboard changes nothing of the IDS and says so |
| `marks_max_age_days` | How long marks are kept, in days; 0 or left out keeps them (W19) |
| `cert_names` | More names and addresses for the dashboard's own certificate (W20) |

The Dashboard settings page writes `session_idle_minutes`, `marks_max_age_days`, `test_configs`, `test_requests_dir` and `cert_names` in place; the other settings are changed by hand (W21).

### 9.1. The alerts sent out, 8 December 2026

| Setting | Content |
| --- | --- |
| `alerts_state` | The folder where `ids-alerts` writes its state, which the Settings page shows. Left out: the folder `alerts` beside `state_dir`, `/var/lib/ids/alerts` on an installed machine |

`alerts-secrets-pending.json` is one JSON object: by the ID of a pending change, what it does to a destination's secrets (`url`, `signing_secret`, `keep_old`, `client_key_pem`, `remove`). The change in `pending.json` has only `secret_notes`, such as "its address set". Applying a change writes its secrets into the alerts' secrets file and takes them out of this file; dropping it takes them out too. The file is deleted when no such change waits ([development-plan-alerts-out.md](../alerts/development-plan-alerts-out.md), note 5).

## 10. Rules for changes

New optional fields may be added. Renaming or removing a field, or changing its meaning, needs a note in this document and a reader that understands both.

## 11. `tokens.json`

The access tokens (decisions MC2, MC3 and MC10 of [development-plan-mcp.md](../mcp/development-plan-mcp.md)), since 9 December 2026. A program such as `ids-mcp` sends a token as `Authorization: Bearer ids_…` in place of a login.

```json
{"tokens": [
  {"id": "k2x…", "name": "claude-here", "owner": "ana", "role": "analyst", "sha256": "…",
   "created": "2026-12-09T10:00:00Z", "expires": "2027-01-08T10:00:00Z", "addresses": false}
]}
```

| Field | Content |
| --- | --- |
| `id` | 12 random characters, by which the token is revoked |
| `name` | 1 to 40 letters, digits, `.`, `_` or `-`; one user's live tokens have different names. The change log and the proposals show it as `via` |
| `owner` | The user who made the token, and whom it acts for |
| `role` | `viewer` or `analyst`, never above the owner's role when made. A request gets the lower of this and the owner's role at the time |
| `sha256` | Hex SHA-256 of the token. The token itself, `ids_` and 26 base32 characters (130 random bits), is shown once and kept nowhere |
| `created`, `expires` | When it was made, and when it ends: 7, 30 or 90 days later |
| `addresses` | Whether the token sees clients' addresses; without it they are pseudonyms |

1. A user has at most 20 tokens. An ended token stays listed for 30 days, so its owner sees why a program stopped, and is then left out at the next change of the file.
2. A token stops working when it ends, is revoked, or its owner is removed; removing a user takes out their tokens. A token made before its owner was added, for an earlier user of the same name, never works.
3. The file is written as `users.json` is: under `tokens.lock`, whole, through a temporary file and a rename, mode 0600. The dashboard reads it again when its time or size changes.
4. What a token sees (decision MC6): every answer to it leaves out a record's `full` section, cuts `body_reason` and each issue's `part` and `message` to 256 bytes, and, unless the token has `addresses`, shows every address as `c-` and 10 hex digits of HMAC-SHA256 with `pseudonym.key`. The `ip` filter of a token without `addresses` takes a pseudonym and refuses an address.
5. When a token was last used, and from which address, is kept in memory only, as are its limits: 120 requests a minute (bursts of 20), 60 previews and tests an hour, 20 proposals an hour, and 50 of its proposals waiting at a time. After 20 refused tokens from one address within 10 minutes, that address waits 10 minutes.
