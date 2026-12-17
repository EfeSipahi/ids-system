# Policy format

Written: 6 December 2026. Updated 17 December 2026: the ML layer's `ml` section and the machine file's `models` ([build-plan-ml-layer.md](../ml/build-plan-ml-layer.md), section 6.3).

This is the contract for the IDS's configuration: the policy and the machine file of format 1, and the single file of format 0 that came before them. The decisions behind it are Q1–Q6 of [development-plan-config-format.md](development-plan-config-format.md) (main plan, section 11.46). The code is in `internal/config`, `internal/upgrade` and `cmd/ids-config`. Profiles have their own document, [profile-format.md](profile-format.md); records theirs, [records-format.md](../records/records-format.md).

## 1. Two files

1. **The policy** says what the IDS detects: the rule set and its version, the paranoia level, the exceptions for every application, the own rules, the body limit and the applications. It holds no folder of one machine, so it can be read, reviewed and run on several machines.
2. **The machine file** says where this machine keeps its records and how `ids-live` runs. It names its policy.

`ids-live -config` and `ids-offline -config` take either. With a policy alone, records are written only with `-records`, and `ids-live` needs `-socket` and `-records`. The dashboard's `ids_config` may name either; with a policy alone it can't change the records or live settings.

A machine file is called `<name>.machine.json` and sits beside its policy, such as `configs/lab-site.json` and `configs/lab-site.machine.json`.

## 2. The policy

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
  "applications": [ { "name": "lab-site", "hosts": ["localhost"], "profile": "../profiles/lab-site.json" } ],
  "ml": { "model": { "name": "lorica", "version": "6" }, "mode": "monitor" }
}
```

Reading is strict: an unknown field is an error, so a misspelled field can't be a silent default. Paths are relative to the policy's folder.

| Field | Content |
| --- | --- |
| `format` | `1`. A higher number is refused: a newer program wrote the file. Left out, the file is of format 0 (section 5) |
| `rule_set` | `name` (`owasp-crs`), `version` (such as `4.30.0`), and optional `setup`: setup files of the policy, loaded right after CRS's own |
| `paranoia_level` | 1–4, the level of requests of no application and of applications without their own; 1 when left out |
| `exceptions[]` | Exceptions for every request, of every application and of none (section 4) |
| `own_rules` | The own-rules file ([development-plan-own-rules.md](development-plan-own-rules.md)), loaded right before CRS's 949 file |
| `request_body_limit` | How much of each body is inspected, in bytes |
| `applications[]`, `require_profile` | As in [profile-format.md](profile-format.md), section 1 |
| `ml` | The ML layer (section 4.1). Left out: no ML layer, and nothing changes in any output |

`files`, `exclude`, `records` and `live` are of format 0 and refused in a policy of format 1, each with what to write instead.

## 3. The rule set

The engine looks for the folder `coreruleset-<version>` in the machine file's `rule_sets` folder, or in the policy folder's parent when no machine file names one, as the repository is laid out. It loads `crs-setup.conf.example`, the policy's `setup` files, then every `rules/REQUEST-*.conf` and `rules/RESPONSE-*.conf` in name order, with the own rules right before the 949 file. The CRS files are never changed. The folder's `SecComponentSignature` must be `OWASP_CRS/<version>`, or the policy doesn't load. Since 7 December 2026 the response files load too (B1 and B2 of [development-plan-response-rules.md](development-plan-response-rules.md)): their rules run on a request that has a response, and file 980's rules of phase 5, which only write ModSecurity's log line, are left out with that reason. The exception `{"setting": "crs_skip_response_analysis", "value": "1"}` turns the response rules off, for every application or one.

A new version goes beside the old one, as `coreruleset-<version>`. Before the policy uses it, the upgrade report (section 7) says what it would change.

## 4. Exceptions for every application

The policy's exceptions have the form of a profile's ([profile-format.md](profile-format.md), section 6): one thing (`rule`, `group`, `tag` or `setting`), one change (`off`, `skip` or `try_out`, or a `value` for a setting), and a `reason`. They take no `paths`, as they are for every request. They are applied when the rules are loaded:

1. A rule, group or tag `off` leaves its rules out, as `exclude` did; so a rule the engine can't run can be put aside. Rules of files 901 and 949, setup files and own rules are never left out by a group or tag, and a group or tag that leaves out no rule is an error.
2. A rule's or a tag's `skip` changes the rules as `SecRuleUpdateTargetById` and `SecRuleUpdateTargetByTag` do.
3. A rule, group or tag `try_out` tries its rules out for every request, as an application's does.
4. A setting is where every request starts, from the list of settings a profile may change; an application's own setting wins.

An application's exceptions add to these. A rule off for every application can't be turned on by an application; a rule the policy tries out can be turned off by an application.

### 4.1. `ml`: the ML layer

Added 17 December 2026 ([development-plan-ml-layer.md](../ml/development-plan-ml-layer.md), ML1–ML12).

```json
"ml": { "model": { "name": "lorica", "version": "6" }, "mode": "monitor", "max_chars": 262144, "try": { "name": "lorica", "version": "7" } }
```

| Field | Content |
| --- | --- |
| `model` | The model package: `name` (lower-case letters, digits, `-` and `_`) and `version`. The IDS opens the folder `<name>-<version>` in the models folder (section 5) and checks every file against its SHA-256 and the model against its test vectors before it runs; a package that fails is refused, and the configuration with it |
| `mode` | `off`, `monitor` or `alert`, for requests of no application and of applications whose profile gives none ([profile-format.md](profile-format.md), section 6.1). `monitor` records what the model finds without making an alert; `alert` makes an alert of it. Left out: `monitor` |
| `max_chars` | The most characters of a request the model reads, 1,024 to 16,777,216 (ML7). A request with more is read to there and recorded as partly inspected. Left out: 262,144, about 40 ms of scoring |
| `try` | A second package that scores every request beside the model, with its own threshold, and never makes an alert (ML12); its results are in the records and the histograms. It can't be the model itself |

The fingerprint holds the `model.json` of the model and of the try model, so a new package under the same name is a change that `ids-live -watch` takes.

## 5. The machine file

```json
{
  "format": 1,
  "policy": "lab-site.json",
  "rule_sets": "..",
  "records": { "dir": "../records", "max_file_mb": 10, "keep_files": 10, "full_requests": false, "secret_names": [] },
  "live": { "socket": "/run/ids-live/copies.sock", "workers": 4 }
}
```

| Field | Content |
| --- | --- |
| `format` | `1` |
| `policy` | The policy, relative to the machine file |
| `rule_sets` | The folder that holds the `coreruleset-<version>` folders. Left out: the policy folder's parent |
| `models` | The folder that holds the model packages, `<name>-<version>`. Left out: `models` beside the `rule_sets` folder when that is given, such as `/usr/local/share/ids/models` for `/usr/local/share/ids/rule-sets`; else `models` in the policy folder's parent, as the repository is laid out. Added 17 December 2026 |
| `records` | As before: [records-format.md](../records/records-format.md), section 1 |
| `live` | The live input's settings, as before |
| `regexp_engine` | What runs the `@rx` expressions: `"re2"`, the default, Google's RE2 through the `go-re2` library; or `"go"`, Go's `regexp` alone, as before 8 December 2026. RE2 finds the same matches and the same matched text, and is much faster on long values ([development-plan-re2.md](development-plan-re2.md)); `"go"` is the way back should it ever misbehave (O6). `ids-config check` names the one in use. Left out: `"re2"` |
| `alerts` | Where `ids-alerts` sends the alerts and the IDS's health: section 5.1. Left out: nowhere |

The machine file is not part of the configuration's fingerprint: a change of the records settings is taken by `ids-live` with a new run of the same fingerprint. `ids-live` watches both files. A change of `alerts` alone is not a change for `ids-live`; `ids-alerts` takes it within 3 seconds.

### 5.1. `alerts`

Added 8 December 2026 ([development-plan-alerts-out.md](../alerts/development-plan-alerts-out.md)). The events are described in [alerts-format.md](../alerts/alerts-format.md).

```json
"alerts": {
  "dashboard_url": "https://ids.example.org:8443",
  "hostname": "ids-1",
  "secrets": "/etc/ids/alerts-secrets.json",
  "destinations": [
    {"name": "siem", "kind": "syslog", "address": "siem.example.org:6514", "format": "cef",
     "ca_file": "/etc/ids/alerts/siem-ca.pem", "heartbeat_minutes": 5},
    {"name": "team-chat", "kind": "webhook", "shown_as": "https://chat.example.org/…", "body": "chat",
     "only": {"types": ["alert", "summary", "health"], "applications": ["csic-shop"], "score_from": 10}}
  ]
}
```

| Field | Content |
| --- | --- |
| `dashboard_url` | The dashboard's address as people reach it, for the links in events. Left out: events have no link |
| `hostname` | The name of this IDS in events. Left out: the machine's own name |
| `secrets` | The secrets file, relative to the machine file. Left out: `/etc/ids/alerts-secrets.json` |
| `destinations` | The destinations, each with the fields below. Empty: `ids-alerts` waits quietly |

Fields of a destination:

| Field | For | Content | Left out |
| --- | --- | --- | --- |
| `name` | both | 1 to 64 letters, digits, `-`, `_` or `.`; the key of its secrets and its place in the records. A renamed destination is a new one | required |
| `kind` | both | `syslog` or `webhook` | required |
| `address` | syslog | `host:port` | required |
| `transport` | syslog | `tls`, `tcp` or `udp`. Without TLS, only to this machine unless `insecure` (AO11) | `tls` |
| `format` | syslog | `json` (RFC 5424 with the event's JSON) or `cef` | `json` |
| `facility` | syslog | `user`, `daemon`, `auth`, `authpriv`, `security`, or `local0` to `local7` | `local0` |
| `ca_file` | both | The CA that signed the receiver's certificate, when it isn't one the system trusts | the system's CAs |
| `cert_file` | syslog over TLS | A client certificate; its key is in the secrets file | none |
| `shown_as` | webhook | How the address is shown: its scheme and host, such as `https://chat.example.org/…`. The address itself is a secret | "its address in the secrets file" |
| `body` | webhook | `json` (the event) or `chat` (`{"text": ...}` for Slack, Mattermost, Discord's Slack form) | `json` |
| `form` | both | `record` (the record without `full`) or `summary` | `record` for syslog, `summary` for a webhook |
| `max_bytes` | both | The largest event, 1,024 to 1,048,576 bytes; a larger one is made smaller step by step (AO12) | 1,452 over UDP (one Ethernet datagram), 8,192 over TCP or TLS, 20,480 for a webhook |
| `per_minute` | both | At most this many alerts a minute; the rest of a minute becomes one summary event. `0`: no limit | `0` for syslog, `30` for a webhook |
| `max_age_minutes` | both | An alert older than this is not sent, and counted in a `not_sent` event (AO7) | `60` |
| `heartbeat_minutes` | both | Sends a heartbeat this often (AO17). `0`: none | `0` |
| `insecure` | both | `true` allows a connection without TLS to another machine | `false` |
| `only` | both | Narrows what the destination gets: `types` (`alert`, `summary`, `health`), `applications` (`none` for requests of no application), `score_from` (an alert's score, or its response score). A test always passes | everything |

The secrets file, readable only by `ids-alerts` and the dashboard:

```json
{"schema": 1, "destinations": {
  "team-chat": {"url": "https://chat.example.org/hooks/EXAMPLE", "signing_secrets": ["whsec_EXAMPLE"]},
  "siem": {"client_key_pem": "-----BEGIN PRIVATE KEY-----\n..."}}}
```

| Field | Content |
| --- | --- |
| `url` | A webhook's whole address, a secret: Slack's, for one, holds its key in the path |
| `signing_secrets` | One or two Standard Webhooks secrets, `whsec_` and the base64 of 24 to 64 bytes; with two, both sign while a receiver changes over |
| `client_key_pem` | The key of a syslog destination's `cert_file` |

The dashboard's Settings page changes the section through the change path, an admin's with the password (AO10): a destination added, changed or removed, and `dashboard_url` and `hostname`. It writes the secrets file with them, keeping its owner, group and mode, and never puts a secret in a version or the change log ([dashboard-state.md](../dashboard/dashboard-state.md), section 9.1).

`ids-config check` checks the section without the secrets and lists the destinations. `ids-alerts -check` checks the secrets too, and `ids-alerts -test NAME` sends one test event and says what came back. A destination whose secret is missing waits, with "secret not set"; the others go on.

## 6. Format 0

A file without `format` is of format 0: one file with `files` (the rule files, in order), `exclude` (rules left out, each with `id` and `reason`), the settings of section 2, and `records` and `live`. It is read for good, so old files and every version the dashboard keeps for undo still load, and it keeps its fingerprint. The dashboard writes such a file as format 0. Groups, tags, try-out and settings for every application need format 1.

`ids-config convert FILE` writes a file of format 0 as format 1: the policy in its place, with `rule_set` for `files` and an exception with `off` for each rule of `exclude`, and the machine file beside it for `records` and `live` when it has them. It keeps the old file as `FILE.format0`, refuses to overwrite anything, takes the lock the dashboard takes, and says what moved where. It refuses files that don't load CRS as the rule set does: in `coreruleset-<version>`, `crs-setup.conf.example` first, then every REQUEST file in name order. `-print` writes nothing.

## 7. ids-config

| Command | What it does |
| --- | --- |
| `ids-config check FILE` | Loads a policy or machine file as `ids-live` would, with its rules, profiles and model, and says what it holds: the files, the rule set, the rules that run, the exceptions, the groups and tags off, the rules tried out, the applications, the ML model with its version and threshold, its mode and the try model, each application's ML settings, the records folder, where alerts are sent and the fingerprint; or what is wrong |
| `ids-config convert [-print] FILE` | Section 6 |
| `ids-config upgrade [-to VERSION] FILE` | Without `-to`, lists the versions of the rule set on this machine. With it, says what that version would change, and changes nothing: the files added and removed; the rules new, gone and changed (compared as parsed, the release in `ver` aside); what the engine can't run in it; whether the policy as it is loads with it; the exceptions, of the policy and the applications, that point at rules gone or changed or whose group or tag covers other rules; and the settings no file of the version mentions any more |

The dashboard's Settings page changes the version for every application with a pending change whose preview has the same report; a version the policy would not load with can be previewed, not applied.
