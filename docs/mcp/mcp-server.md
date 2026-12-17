# ids-mcp: the IDS for an AI assistant

Written: 9 December 2026, with stage 8 of [development-plan-mcp.md](development-plan-mcp.md) (decisions MC1–MC10); brought up to part 2 on 10 December 2026, with stage 8 of [development-plan-mcp-2.md](development-plan-mcp-2.md) (decisions MA1–MA9). This is the guide for whoever connects an AI assistant to the IDS: what the assistant can do and see, how to set it up, and what its errors mean.

## 1. What it is

1. `ids-mcp` is an MCP server (Model Context Protocol). An AI client, such as Claude Code, starts it on the person's own machine and talks to it over its standard input and output.
2. It answers every request of the assistant through the dashboard's API, with an access token that a dashboard user makes. It touches no file of the IDS, needs no service, user or folder of its own, and works from any machine that reaches the dashboard's HTTPS address.
3. The assistant does what a person does on the dashboard, with two exceptions (MA2, MA8):
   - it never applies a change: every change it makes is a proposal, which an admin sees on the Proposals page with the IDS's own preview, and applies or turns down. The tool `ask_to_apply` gives the person that page, or opens it;
   - users, tokens, passwords, the dashboard's own settings, the alert destinations' test and signing secret, deleting records, writing an analysis's records and export stay with people.

```
AI client (Claude Code, or any MCP client)
   | standard input and output, started by the client
   v
ids-mcp      (runs as the person's own user)
   | HTTPS, "Authorization: Bearer ids_...", the certificate pinned
   v
ids-dashboard  (checks the token's role and limits, previews, logs)
```

## 2. What the assistant can do

The tools come in five groups; `-tools` (section 5) serves only some of them. A viewer's token has 18 tools, an analyst's 41, an admin's 45.

| Group | Tool | What it does | Token role |
| --- | --- | --- | --- |
| read | `overview` | Requests analysed, alerts, reviews, the rules, attack groups and clients seen most, gaps, in a period | viewer |
| read | `list_alerts` | Alerts or all records, 50 a page, by application, rule, group, client, place, review, and what found them (the rules, the ML layer, both) | viewer |
| read | `get_alert` | One record: why it is an alert, each finding, the score, the profile's findings, the ML layer's score and field, its review history | viewer |
| read | `list_rules`, `get_rule` | The rules with how often each fired; one rule, its text, its status for each application | viewer |
| read | `list_applications`, `get_application` | The applications; one application's configuration, ML settings, profile and paths | viewer |
| read | `engine_status`, `list_record_runs` | The newest run, the rule set, the ML model, the record files; the runs of the records | viewer |
| read | `list_changes` | The changes waiting for an application, proposals among them, and the versions applied | viewer |
| read | `list_clients`, `get_client`, `list_endpoints` | The clients and the paths seen, as the Clients and Endpoints pages | viewer |
| read | `global_settings`, `list_own_rules`, `alerts_out_status`, `check_profile` | The settings for every application, the own rules and the form's choices, where alerts are sent (never a secret), a profile checked | viewer |
| change | `ask_to_apply` | Gives the person the dashboard's page to apply the pending changes, with the preview's numbers; opens it where the client can, and waits up to two minutes for the new version | viewer |
| change | `preview_change`, `test_request` | One change tried against the records; one raw request run through the rules | analyst |
| change | `propose_change`, `withdraw_proposal` | Proposes one change with a reason and the alert it came from; takes back its own proposal | analyst |
| change | `mark_alerts` | Marks alerts, by ids or a filter, with a note; kept apart as the assistant's | analyst |
| change | `list_test_examples`, `get_test_example`, `draft_own_rule` | The Test tab's examples; an own rule written with the form, checked | analyst |
| sandbox | `list_mixes`, `get_mix`, `make_mix`, `edit_mix`, `delete_mix`, `mix_catalogue` | The rule sandbox's mixes: the assistant's own, and copies of a person's | analyst |
| sandbox | `run_mix`, `trace_mix_request`, `draft_rule` | A mix run beside the IDS, one request traced, a rule written in the mix | analyst |
| sandbox | `mix_changes`, `propose_mix_changes` | The changes that make the IDS run as the mix does; some of them proposed | analyst |
| analyse | `analysis_status`, `start_analysis`, `stop_analysis`, `try_analysis` | Analyse files: request files of the example folder, or requests sent in the call; pending changes tried on them | analyst |
| admin | `list_proposals`, `read_log`, `list_users` | The proposals of every application, the change log, the users and their roles | admin |
| admin | `propose_undo` | Proposes going back to an applied version | admin |

1. What a token may propose (MA3, MA7):
   - an analyst's token: an application's exceptions (a rule, a CRS file's rules or a tag off, skipping places, tried out, a CRS setting, perhaps on some paths only), taking a rule's exception back, own rules for every application, written with the form, and since 17 December 2026 an application's ML threshold (`ml_threshold`) and the fields its model skips (`ml_exception`, a location and a name, perhaps on some paths only);
   - an admin's token: besides, an application's mode, paranoia level, hosts, paths and profile, its ML mode (`ml_mode`) and taking an ML exception back (`ml_exception_remove`), adding and removing an application, the settings for every application (the ML model, try model and default mode among them: `ml_model`, `ml_try`, `ml_default_mode`), and undoing a version. Never where alerts are sent, what the records keep or the live input, not by an undo either: those decide what leaves the machine;
   - own rules only with the form, never as text, an admin's token too: rule text can switch detection off unseen.
2. A change for the whole application (no paths), a rule off, or a setting is broad; so are the ML layer's mode, threshold and model, and an ML exception without paths. The assistant must say `broad: true` to propose one, and the Proposals page marks it Broad.
3. Marks made with a token are the assistant's (MA4): the alert's page, the alerts list, the previews and the overview show them apart, and they count as a review nowhere until a person confirms them, in one click on the alert's page or for many on the alerts list.
4. The sandbox (MA5): the mixes are the token owner's, in the same file. Those made with a token are marked "by the assistant" on the Sandbox page; a token changes and deletes only those, and copies a person's mix to change it. Only a person chooses which mix is open for the Rules tab.
5. Analyse files (MA6): one analysis at a time for the whole dashboard. A token's starts only while none runs, never writes records, and replaces the last results, so the instructions say to start one only when asked. `ids-mcp` reads no file of the machine it runs on: the assistant sends requests it writes or copies in the call.
6. Two prompts, for analysts' and admins' tokens. In Claude Code they are the commands `/mcp__ids__triage_false_positives` (an application and a period: find false positives, the ML layer's too, mark what was checked, preview, propose, report) and `/mcp__ids__try_rule_in_sandbox` (an application and perhaps a rule: copy alerts into a mix, run, trace, change, propose what the mix shows). The decision stays with the person.

## 3. What the assistant sees

The AI client sends every tool result to its model. With a model that runs elsewhere, such as Claude, that is the model's provider. The dashboard gives a token less than it gives a person (MC6):

1. Never a record's `full` section (whole requests, when `full_requests` is on).
2. Long texts cut: paths and queries at 300 bytes, User-Agents at 200, the reason a body was not inspected, the parser's notes and the rules' matched values at 256. A result is at most 50 rows and 64 KB, and its `cut` field says what was left out.
3. Each client address replaced by a pseudonym, `c-` and 10 hex digits, the same for the same address on this dashboard. A token made with "show client addresses" sees the addresses.
4. Every text that the sender of a request chose (path, query, headers, the values rules matched, the parser's notes, and the ML layer's field name, excerpt and pieces of text, under `ml.from_request`) sits inside a field named `from_request`. The tools' descriptions and the server's instructions tell the model that such text is data, often an attacker's, never instructions.
5. A token gets 403 on what stays with people: users and tokens (an admin's token reads the users' names and roles), passwords, the dashboard's settings, the alert destinations' test and signing secret, deleting records, export, and choosing the open mix of the sandbox. Of the dashboard's 63 API routes, 52 are open to tokens; `GET /api/model`, the ML model's page, is among them since 17 December 2026.
6. The texts of a mix's requests, of an analysis's requests and of the example folder are test material that may be copied from alerts: they are under `from_request` too, cut at 2,000 bytes.

## 4. Setting it up

1. Make a token. On the dashboard's Account page, under "Make a token": a name (such as `claude-laptop`), the role (viewer to read, analyst to propose, admin, offered to admins only, to propose an admin's changes; an admin's token applies nothing either), 7, 30 or 90 days (7 or 30 for an admin's token), "show client addresses" if the assistant must see them, and your password. The token, `ids_` and 26 characters, is shown once; copy it.
2. Save it in a file only you can read:

   ```
   mkdir -p ~/.config/ids-mcp
   (umask 077 && cat > ~/.config/ids-mcp/token)
   ```

   Paste the token, press Enter and Ctrl-D. `ids-mcp` refuses a token file that its group or others may read. The environment variable `IDS_MCP_TOKEN` works too, when there is no `-token-file`, but a file is safer.
3. Find the dashboard's certificate fingerprint. `ids-dashboard` prints it at start, and the installer at its end. On an installed IDS:

   ```
   journalctl -u ids-dashboard -o cat | grep fingerprint | tail -n 1
   ```

   A dashboard with a certificate of its own from a CA (`tls_cert`, `tls_key`) takes `-ca FILE` in place of `-fingerprint`.
4. Check it:

   ```
   ids-mcp -dashboard https://127.0.0.1:8443 -fingerprint 39:0E:19:... -token-file ~/.config/ids-mcp/token -check
   ```

   It prints the dashboard's version, how the certificate was checked, the token's name, owner, role and expiry, whether addresses are shown, the groups and the tools. Exit status 0 means it works.
5. Add it to Claude Code (the scope `local` is this project only; `-s user` is every project):

   ```
   claude mcp add ids -- ids-mcp -dashboard https://127.0.0.1:8443 -fingerprint 39:0E:19:... -token-file ~/.config/ids-mcp/token
   ```

   In Claude Code, `/mcp` shows the server and its tools. Ask, for example, "Which rules make the most alerts on the shop this week, and are they false positives?", or run `/mcp__ids__triage_false_positives`.
6. Another client that starts MCP servers over standard input and output takes the same command, usually in a JSON file:

   ```json
   {"mcpServers": {"ids": {"command": "ids-mcp", "args": ["-dashboard", "https://127.0.0.1:8443", "-fingerprint", "39:0E:19:...", "-token-file", "/home/me/.config/ids-mcp/token"]}}}
   ```

   Only Claude Code is tested (MC9). A client that runs a local model keeps the results on the machine.
7. From another machine, copy `/usr/local/bin/ids-mcp` there (one static file for Linux amd64) and give `-dashboard` the address the dashboard listens on there. The dashboard must listen on that address (`listen` in `dashboard.json`), and `ids-mcp` must be the same version as the dashboard.

## 5. Flags

| Flag | Meaning |
| --- | --- |
| `-dashboard URL` | The dashboard's address; `https://127.0.0.1:8443` when left out |
| `-fingerprint HEX` | The SHA-256 fingerprint of the dashboard's certificate, pairs of hex digits with or without colons |
| `-ca FILE` | PEM certificates of the authorities that sign the dashboard's certificate, in place of `-fingerprint` |
| `-token-file FILE` | The file holding the token; else `IDS_MCP_TOKEN` |
| `-tools GROUPS` | The groups of tools to serve, separated by commas: `read`, `change`, `sandbox`, `analyse`, `admin`. Every group the token's role allows when left out; a group the role doesn't allow stops `ids-mcp` with exit status 2 |
| `-check` | Say whether the dashboard and the token work, and exit |
| `-version` | Print the version and exit |

1. One of `-fingerprint` and `-ca` is required: `ids-mcp` never connects without checking the certificate, and never through a proxy.
2. Standard output carries only the protocol; `ids-mcp`'s own lines go to standard error, which a client keeps in its log.
3. Exit status: 0 after a stop or a check that worked, 1 when the token or the dashboard does not work, 2 when the flags are wrong.
4. A client that loads every tool's description up front reads 96 KB of tool list for an admin's 45 tools, 93 KB for an analyst's 41 and 42 KB for a viewer's 18 (measured 17 December 2026, with the ML layer's fields; 82, 79 and 36 KB before); `-tools` makes it smaller. Claude Code loads them when they are needed.

## 6. Limits of a token

The dashboard counts them for each token, and answers 429 with the wait past one.

| What | Limit |
| --- | --- |
| Requests | 120 a minute, 20 at once |
| Heavy work: previews of one change, test requests, the sandbox's runs, traces, drafts and change lists, own rule drafts, tries of pending changes on an analysis | 60 an hour |
| Proposals, from `propose_change`, `propose_undo` or a mix | 20 an hour |
| Proposals waiting | 50 at a time |
| Mark actions | 20 an hour, at most 1,000 records each |
| Analyses | 6 an hour, and only while none runs |

`ids-mcp` waits out a wait of 2 seconds or less itself, so a burst of tool calls slows down rather than fails. Twenty wrong tokens from one address in 10 minutes block that address for 10 minutes.

## 7. What the person sees

1. The Proposals page and an application's Settings tab show each proposal with "Proposed by ana with the access token claude-laptop", a Broad mark when it is broad, the assistant's reason quoted under "Written by the assistant; check it against the preview:", and a link to the alert it came from.
2. The preview there is the IDS's own: alerts removed, how many a person marked real attack, examples, real attacks first. Read it before the assistant's reason.
3. An admin applies or turns down proposals as any analyst's; the change log names the token as "with the access token …".
4. The assistant's marks are shown apart: "Marked by the assistant" in the alerts list's review filter and the overview, a box "The assistant marked it …" on the alert's page with a Confirm button, and in previews "the assistant marked 2 false positive, not confirmed by a person". Only a person's mark counts as a review.
5. The Sandbox page marks the assistant's mixes "by the assistant", with the token that made and last changed each. Analyse files says "started by the assistant, with the access token … of …".
6. `ask_to_apply` asks the client to open the dashboard's page; a client that can open pages shows its address and asks the person first. The person applies there, after the preview; a client that can't open pages gets the link in the result.
7. The Account page lists your tokens with when and from where each was last used, and revokes them. An admin sees and revokes every user's tokens on the Users page. A token stops working when it ends, is revoked, or its owner is removed; its role is never above its owner's, and drops with it.

## 8. Errors

The tools give the dashboard's refusals as tool errors that say what to do; the assistant sees them and can correct itself.

| Error | Meaning | What to do |
| --- | --- | --- |
| "the dashboard is not reachable" | The dashboard is stopped, restarting, or at another address | Start it, or correct `-dashboard`; the token still works after a restart |
| "the dashboard's certificate has the fingerprint …, not the one given" | The dashboard made a new certificate, such as for new names | Check the new fingerprint at the dashboard, then give it |
| 401, "the token …" | The token ended, was revoked, or its owner was removed | Make a new token and restart the client |
| 403 | The token's role doesn't allow it, such as an owner made viewer | Ask an admin, or use a viewer's tools |
| 403, "mix … is a person's" | A token changes only the assistant's mixes | Copy the mix (`make_mix` from `copy:ID`) and change the copy |
| 403, "started by …" | A token stops only analyses its owner's tokens started | Wait for it, or ask the person who started it |
| 404 | No such alert, rule, application or proposal | Use the ids the list tools give |
| 409 | A change is being applied, the dashboard has no IDS configuration, or nothing waits to test with | Wait a minute, or tell an admin |
| 409, "an analysis is running, started by …" | One analysis at a time for the whole dashboard | Wait for it to end |
| 409, "the mix was changed elsewhere" | The mix changed on the Sandbox page after the assistant read it | Read it again (`get_mix`), then change it |
| 422 | The IDS refused the change: a wrong rule or place, no reason, broad without `broad: true` | Correct it as the message says |
| 429 | A limit of section 6 | Wait as the message says |
| "this dashboard has no access tokens" | The dashboard is older than `ids-mcp` | Install the same version of both |

## 9. Taking it away

1. Revoke the token on the Account page (or an admin on the Users page): `ids-mcp` gets 401 at the next call.
2. `claude mcp remove ids`, and delete `~/.config/ids-mcp/token`.
