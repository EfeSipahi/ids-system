# Documents

The documents of this repository, by section. Start with [context.md](../context.md), in the repository's root next to `CLAUDE.md`: what exists, the order of work and the rules for working here.

## Across every section

| Document | What it is |
| --- | --- |
| [ids-system-plan-phaze1.md](ids-system-plan-phaze1.md) | The main plan: the architecture, and the history of every decision (section 11) |
| [project-history.md](project-history.md) | The project's history, step by step |

## Engine and rules: [engine/](engine/)

| Document | What it is |
| --- | --- |
| [development-plan-rule-layer.md](engine/development-plan-rule-layer.md) | The plan for the rule layer: our own SecLang engine running CRS |
| [development-plan-all-request-rules.md](engine/development-plan-all-request-rules.md) | The plan for all of CRS's request rules at every paranoia level (plans A–F) |
| [crs-4.30.0-ruleset.md](engine/crs-4.30.0-ruleset.md) | A reference to the OWASP CRS 4.30.0 ruleset: its files and rules |
| [development-plan-profiles.md](engine/development-plan-profiles.md) | The plan for application profiles (F1–F11) |
| [profile-format.md](engine/profile-format.md) | The profile format |
| [policy-format.md](engine/policy-format.md) | The configuration format: the policy and the machine file of format 1, format 0, and `ids-config` |
| [development-plan-own-rules.md](engine/development-plan-own-rules.md) | The plan for own rules, written in the dashboard and checked by the engine (N1–N9) |
| [development-plan-config-format.md](engine/development-plan-config-format.md) | The plan for a standard configuration format (finished 6 December 2026): policy and machine apart, the rule set by version, exception scopes, try-out, upgrade report (Q1–Q6), notes per stage |
| [development-plan-response-rules.md](engine/development-plan-response-rules.md) | The plan for CRS's response rules (K8, finished 7 December 2026): responses from both inputs, unzipping, the outbound score, the dashboard (B1–B11), notes per stage with the lab's measurements |
| [development-plan-re2.md](engine/development-plan-re2.md) | The plan for running CRS's regular expressions with RE2 (finished 8 December 2026, O1–O9): 10 KB of text from 60 ms to 3 ms, the engines tried, and the proof that the matches and matched text did not change |
| [development-plan-faster-matching.md](engine/development-plan-faster-matching.md) | The plan for matching large values faster (finished 7 December 2026): one shared scan for the words of all rules (J1–J6), a 512 KB response from 40 ms to 8.5 ms, notes with the measurements and the proof that nothing changed |

## Live traffic: [live/](live/)

| Document | What it is |
| --- | --- |
| [development-plan-proxy.md](live/development-plan-proxy.md) | The plan for live traffic through Caddy: the copier, `ids-live` and the lab (T1–T12) |
| [copy-format.md](live/copy-format.md) | The copy frame format between the proxy and `ids-live`, and how to set them up |

## Installation: [install/](install/)

| Document | What it is |
| --- | --- |
| [install.md](install/install.md) | How to install, update, remove and import: where everything is, the users and permissions, the commands |
| [development-plan-install.md](install/development-plan-install.md) | The plan for installing the IDS: an install script, the standard places, system users, systemd units, our Caddy build, the import of a setup (Z1–Z11) |

## Records: [records/](records/)

| Document | What it is |
| --- | --- |
| [records-format.md](records/records-format.md) | The records format: JSON Lines files, runs, gaps and fields |

## Alerts sent out: [alerts/](alerts/)

| Document | What it is |
| --- | --- |
| [development-plan-alerts-out.md](alerts/development-plan-alerts-out.md) | The plan for sending alerts and the IDS's health to syslog servers and webhooks: `ids-alerts` (AO1–AO17) |
| [alerts-format.md](alerts/alerts-format.md) | The contract of the events `ids-alerts` sends: their types and fields, how syslog, CEF and webhooks carry them |

## MCP server: [mcp/](mcp/)

| Document | What it is |
| --- | --- |
| [development-plan-mcp.md](mcp/development-plan-mcp.md) | The plan for an MCP server through which an AI assistant reads the IDS's state and proposes changes for an admin to apply: `ids-mcp`, access tokens in the dashboard (MC1–MC10) |
| [development-plan-mcp-2.md](mcp/development-plan-mcp-2.md) | Part 2 of the MCP plan: every job a person does on the dashboard through `ids-mcp`, except applying and access control (MA1–MA9) |
| [mcp-server.md](mcp/mcp-server.md) | The guide to `ids-mcp`: what the assistant can do and see, making a token, adding it to Claude Code, its flags, limits and errors |

## ML layer: [ml/](ml/)

| Document | What it is |
| --- | --- |
| [development-plan-ml-layer.md](ml/development-plan-ml-layer.md) | The plan for moving Lorica's `baseline-v6` model into the IDS, and the first decision mechanism (ML1–ML12); all decided 17 December 2026 |
| [build-plan-ml-layer.md](ml/build-plan-ml-layer.md) | How the ML layer was built, stage by stage, with the port details checked against Python; stages 2–12, all done 17 December 2026, with the results of each in its notes |

## Dashboard: [dashboard/](dashboard/)

| Document | What it is |
| --- | --- |
| [dashboard-roadmap.md](dashboard/dashboard-roadmap.md) | What the dashboard has and what could come next |
| [dashboard-state.md](dashboard/dashboard-state.md) | The dashboard's state folder: users, marks, pending changes, versions, mixes |
| [development-plan-records-dashboard.md](dashboard/development-plan-records-dashboard.md) | The plan for records, alerts and the first dashboard (R1–R7, V1–V7) |
| [development-plan-dashboard-ui.md](dashboard/development-plan-dashboard-ui.md) | The dashboard's look: the UI rework, Carbon, spacing, contrast and short texts |
| [development-plan-dashboard-carbon.md](dashboard/development-plan-dashboard-carbon.md) | The plan for IBM Carbon's components (Y1–Y10) |
| [development-plan-marks-users.md](dashboard/development-plan-marks-users.md) | The plan for marks, users with roles and the change log (G1–G6) |
| [development-plan-dashboard-control.md](dashboard/development-plan-dashboard-control.md) | The plan for a dashboard that controls the IDS (W1–W26) |
| [development-plan-test-tab.md](dashboard/development-plan-test-tab.md) | The plan for the request test tab (S1–S5) |
| [development-plan-rule-sandbox.md](dashboard/development-plan-rule-sandbox.md) | The plan for the rule sandbox (X1–X16) |

## Learning: [learning/](learning/)

| Document | What it is |
| --- | --- |
| [go-learning-plan.md](learning/go-learning-plan.md) | A Go learning plan for reading this repository's code |
| [ids-go-ogrenme-ve-waf-inceleme-plani.md](learning/ids-go-ogrenme-ve-waf-inceleme-plani.md) | The first Go learning and WAF study plan, in Turkish (2 October 2026) |
