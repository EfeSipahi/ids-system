# Installing the IDS

Written: 7 December 2026, when the IDS was first installed this way, on the first development machine. This is the contract of an installed IDS: what the installer places, where, under which users and permissions, and how to update, remove and import. The decisions behind it are Z1–Z11 of [development-plan-install.md](development-plan-install.md) (main plan, section 11.47). Updated 9 December 2026: `ids-alerts`, which sends the alerts by syslog and webhook, and how to receive them (section 8; [development-plan-alerts-out.md](../alerts/development-plan-alerts-out.md), main plan section 11.52); and `ids-mcp`, through which an AI assistant reads the IDS and proposes changes (section 9; [mcp-server.md](../mcp/mcp-server.md), main plan section 11.53).

## 1. Install

The release archive, `ids-VERSION-linux-amd64.tar.gz`, is made by `tools/release.sh VERSION` from a commit. Unpack it and run the installer as root:

```bash
tar -xzf ids-0.1.0-linux-amd64.tar.gz
cd ids-0.1.0-linux-amd64
sudo ./install.sh                         # the dashboard on 127.0.0.1:8443, this machine only
sudo ./install.sh --listen 0.0.0.0:8443   # the dashboard reachable from the network
```

The machine needs Linux on x86_64 with systemd; the programs are static and need no other package. The installer:

1. stops before changing anything when the machine has a Caddy it did not place (a package, a program or a unit), as it does not replace a packaged Caddy; `--no-caddy` installs without Caddy, and Caddy is then built with `ids_copy` by hand ([copy-format.md](../live/copy-format.md), section 6.2);
2. makes the users, groups and folders (section 3);
3. places the programs, the rule sets, the ML model packages, CRS's tests, the units and these documents, and lists every file it placed in `/usr/local/share/ids/manifest`;
4. writes a starter configuration when `/etc/ids/configs` has none: the policy `ids.json` (CRS 4.30.0 at level 1, the four rules of file 901 the engine can't run left out, no application) and its machine file `ids.machine.json`; `/etc/ids/dashboard.json`; and `/etc/caddy/Caddyfile` when there is none; and an empty secrets file for the alerts, `/etc/ids/alerts-secrets.json`, when there is none;
5. checks that the configuration loads as `ids-live` reads it (`ids-config check`);
6. makes the dashboard's first user, `admin`, and prints its password once;
7. turns on and starts `ids-live`, `ids-dashboard`, `ids-alerts` and Caddy, and says what runs, the dashboard's address and its certificate's fingerprint. With no destination set, `ids-alerts` says so once in its journal and waits.

`--no-start` places everything and starts nothing. `--root DIR` places the files under DIR only, without users, owners or services, to see where everything goes.

## 2. Where everything is

| What | Where |
| --- | --- |
| Programs: ids-live, ids-dashboard, ids-alerts, ids-config, ids-offline, ids-mcp, caddy | /usr/local/bin |
| Rule sets, one folder per version | /usr/local/share/ids/rule-sets/coreruleset-VERSION |
| ML model packages, one folder per model and version, since 17 December 2026; the policy's `ml` section turns the layer on ([policy-format.md](../engine/policy-format.md), section 4.1), and this is the models folder it uses when the machine file names none | /usr/local/share/ids/models/NAME-VERSION, such as lorica-6 |
| CRS's tests as requests, for the Sandbox | /usr/local/share/ids/crs-tests |
| The installer, the version, the manifest | /usr/local/share/ids |
| Units | /usr/local/lib/systemd/system |
| Users and folders (sysusers.d, tmpfiles.d) | /usr/local/lib/sysusers.d, /usr/local/lib/tmpfiles.d |
| These documents and the licenses | /usr/local/share/doc/ids |
| The policy and its machine file | /etc/ids/configs |
| Profiles, own rules | /etc/ids/profiles, /etc/ids/own-rules |
| The dashboard's settings | /etc/ids/dashboard.json |
| The alerts' secrets: webhook addresses, signing secrets, a client key | /etc/ids/alerts-secrets.json |
| Records | /var/lib/ids/records |
| The dashboard's state: users, certificate, marks, change log, versions | /var/lib/ids/dashboard |
| `ids-alerts`'s place in the records for each destination, and its health | /var/lib/ids/alerts/state.json |
| ids-live's socket | /run/ids-live/copies.sock |
| Caddy's settings and data | /etc/caddy/Caddyfile, /var/lib/caddy |
| Program output | the journal: `journalctl -u ids-live` |

`/etc/ids` has the repository's layout, `configs/` beside `profiles/` and `own-rules/`, so a policy's paths (`../profiles/shop.json`) work in both.

## 3. Users and permissions

| User | Primary group | Other groups | Runs |
| --- | --- | --- | --- |
| ids-live | ids-copy | ids | ids-live.service |
| ids-dashboard | ids | ids-alerts | ids-dashboard.service |
| ids-alerts | ids-alerts | ids | ids-alerts.service |
| caddy | caddy | ids-copy | caddy.service |

| Path | Owner : group | Permission |
| --- | --- | --- |
| /etc/ids and its folders | ids-dashboard : ids | 2750 |
| Files in /etc/ids | ids-dashboard : ids | 0640; dashboard.json 0600 |
| /var/lib/ids/records | ids-live : ids | 2770, files 0660 |
| /var/lib/ids/dashboard | ids-dashboard : ids | 0700 |
| /var/lib/ids/alerts | ids-alerts : ids | 2750, state.json 0640 |
| /etc/ids/alerts-secrets.json | ids-dashboard : ids-alerts | 0640, put back at every boot |
| /run/ids-live | ids-live : ids-copy | 0750; the socket 0660 |
| /run/caddy (Caddy's admin socket) | caddy : caddy | 0750 |

So: `ids-live` reads the settings and writes the records, and has no network but Unix sockets; the dashboard writes the settings, its state and the records (when an admin deletes records or Analyse files writes a run); `ids-alerts` reads the settings and the records, writes only its own folder, and has the network, which `ids-live` has not; the alerts' secrets file is readable by `ids-alerts` and the dashboard only, never by `ids-live`; only Caddy's group may send copies to `ids-live`; Caddy's admin endpoint is a Unix socket only Caddy's user and root may use. Root edits `/etc/ids` by hand as well; a file made there gets the group `ids` from the folder.

## 4. Running

| To | Command |
| --- | --- |
| See what runs | `systemctl status ids-live ids-dashboard ids-alerts caddy` |
| Stop or start the IDS's live input | `systemctl stop ids-live`, `systemctl start ids-live` |
| Read a program's output | `journalctl -u ids-dashboard -n 50` |
| Check the configuration | `ids-config check /etc/ids/configs/ids.machine.json` |
| Give a site ids_copy | edit /etc/caddy/Caddyfile, then `systemctl reload caddy` |
| A new admin password | `sudo runuser -u ids-dashboard -- ids-dashboard -config /etc/ids/dashboard.json -reset-password admin` |
| Check the alerts' settings with their secrets | `sudo runuser -u ids-alerts -- ids-alerts -check` |
| Send a test event to a destination | `sudo runuser -u ids-alerts -- ids-alerts -test NAME`, or "Send a test" on the dashboard |
| The version | `ids-config version` |

A change of the policy, a profile or the own rules, made in the dashboard or by hand, is taken by `ids-live` within a few seconds, without a restart; a change of the `alerts` section or of its secrets, by `ids-alerts`. A new socket, records folder or `live` section needs `systemctl restart ids-live`; a new dashboard address or certificate, `systemctl restart ids-dashboard`.

Caddy's journal says that its admin endpoint is "on open interface; host checking disabled". Caddy says so for every Unix socket; the socket's folder, `/run/caddy` (0750, `caddy:caddy`), is what keeps other users out.

## 5. Update

Run the new archive's `install.sh` the same way. It replaces the programs, CRS's tests, the units and the documents, adds a rule set or an ML model package of a new version beside the ones there, and keeps the older ones, as a policy may still name them, and restarts only the services whose program or unit changed; a new unit, such as `ids-alerts.service` in an update from 0.2.0, is turned on and started. It never changes `/etc/ids`, `/var/lib/ids` or `/etc/caddy`. When the machine then has a newer rule set than the policy uses, it says so; `ids-config upgrade -to VERSION /etc/ids/configs/ids.machine.json` says what the new version would change, and the dashboard's Settings page moves the policy to it.

## 6. Remove

```bash
sudo /usr/local/share/ids/install.sh uninstall           # keeps /etc/ids, /var/lib/ids and the users
sudo /usr/local/share/ids/install.sh uninstall --purge   # deletes them too, after you type "yes"
```

## 7. Import a setup

A setup of the repository's layout, such as one the dashboard ran on from the repository, moves into an install:

```bash
sudo ./install.sh import --config configs/shop.machine.json --dashboard-config ~/.config/ids-dashboard/dashboard.json
```

1. The policy and the profiles, own rules and setup files it names are copied unchanged into `/etc/ids`, with the same relative paths, so the configuration keeps its fingerprint. A policy that names a file by an absolute path, or outside its folder's parent, is refused.
2. `/etc/ids/configs/ids.machine.json` is written again: the imported policy, this machine's places, and the records settings of the old machine file (sizes, files kept, age, full requests, secret names).
3. The records (`--records DIR`, or the old machine file's) are copied into `/var/lib/ids/records`.
4. With `--dashboard-config`, the dashboard's state is copied into `/var/lib/ids/dashboard`, and its settings into `/etc/ids/dashboard.json` with the installed folders; its address and certificate names stay as they were. The paths in the dashboard's versions are moved to `/etc/ids`, so undo works; a version of the old machine file keeps its old path and can't be undone.
5. What the new install made, its first records, its first admin and the starter files it replaces, is kept beside them with `.before-import-TIME`. Nothing is merged: a policy of the same name already in `/etc/ids` stops the import before it changes anything.
6. The machine file's `alerts` section comes with it, but secrets never do: they stay in this machine's `/etc/ids/alerts-secrets.json`. Each destination that needs a secret waits, with "secret not set", until an admin sets it on the Settings page, and the import says so. `ids-alerts`'s places are kept aside with `.before-import-TIME`, and it starts again at the end of the imported records.
7. The old files are not touched.
8. A dashboard that ran from the old setup, started by hand, must not be started again: the service has its port, its state is now the copy in `/var/lib/ids/dashboard`, and a password or mark changed in one is not in the other.

## 8. Receiving the alerts

`ids-alerts` sends each alert of the live input, a summary of what is over a destination's limit, and each sign that the IDS is not working, to syslog servers and webhooks. The destinations are set on the dashboard's Settings page, in the card "Alerts sent out", or by hand in the machine file's `alerts` section and the secrets file ([policy-format.md](../engine/policy-format.md), section 5.1). The events are described in [alerts-format.md](../alerts/alerts-format.md), which is installed with these documents.

### 8.1. rsyslog over TLS

A destination left at its defaults sends RFC 5424 messages over TLS, each the event's JSON, with the message's length in front of it (octet counting). rsyslog's `imtcp` takes that as it is. These lines receive the events on port 6514 and read each one's JSON into rsyslog's fields:

```
module(load="imtcp")
module(load="mmjsonparse")

input(type="imtcp" port="6514"
      streamDriver.name="gtls" streamDriver.mode="1" streamDriver.authMode="anon"
      streamDriver.CAFile="/etc/rsyslog-ids/ca.pem"
      streamDriver.certFile="/etc/rsyslog-ids/cert.pem"
      streamDriver.keyFile="/etc/rsyslog-ids/key.pem"
      ruleset="ids")

ruleset(name="ids") {
    action(type="mmjsonparse" mode="find-json")
    # The event's fields are now $!type, $!id, $!summary and the others.
    action(type="omfile" file="/var/log/ids-alerts.log")
}
```

1. On Fedora the packages are `rsyslog`, `rsyslog-gnutls` and `rsyslog-mmjsonparse`. `mode="find-json"` needs rsyslog 8.2506.0 or later.
2. On the IDS's side, the destination is `{"name": "siem", "kind": "syslog", "address": "siem.example.org:6514", "ca_file": "/etc/ids/siem-ca.pem"}`, with the CA that signed rsyslog's certificate in `/etc/ids`, where `ids-alerts` may read it. Then `sudo runuser -u ids-alerts -- ids-alerts -test siem`.
3. rsyslog takes at most 8 KB in a message unless `global(maxMessageSize=...)` says more. That is the size limit of a destination over TCP or TLS, 8,192 bytes: an event over it is made smaller in steps, never cut. A destination with a larger `max_bytes` needs a larger `maxMessageSize`.
4. With `"format": "cef"`, the message is a CEF line for a SIEM that reads CEF, and `mmjsonparse` is not needed.
5. The same input and `mmjsonparse` lines, on other ports and with a file that keeps what rsyslog read, were tested with rsyslog 8.2604.0 in a Fedora container: every alert of the lab, over TLS, plain TCP and UDP, each once, every JSON message read whole. That configuration is `lab/rsyslog-ids.conf` in the repository; `lab/lab.sh rsyslog` runs it.

### 8.2. UDP

UDP is the last choice: a message lost on the way is not seen by anyone, neither `ids-alerts` nor the receiver. A destination over UDP sends at most 1,452 bytes in a message, so that a message is one datagram on an Ethernet network over IPv4 or IPv6 (RFC 5426, section 3.2); a larger one is split into fragments, and lost when one of them is lost or a firewall drops them. An event over 1,452 bytes is made smaller; some of its rules may be left out, never the main one. A busy receiver needs a larger receive buffer (rsyslog's `rcvbufSize`). TLS is the choice for a SIEM on another machine.

### 8.3. A SIEM's file agent instead

A SIEM's own file agent can read the record files instead of `ids-alerts`, or beside it. It then gets every record, not only the alerts, and no health event, summary or limit.

1. The files are `/var/lib/ids/records/records.jsonl`, the one being written, and `records-TIME.jsonl`, the full ones, renamed at rotation. An agent that follows a file by its identity, not its name, reads a renamed file to its end. Each line is one JSON object ([records-format.md](../records/records-format.md)).
2. An alert is a line with `"type": "request"` and `"alert": true`. The live input's runs have a `start` line with `"input": {"kind": "live", ...}`; the dashboard's "Analyse files" writes its runs to the same folder, and their `start` lines have no `kind` `live`.
3. The records hold personal data, such as clients' addresses, with secrets masked; what the agent copies follows the SIEM's own rules for keeping it.
4. The folder is `ids-live`'s, of the group `ids`, which may also write the records and read `/etc/ids`. An agent that runs as root reads it as it is. One that runs as its own user is given reading alone, for the files there and the ones to come (`setfacl` is in the package `acl`):

   ```bash
   sudo setfacl -m u:AGENT:rx -m d:u:AGENT:r /var/lib/ids/records
   sudo setfacl -m u:AGENT:r /var/lib/ids/records/*.jsonl
   ```

   Checked on 9 December 2026 in the Fedora container: the agent reads the current file and the ones `ids-live` makes after, also after a boot's `systemd-tmpfiles` and an update; it can't write, make or delete a file, or read `/etc/ids`.

## 9. An AI assistant

`ids-mcp` is placed with the other programs but runs as no service: an AI client, such as Claude Code, starts it as the person who uses the client, with an access token that person made on the dashboard's Account page. It reads and proposes through the dashboard's API, so it needs no user, group or folder of the IDS, and the same file works on another machine that reaches the dashboard. The guide, installed with these documents as `mcp-server.md`, says how to set it up, what the assistant sees, and its limits ([mcp-server.md](../mcp/mcp-server.md)). An update replaces it with the dashboard, and the two must be the same version.
