# Installing the IDS

Written: 7 December 2026, when the IDS was first installed this way, on the first development machine. This is the contract of an installed IDS: what the installer places, where, under which users and permissions, and how to update, remove and import. The decisions behind it are Z1–Z11 of [development-plan-install.md](development-plan-install.md) (main plan, section 11.47).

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
3. places the programs, the rule sets, CRS's tests, the units and these documents, and lists every file it placed in `/usr/local/share/ids/manifest`;
4. writes a starter configuration when `/etc/ids/configs` has none: the policy `ids.json` (CRS 4.30.0 at level 1, the four rules of file 901 the engine can't run left out, no application) and its machine file `ids.machine.json`; `/etc/ids/dashboard.json`; and `/etc/caddy/Caddyfile` when there is none;
5. checks that the configuration loads as `ids-live` reads it (`ids-config check`);
6. makes the dashboard's first user, `admin`, and prints its password once;
7. turns on and starts `ids-live`, `ids-dashboard` and Caddy, and says what runs, the dashboard's address and its certificate's fingerprint.

`--no-start` places everything and starts nothing. `--root DIR` places the files under DIR only, without users, owners or services, to see where everything goes.

## 2. Where everything is

| What | Where |
| --- | --- |
| Programs: ids-live, ids-dashboard, ids-config, ids-offline, caddy | /usr/local/bin |
| Rule sets, one folder per version | /usr/local/share/ids/rule-sets/coreruleset-VERSION |
| CRS's tests as requests, for the Sandbox | /usr/local/share/ids/crs-tests |
| The installer, the version, the manifest | /usr/local/share/ids |
| Units | /usr/local/lib/systemd/system |
| Users and folders (sysusers.d, tmpfiles.d) | /usr/local/lib/sysusers.d, /usr/local/lib/tmpfiles.d |
| These documents and the licenses | /usr/local/share/doc/ids |
| The policy and its machine file | /etc/ids/configs |
| Profiles, own rules | /etc/ids/profiles, /etc/ids/own-rules |
| The dashboard's settings | /etc/ids/dashboard.json |
| Records | /var/lib/ids/records |
| The dashboard's state: users, certificate, marks, change log, versions | /var/lib/ids/dashboard |
| ids-live's socket | /run/ids-live/copies.sock |
| Caddy's settings and data | /etc/caddy/Caddyfile, /var/lib/caddy |
| Program output | the journal: `journalctl -u ids-live` |

`/etc/ids` has the repository's layout, `configs/` beside `profiles/` and `own-rules/`, so a policy's paths (`../profiles/shop.json`) work in both.

## 3. Users and permissions

| User | Primary group | Other groups | Runs |
| --- | --- | --- | --- |
| ids-live | ids-copy | ids | ids-live.service |
| ids-dashboard | ids | none | ids-dashboard.service |
| caddy | caddy | ids-copy | caddy.service |

| Path | Owner : group | Permission |
| --- | --- | --- |
| /etc/ids and its folders | ids-dashboard : ids | 2750 |
| Files in /etc/ids | ids-dashboard : ids | 0640; dashboard.json 0600 |
| /var/lib/ids/records | ids-live : ids | 2770, files 0660 |
| /var/lib/ids/dashboard | ids-dashboard : ids | 0700 |
| /run/ids-live | ids-live : ids-copy | 0750; the socket 0660 |
| /run/caddy (Caddy's admin socket) | caddy : caddy | 0750 |

So: `ids-live` reads the settings and writes the records, and has no network but Unix sockets; the dashboard writes the settings, its state and the records (when an admin deletes records or Analyse files writes a run); only Caddy's group may send copies to `ids-live`; Caddy's admin endpoint is a Unix socket only Caddy's user and root may use. Root edits `/etc/ids` by hand as well; a file made there gets the group `ids` from the folder.

## 4. Running

| To | Command |
| --- | --- |
| See what runs | `systemctl status ids-live ids-dashboard caddy` |
| Stop or start the IDS's live input | `systemctl stop ids-live`, `systemctl start ids-live` |
| Read a program's output | `journalctl -u ids-dashboard -n 50` |
| Check the configuration | `ids-config check /etc/ids/configs/ids.machine.json` |
| Give a site ids_copy | edit /etc/caddy/Caddyfile, then `systemctl reload caddy` |
| A new admin password | `sudo runuser -u ids-dashboard -- ids-dashboard -config /etc/ids/dashboard.json -reset-password admin` |
| The version | `ids-config version` |

A change of the policy, a profile or the own rules, made in the dashboard or by hand, is taken by `ids-live` within a few seconds, without a restart. A new socket, records folder or `live` section needs `systemctl restart ids-live`; a new dashboard address or certificate, `systemctl restart ids-dashboard`.

Caddy's journal says that its admin endpoint is "on open interface; host checking disabled". Caddy says so for every Unix socket; the socket's folder, `/run/caddy` (0750, `caddy:caddy`), is what keeps other users out.

## 5. Update

Run the new archive's `install.sh` the same way. It replaces the programs, CRS's tests, the units and the documents, adds a rule set of a new version beside the ones there, and restarts only the services whose program or unit changed. It never changes `/etc/ids`, `/var/lib/ids` or `/etc/caddy`. When the machine then has a newer rule set than the policy uses, it says so; `ids-config upgrade -to VERSION /etc/ids/configs/ids.machine.json` says what the new version would change, and the dashboard's Settings page moves the policy to it.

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
6. The old files are not touched.
7. A dashboard that ran from the old setup, started by hand, must not be started again: the service has its port, its state is now the copy in `/var/lib/ids/dashboard`, and a password or mark changed in one is not in the other.
