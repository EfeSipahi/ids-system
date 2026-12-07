# Development plan: installing the IDS

Written: 7 December 2026, at the user's request of the same day: "okay what this configuration format added we need to make a fix establishment for the ids i think as next step how other wafs established". This is the first part of the user's idea I3 (main plan, section 6.15): an installer for the one-time work that needs administrator rights. The second part of I3, setup pages in the dashboard that change Caddy through its admin API, is a later step of its own.

The questions were asked in the conversation as questions 1–11. The user chose D for question 1 ("d for now") and took every other recommendation ("i accept all your recomendations make a compherensive develeopment plan"). Here they are Z1–Z11, as the other letters are taken.

## 1. What was checked first (7 December 2026)

1. How other WAFs and IDSs are installed. Suricata, ModSecurity with CRS as Debian packages it, Coraza's SPOA agent for HAProxy, BunkerWeb, SafeLine, CrowdSec and Caddy were read:

| Product | Delivered as | Settings in | Rules in | Runs as |
| --- | --- | --- | --- | --- |
| Suricata (an IDS) | Distro packages or the project's PPA | /etc/suricata | /var/lib/suricata/rules, written by suricata-update | One systemd service |
| ModSecurity + CRS (Debian) | Distro packages | /etc/modsecurity | /usr/share/modsecurity-crs, read-only | A module inside Apache or Nginx |
| Coraza SPOA | The program plus a unit file from the project | /etc/coraza-spoa | /etc/coraza-spoa, CRS unpacked by hand | Its own service beside HAProxy |
| BunkerWeb | deb/rpm packages, or an install script | /etc/bunkerweb | Shipped in the package | Four systemd units |
| SafeLine | A Docker Compose file in /data/safeline | Its web console | In the images | Containers |
| CrowdSec | Packages from its own repository | /etc/crowdsec | Downloaded from its hub with cscli | Detecting agent and blocker as separate services |

2. What they share:
   1. Fixed places: programs in /usr/bin, shipped rules read-only in /usr/share (or /var/lib when a tool writes them), settings in /etc, data in /var/lib, output in the journal or /var/log.
   2. Each program is a systemd service under a system user of its own.
   3. The settings are checked before a start (`suricata -T`, `nginx -t`).
   4. Shipped rules and one's own are kept apart, so an update never overwrites one's own work (Suricata's local.rules; Debian's CRS read-only with its editable setup in /etc/modsecurity/crs).
   5. Updating the rules is a step of its own: suricata-update, `cscli hub upgrade`, a new package.
   6. The first admin is printed once by a command (SafeLine's `resetadmin`) or made in a wizard on the first visit (BunkerWeb).
3. Caddy. Its packages bring a `caddy` user whose home is /var/lib/caddy, where Caddy keeps its certificates, and a unit, `caddy.service`, that runs `caddy run --environ --config /etc/caddy/Caddyfile` with `CAP_NET_BIND_SERVICE`, `ProtectSystem=full` and `PrivateTmp`. A Caddy with a plugin is a custom build; the usual way replaces the packaged program, and then the package's updates no longer reach it. With SELinux, a custom build must be labelled before systemd runs it.
4. What the IDS has now:
   1. The programs are built by hand; `ids-live` runs from `scripts/ids-live-ctl`, whose own comment says a systemd unit is the better home on a server; the user's dashboard runs from `~/.local/bin` under the user's account.
   2. The policy, profiles, own rules, records, CRS and the dashboard's state are in the repository folder; each program's default `-config` is a path in the repository.
   3. Caddy with `ids_copy` exists only in the lab (/tmp/ids-lab); no Caddy is installed on this machine.
   4. No system user, unit file or fixed socket folder.
5. This machine: systemd runs (`systemctl is-system-running` says "running"); `systemd-sysusers`, `systemd-tmpfiles`, `systemd-analyze`, `runuser` and `setpriv` are there; SELinux is disabled; `shellcheck` and `podman` are not installed; Docker is installed, but the user's account gets "permission denied" on its socket.
6. What the code does that matters here (section 4 has the choices that follow from it):
   1. Records: the folder is made 0700 and every file 0600 (`internal/record`), so another user can't read them. Records format, section 1: "because records hold personal data such as IP addresses".
   2. The dashboard writes the records folder in two cases: deleting a run or older records (W19, `record.Rewrite`) and Analyse files writing its run into the records (`record.Open`). Both take the records lock, so both wait until `ids-live` is stopped.
   3. The dashboard writes the IDS's files by a new file beside each and a rename, keeping the old file's permission (0644 for a file it makes), and a hidden lock file beside the configuration; so it needs write permission on those folders.
   4. `ids-live` makes its socket 0660, so the socket's group decides who may send copies.
   5. The fingerprint covers the policy's bytes, the rule files' names and text, the own rules, the level, and each application's name and profile. A policy keeps its fingerprint when it moves, if its text does not change.
   6. The dashboard's versions (`versions/*/meta.json`) name each file by the path it was written at, today absolute paths in the repository.
   7. `version.Version` is a constant, `0.1.0-dev`; the Git revision comes from the build.

## 2. Decisions

Approved by the user on 7 December 2026.

1. Z1: an install script with a release archive now; rpm and deb packages later, made from the same layout and units.
2. Z2: the standard places (table below); the policy, profiles, own rules and the machine file in /etc/ids, which the dashboard may write, and no other place under /etc.

| What | Where |
| --- | --- |
| Programs (ids-live, ids-dashboard, ids-config, ids-offline) | /usr/local/bin |
| CRS, read-only, one folder per version | /usr/local/share/ids/rule-sets/coreruleset-4.30.0 |
| The policy, the machine file, profiles, own rules, dashboard.json | /etc/ids |
| Records | /var/lib/ids/records |
| The dashboard's state (users, certificate, marks, change log, versions for undo) | /var/lib/ids/dashboard |
| The socket | /run/ids-live/copies.sock |
| Program output | The system journal |

3. Z3: one system user per program, `ids-live` and `ids-dashboard`, sharing a group `ids`; Caddy's user in a group `ids-copy`, the only one that may connect to the socket.
4. Z4: two systemd units, with a restart after a failure (limited), systemd's protections, and the socket folder made by systemd. No check before each start: `ids-live` runs the same check when it starts and writes why it stopped to the journal; the installer runs `ids-config check` once, before it turns the services on.
5. Z5: when the machine has no Caddy, the installer installs our build (with `ids_copy`) as the machine's Caddy, with a `caddy` user, a unit and an example Caddyfile; when a packaged Caddy is there, it stops and says how to go on.
6. Z6: the installer makes the first admin with `ids-dashboard -add-user admin` and prints the password once.
7. Z7: running the installer again replaces only the programs, our Caddy build and the units, and restarts the services; it never changes /etc/ids or /var/lib/ids. A new CRS version goes beside the old one, and the policy moves to it only through the upgrade report. Uninstalling keeps the settings and data unless `--purge` is given.
8. Z8: tested in three steps: into a scratch folder given as the root; a full run with systemd in throwaway containers; the real install on this machine only after the user approves it.
9. Z9: once the install works, one import step copies the user's lab-site policy, profiles, own rules, records and dashboard state into the installed layout; the old copies stay until the user says otherwise; the repository stays for development.
10. Z10: the programs keep their names; no single `ids` program.
11. Z11: the installed dashboard listens on 127.0.0.1:8443, only this machine; another address only when given to the installer (`--listen`).

Correction to Z3's reason. In the conversation, Z3's reason was that a break-in into the dashboard could not change the records. That is not so: the dashboard already writes the records folder in two cases (section 1, item 6.2), so it needs write permission there. The reasons that hold:
1. `ids-live` reads every request of the sites, so it has the largest attack surface. As a user of its own, a break-in there can't reach the dashboard's users, sessions and certificate key, and can't change the settings in /etc/ids.
2. The dashboard can't send made-up copies to `ids-live`: only Caddy's group may connect to the socket.

## 3. The installed system

### 3.1. Files and permissions

| Path | Owner : group | Permission | Who writes it |
| --- | --- | --- | --- |
| /usr/local/bin/ids-live, ids-dashboard, ids-config, ids-offline | root : root | 0755 | The installer |
| /usr/local/bin/caddy (Z5) | root : root | 0755 | The installer |
| /usr/local/share/ids/rule-sets/coreruleset-VERSION/ | root : root | 0755, files 0644 | The installer |
| /usr/local/share/ids/crs-tests/ | root : root | 0755, files 0644 | The installer |
| /usr/local/share/ids/manifest | root : root | 0644 | The installer: every file it placed |
| /etc/ids/ | ids-dashboard : ids | 2750 | The dashboard; root by hand |
| /etc/ids/configs/NAME.json, NAME.machine.json | ids-dashboard : ids | 0640 | The dashboard; root by hand |
| /etc/ids/configs/, /etc/ids/profiles/, /etc/ids/own-rules/ | ids-dashboard : ids | 2750 | The dashboard; root by hand |
| /etc/ids/dashboard.json | ids-dashboard : ids | 0600 | The dashboard's settings page; root by hand |
| /var/lib/ids/ | root : root | 0755 | Nobody |
| /var/lib/ids/records/ | ids-live : ids | 2770, files 0660 | `ids-live`; the dashboard for W19 and Analyse files |
| /var/lib/ids/dashboard/ | ids-dashboard : ids | 0700 | The dashboard |
| /run/ids-live/ | ids-live : ids-copy | 0750 | systemd, at each start |
| /run/ids-live/copies.sock | ids-live : ids-copy | 0660 | `ids-live` |
| /etc/caddy/Caddyfile (Z5) | root : caddy | 0640 | Root by hand |
| /var/lib/caddy/ (Z5) | caddy : caddy | 0750 | Caddy |
| /run/caddy/admin.sock (Z5, choice 8) | caddy : caddy | folder 0750 | Caddy |

The `2` in 2750 and 2770 is the setgid bit: a file made in the folder gets the folder's group, so a file the dashboard or root writes in /etc/ids is readable by `ids-live`, and a records file either program writes is readable by both.

/etc/ids mirrors the repository: `configs/` beside `profiles/` and `own-rules/`. A policy's paths (`../profiles/lab-site.json`, `../own-rules/lab-site.conf`) then stay as they are, so a policy moves without a change and keeps its fingerprint (section 1, item 6.5).

### 3.2. Users and groups

| User | Primary group | Other groups | Home |
| --- | --- | --- | --- |
| ids-live | ids-copy | ids | none |
| ids-dashboard | ids | none | none |
| caddy (Z5) | caddy | ids-copy | /var/lib/caddy |

`ids-live`'s primary group is `ids-copy`, so the socket it makes has that group and Caddy may connect; its records get the group `ids` from the setgid folder. No code change is needed for the socket. The users and folders are made from a `sysusers.d` and a `tmpfiles.d` file, which packages would ship as they are (Z1).

### 3.3. What each program may reach

| Program | Reads | Writes | Network |
| --- | --- | --- | --- |
| ids-live | /etc/ids, the rule sets | /var/lib/ids/records, /run/ids-live | Unix sockets only |
| ids-dashboard | /etc/ids, the rule sets, the CRS tests, the records | /etc/ids, /var/lib/ids/dashboard, /var/lib/ids/records | TCP on its address, Unix sockets |
| caddy | /etc/caddy | /var/lib/caddy | TCP, Unix sockets (the copier) |

### 3.4. The units

`ids-live.service` and `ids-dashboard.service`, each with:

1. `User=` and `Group=` as in section 3.2; `-config` given in `ExecStart` (`/etc/ids/configs/ids.machine.json`, `/etc/ids/dashboard.json`).
2. `Restart=on-failure`, with a limit on starts in a period, so a broken configuration stops the service instead of restarting it forever.
3. Protections: `NoNewPrivileges`, `ProtectSystem=strict` with `ReadWritePaths` for the folders of section 3.3, `ProtectHome`, `PrivateTmp`, `PrivateDevices`, `ProtectKernelTunables`, `ProtectKernelModules`, `ProtectControlGroups`, `RestrictNamespaces`, `LockPersonality`, `RestrictAddressFamilies` (only `AF_UNIX` for `ids-live`), no capabilities, `UMask=0027`. `systemd-analyze security` measures each unit; the plan's notes keep its score.
4. `ids-live.service`: `RuntimeDirectory=ids-live` with `RuntimeDirectoryMode=0750`; `TimeoutStopSec=20s`, as it gives queued copies 10 seconds when it stops.
5. No reload command: `ids-live` takes a changed policy itself (`-watch`). A change of the dashboard's own settings that needs a restart is done with `systemctl restart ids-dashboard`.

Our Caddy's unit is Caddy's own `caddy.service`, with `/usr/local/bin/caddy`, `SupplementaryGroups=ids-copy`, and its admin endpoint on a Unix socket in `RuntimeDirectory=caddy` (choice 8). Caddy does not wait for `ids-live`: the copier connects again when `ids-live` comes back, and counts what it could not send (T-decisions, fail-open).

## 4. Choices made in this plan

The decisions settle what is built; these settle how. The user asked which of them mattered; four were put as questions (choices 4, 8, 15 and 18), and on 7 December 2026 the user approved all twenty as recommended ("okay i accept your recomendations"), with choice 8 changed from Caddy's default to a Unix socket, as recommended the second time. The user also let Claude install podman and the other things the work needs with sudo.

1. The codes are Z1–Z11 (the introduction).
2. /etc/ids mirrors the repository, `configs/`, `profiles/`, `own-rules/` (section 3.1), so a policy moves unchanged and keeps its fingerprint.
3. A new install's policy is `/etc/ids/configs/ids.json`: CRS 4.30.0 at level 1, with the four exceptions of file 901 that `configs/crs-first-engine.json` has, and no application. Its machine file, `ids.machine.json`, names `/usr/local/share/ids/rule-sets`, the records in `/var/lib/ids/records` and the socket `/run/ids-live/copies.sock` with 4 workers. The installer writes them only when /etc/ids has no configuration (Z7).
4. Records files follow their folder: in a folder another user may read or write (group permission set), files and the lock are made 0660; in a folder of 0700, 0600 as today. A run from the repository keeps 0700 and 0600; the installer makes /var/lib/ids/records 2770. This keeps W19 and Analyse files working in the installed dashboard. The other way would make the records read-only for the dashboard (2750, 0640) and leave both to the command line. Recommendation: files follow their folder, for the two dashboard features.
5. The users and groups of section 3.2: `ids-live` with the primary group `ids-copy`, so the socket needs no new setting.
6. The users and folders come from `sysusers.d` and `tmpfiles.d` files, applied with `systemd-sysusers` and `systemd-tmpfiles`; packages later ship the same files.
7. The protections of section 3.4, and each unit's `systemd-analyze security` score kept in the notes.
8. "No Caddy" means: no `caddy` command on the PATH, no `caddy.service`, and no `caddy` package (`rpm -q`, `dpkg -s`). A Caddy listed in the installer's manifest, whose `caddy list-modules` has `ids_copy`, is ours and is updated like the other programs. The example Caddyfile is written only when /etc/caddy/Caddyfile does not exist. Caddy's admin endpoint is a Unix socket in /run/caddy, which only Caddy's user and root may use, set by `CADDY_ADMIN` in the unit so that a Caddyfile without an `admin` line keeps it (Caddy's default, localhost:2019, lets every program on the machine change Caddy, the dashboard's user too). The setup pages (I3's second part) decide how they reach it.
9. The release archive is made by `tools/release.sh VERSION` into `dist/` (ignored by Git), only from a clean tree, so no program's revision ends in `-modified`:
   1. The four programs built with `CGO_ENABLED=0` and `-trimpath`, so they run on any Linux distribution.
   2. Caddy v2.11.9 with `ids_copy`, built by xcaddy as the lab builds it.
   3. From CRS 4.30.0: `crs-setup.conf.example`, `rules/` and `LICENSE`; not its tests, documents and tools.
   4. The converted CRS tests (`testdata/requests/crs`, 4.3 MB) for the Sandbox.
   5. The units, the `sysusers.d` and `tmpfiles.d` files, the starter configurations, the example Caddyfile, `install.sh` and the installation document.
   6. The licenses of what it ships: CRS, Caddy, IBM Carbon and IBM Plex (in the dashboard).
   7. `SHA256SUMS`. The archive is `ids-VERSION-linux-amd64.tar.gz`.
   8. Nothing is published anywhere unless the user asks. Publishing needs a license for the IDS itself first (main plan, section 6.13, item 5).
10. `version.Version` becomes a variable, set by the release (`-ldflags -X`) and `0.1.0-dev` otherwise. The first archive is 0.1.0.
11. `install.sh` has three commands:
    1. `install.sh [--listen ADDR] [--root DIR]`: install, or update an install that is there.
    2. `install.sh uninstall [--purge]`.
    3. `install.sh import ...` (choice 15).

    It runs as root, except with `--root`, which places the files under DIR and makes no users, owners or services (Z8's first step).
12. An install, in order:
    1. Check root, Linux on amd64 and systemd. Find an install that is there (the manifest), and a Caddy that is not ours. With a foreign Caddy, stop before anything is changed, and say how to go on.
    2. Make the users, groups and folders.
    3. Place the files with their owners and permissions, and the manifest. With SELinux on, label them (`restorecon`).
    4. Write the starter configuration only if there is none (choice 3).
    5. Run `ids-config check` as `ids-live` (`runuser`), which also checks the permissions.
    6. Make the first admin only when there is no user yet (Z6), and print the password once.
    7. Turn on and start the services.
    8. Print the dashboard's address, its certificate's fingerprint (from the journal), the Caddyfile to edit and the commands that show the services' status.
13. An update is the same command. It replaces only what the manifest lists, adds a CRS version beside the old ones, reloads systemd, restarts the services, and says when the machine has a newer CRS version than the policy uses, with the `ids-config upgrade` command to compare them. It never writes /etc/ids, /var/lib/ids or /etc/caddy (Z7).
14. An uninstall stops and turns off the services and removes what the manifest lists. It keeps /etc/ids, /var/lib/ids, /etc/caddy, /var/lib/caddy and the users. `--purge` removes those too, after asking for "yes", because the records are the user's data.
15. `install.sh import --config FILE [--records DIR] [--dashboard-config FILE]` (Z9), run with the services stopped; FILE is the setup's machine file or its policy:
    1. Copy the policy and the profiles and own rules it names into /etc/ids with the same relative paths. Refuse a policy whose paths leave that layout.
    2. Write a new machine file with the installed paths, keeping the old one's records settings (`max_file_mb`, `keep_files`, `max_age_days`, `full_requests`, `secret_names`).
    3. Copy the records into /var/lib/ids/records and the dashboard's state into /var/lib/ids/dashboard, with the installed owners and permissions.
    4. Rewrite the file paths in the state's versions from the old places to the new ones, so that undo still works.
    5. Keep the old `dashboard.json`'s settings (address, certificate names, idle minutes, marks' age) and give it the installed paths, so the dashboard is reached as before. Say which address it keeps, since Z11's default is only for a new install.
    6. Refuse when /etc/ids already has a policy of that name, or the records or state folder is not empty: nothing is merged.
    7. Leave the old copies untouched, then start the services.
16. The programs keep their defaults, which are paths in the repository, for development; the units give `-config`, and the installation document gives the installed paths.
17. The messages that say `scripts/ids-live-ctl stop` (Records page, Analyse files) and the Engine page's start command name `systemctl stop ids-live` and `systemctl start ids-live` too.
18. The containers of Z8 run under podman, which runs systemd in a container without extra setup and without root. The user installs it (`sudo dnf install podman`). The other ways: Docker with sudo for every run, or the user's account in the `docker` group, which is the same as root. Recommendation: podman.
19. The source of what is installed lives in a new folder `install/`: `install.sh`, `systemd/`, `sysusers.d/`, `tmpfiles.d/`, the starter configurations and the example Caddyfile. `tools/release.sh` puts them in the archive.
20. A new document, `docs/install/install.md`, is the contract: the layout, users and permissions, units, the commands, update, uninstall and import. `docs/live/copy-format.md` section 6 and `docs/records/records-format.md` section 1 point to it.

## 5. Stages

1. The plan: this document, the main plan's section 11.47, `context.md`, the documents' index.
2. The code the layout needs (choices 4, 10, 17): records files follow their folder; the version as a variable; the messages and the Engine page name `systemctl`. Tests for each; `records-format.md`, section 1.
3. The installed files (choices 3, 5–8, 19): the units, the `sysusers.d` and `tmpfiles.d` files, the starter configurations, the example Caddyfile. Checks: `systemd-analyze verify` on the units, `systemd-tmpfiles --dry-run` where it has it, and the starter policy loads (`ids-config check`).
4. The release archive (choice 9): `tools/release.sh`. Checks: the archive's list of files; `SHA256SUMS`; each program's version and revision; the programs run in a container with nothing else installed.
5. The install script (choices 11–14): install, update, uninstall, `--purge`, `--root`, `--listen`, the Caddy checks, the first admin, the manifest. Checks: `bash -n`; an install with `--root` into a scratch folder, compared file by file with section 3.1.
6. The containers (Z8, step 2), Fedora and Debian, each with systemd:
   1. A new install: the services run, `ids-config check` passes, the printed password logs in.
   2. Requests through our Caddy to a test site give records, and the dashboard shows them.
   3. A change made in the dashboard (an exception) is taken by `ids-live`: a new run with the new fingerprint.
   4. The boundaries: `ids-dashboard` can't connect to the socket; `ids-live` can't write /etc/ids; Caddy can't read the records or /etc/ids.
   5. With `ids-live` stopped, the dashboard deletes records, and `ids-live` writes to the folder again after it starts.
   6. An update keeps the settings, the data and the fingerprint.
   7. An uninstall keeps the data; `--purge` removes it.
   8. With a packaged Caddy on the machine, the installer stops and changes nothing.
   9. Each unit's `systemd-analyze security` score.
7. The import (choice 15), in a container:
   1. With a copy of the repository's csic-shop configuration and a scratch dashboard state with a version to undo.
   2. Then with a copy of the user's lab-site setup, which stays on this machine. The fingerprint is the same before and after; the 1,300 lab requests give the same results as today (799 flagged) with the installed `ids-offline` and a scratch records folder; the dashboard shows the old records, marks and change log; undo of the newest version works.
8. The real install on this machine (Z8, step 3), only after the user approves it:
   1. The user stops the dashboard that runs today, which uses the same port.
   2. The user runs `sudo ./install.sh` and the import, which need sudo.
   3. A browser round on the installed dashboard, with `tools/spacing-check.js`.
   4. The notes on how to start and reach the dashboard are updated.
9. The close: `docs/install/install.md`, `copy-format.md` section 6, `records-format.md`, `context.md`, the main plan's section 11.48, `docs/project-history.md`, the documents' index; the full checks.

How the stages follow each other, and whether the user gets a notification after each, is for the user to say when work starts. Nothing is committed unless the user asks (context.md, section 4).

## 6. Checks

1. `gofmt -l .`, `go vet ./...`, `go test ./...`; `go test -race` for the packages changed, run alone.
2. Nothing changes for the repository's own runs: the records of `ids-offline` and `ids-live` from the repository keep 0700 and 0600, and the standard runs (the CRS tests, the 1,000 CSIC requests, the lab's requests) give the same results and fingerprints.
3. Every file of section 3.1 has its owner and permission after an install, checked in the container by a list compared with the table.
4. Each boundary of section 3.3 is tried and refused (stage 6, item 4).
5. An update and an import keep the fingerprint.
6. Tests never write the user's `records/`, `configs/lab-site.json` or dashboard state; the import is tried on copies.
7. Nothing is installed on this machine before stage 8 and the user's approval.

## 7. Progress

| Stage | Status |
| --- | --- |
| Decisions Z1–Z11 | Approved by the user on 7 December 2026 |
| Choices 1–20 | Approved by the user on 7 December 2026, all as recommended (choice 8 as changed) |
| 1. The plan | Written 7 December 2026 |
| 2. The code the layout needs | Done 7 December 2026, not committed |
| 3. The installed files | Done 7 December 2026, not committed |
| 4. The release archive | Done 7 December 2026, not committed |
| 5. The install script | Done 7 December 2026, not committed |
| 6. The containers | Done 7 December 2026, not committed |
| 7. The import | Done 7 December 2026, not committed |
| 8. The real install | Done 7 December 2026, on this machine, approved by the user |
| 9. The close | Done 7 December 2026, committed and pushed as the user asked (`031baa4`); the release of that commit checked and installed (note 10) |

## 8. Notes from the work

1. Stage 1, 7 December 2026. The plan, the main plan's section 11.47, `context.md` and the index. The choices approved the same day. podman 5.8.9 installed (`sudo dnf install podman`); it runs rootless on cgroup v2 here, and warns that "/" is not a shared mount (WSL), which stage 6 watches.
2. Stage 2, 7 December 2026.
   1. Records files follow their folder (choice 4), in `internal/record/mode.go`: a file gets 0600 plus the read and write bits the folder gives its group, set after the file is made, so the umask can't take them. It covers `records.jsonl` (and so the rotated files, which are renamed), `hash.key`, `records.lock` and the files `Rewrite` writes. `Rewrite` used to give the new file the old file's mode; it now uses the folder's, as in an installed IDS the dashboard rewrites what `ids-live` wrote and `ids-live` must still append to it. `TestFilesFollowTheirFolder`: under a umask of 077, a folder of 0700 gives 0600, 2770 gives 0660, 0750 gives 0640, after a run, a rotation and a rewrite. `records-format.md`, section 1, says so.
   2. `version.Version` is a variable (choice 10), with `version.String()`, the version and the revision. Added in the work, as choice 9's check and the installer need it: `-version` for `ids-live`, `ids-offline` and `ids-dashboard`, and `ids-config version`. A build in this working tree prints `0.1.0-dev (revision 6d23d7b…-modified)`.
   3. The two messages of the Records page and Analyse files, and three texts of the dashboard's pages (deleting records, the live settings, the Engine page and its "not running" banner), name `systemctl … ids-live` beside `scripts/ids-live-ctl` (choice 17). The browser round of stage 8 looks at them.
   4. Checks: `gofmt -l .` and `go vet ./...` find nothing; `go test ./...` passes; `go test -race ./internal/record/` passes.
3. Stage 3, 7 December 2026. In `install/`: `sysusers.d/ids.conf` and `ids-caddy.conf`, `tmpfiles.d/ids.conf` and `ids-caddy.conf`, `systemd/ids-live.service`, `ids-dashboard.service` and `caddy.service`, `etc/ids/configs/ids.json` and `ids.machine.json`, `etc/ids/dashboard.json`, `etc/caddy/Caddyfile`.
   1. Choices made in the work. The units, `sysusers.d` and `tmpfiles.d` files go to `/usr/local/lib/systemd/system`, `/usr/local/lib/sysusers.d` and `/usr/local/lib/tmpfiles.d`, which systemd reads, as the programs go to /usr/local/bin; /etc/systemd/system stays for the administrator's own changes. `ids-live` also gets `PrivateNetwork=yes`: a socket with a path works across network namespaces, so it needs no network at all. A system call a unit does not allow fails with `EPERM` instead of killing the program. The dashboard's `test_configs` names the machine file, since a policy alone looks for its rule sets beside /etc/ids. The /var/lib/ids/dashboard folder has the group `ids`, as no group `ids-dashboard` exists (section 3.1 corrected). Caddy's reload names the admin socket, and the example Caddyfile has the `admin` line as well as the unit's `CADDY_ADMIN`.
   2. Checks. `systemd-sysusers` into a scratch root makes the users and groups of section 3.2. `systemd-tmpfiles` into the scratch root makes the folders with the permissions of section 3.1; their owners show as this machine's names for the scratch IDs, so owners are checked in the containers. `systemd-analyze security --offline=yes`: `ids-live` 0.7 "SAFE", `ids-dashboard` 1.4 "OK", `caddy` 8.8 "EXPOSED", which is Caddy's own unit, kept as Caddy has it apart from the three changes. `systemd-analyze verify` finds only that the programs are not installed here. Two tests: the starter policy loads with 456 rules at level 1 and 4 left out (`TestInstalledStarterConfiguration`), and the installed `dashboard.json` reads (`TestInstalledSettingsRead`).
4. Stage 4, 7 December 2026. `tools/release.sh [-commit REV | -working-tree] VERSION`.
   1. Choices made in the work. A release is built in a Git worktree of the commit (a clone since note 10), so nothing uncommitted or untracked goes in and no revision says `-modified`; `-working-tree` builds the folder as it is, for tests only, as the work of this plan is not committed yet. The archive's files get the commit's time, one owner and a sorted order, so the same commit gives the same archive. It ships the format documents (`policy-format.md`, `profile-format.md`, `copy-format.md`, `records-format.md`) beside a new `install.md`, and the licenses of Go, CRS, Caddy, IBM Carbon, IBM Plex and libinjection-go; the many libraries inside Caddy have their own licenses, which a publication would list (it waits for the IDS's license anyway).
   2. Checks, on an archive of the working tree: 2 minutes 46 seconds, 30 MB. `sha256sum -c SHA256SUMS` passes; the five programs are static (`file`), each says `0.1.0 (revision 6d23d7b…-modified)`, Caddy is v2.11.9 and `list-modules` has `http.handlers.ids_copy`; the rule set has `crs-setup.conf.example`, `rules/` and `LICENSE`; CRS's tests are there (290 files). A release from a commit is checked once the work is committed.
5. Stage 5, 7 December 2026. `install/install.sh`, and `ids-config import`.
   1. Choices made in the work. The import is a command of `ids-config` (`cmd/ids-config/import.go`), as it reads and rewrites JSON (the machine file, `dashboard.json`, the versions' `meta.json`); `install.sh import` stops the services, runs it, gives the files their owners and permissions, checks the configuration as `ids-live` and starts them again. It takes `--config FILE`, the machine file or the policy, in place of `--policy` (choice 15). The units name one machine file, `/etc/ids/configs/ids.machine.json`, so an import writes that file anew and points it at the imported policy, which keeps its own name. A new install already has its first records and first admin, so "refuse when the folder is not empty" would refuse every import: what a new install made is moved aside as `FOLDER.before-import-TIME` instead, so nothing is merged and nothing is lost; a policy, profile or own-rules file of the same name in /etc/ids still refuses the import before anything changes. An update restarts only the services whose program or unit changed, as restarting Caddy interrupts the sites. `--no-caddy` installs without Caddy, the way on for a machine with a packaged Caddy, and is refused on an update of a machine whose Caddy the installer placed. A new admin password is `runuser -u ids-dashboard -- ids-dashboard -reset-password admin`, printed with the first one.
   2. Checks. `bash -n`; `--root` into a scratch folder: every folder and file has the permission of section 3.1 (setgid on /etc/ids and its folders and on the records), 367 files in the manifest; a second run is an update that keeps the starter files and the manifest; `--listen` is written into the new `dashboard.json`, and a bad one refused; a `/usr/bin/caddy` the installer did not place stops it with nothing placed, and `--no-caddy` then installs without Caddy. `TestImport`: the policy, profile and own rules copied unchanged and the fingerprint kept; the machine file with the installed places and the old records settings; the records and the state in place and the new install's moved aside; the undo history's paths moved, with the old machine file and a path outside the layout left; `dashboard.json` keeps its address and certificate names; a second import is refused. `TestImportRefuses`: an absolute path, a path outside, and format 0 are refused, and nothing changes.
6. Stage 6, 7 December 2026. Podman containers of Fedora 44 and Debian 13 ("trixie") with systemd, built with `curl`, `jq` and `procps` for the checks, and the archive of stage 4.
   1. A new install on each: the users, groups and folders made, the starter configuration written, the first admin printed, `ids-live`, `ids-dashboard` and Caddy running, the certificate's fingerprint shown. In the container, systemd's `systemd-oomd` and `systemd-resolved` fail to start, which has nothing to do with the IDS.
   2. A script of 35 checks passes on both: the owners and permissions of section 3.1, also of the socket (0660, `ids-live:ids-copy`) and of Caddy's admin socket folder; a login with the printed password; Caddy reloaded through its admin socket with a site that has `ids_copy`; three requests through it give three records and the dashboard shows two alerts; an exception added and applied in the dashboard is written to the policy, which stays 0640 `ids-dashboard:ids`, and `ids-live` starts a new run with the new fingerprint (`28ad5177…` to `97b9035c…`); the boundaries of section 3.3 (the dashboard can't connect to `ids-live`'s socket, Caddy can; `ids-live` reads /etc/ids and can't write it; Caddy can't read the records or list /etc/ids; the dashboard can't reach Caddy's admin socket; nothing answers on localhost:2019; `ids-live` has no network); deleting records in the dashboard is refused (409) while `ids-live` writes, works when it is stopped, leaves the rewritten file 0660 `ids-dashboard:ids`, and `ids-live` writes to it again after it starts. `systemd-analyze security` gives the scores of note 3 on both.
   3. On Fedora: an update with the same archive restarts nothing; one whose dashboard unit changed restarts only `ids-dashboard`; the settings, the users and the fingerprint stay. An uninstall removes the programs, units and `/usr/local/share/ids`, stops the services, and keeps /etc/ids, /var/lib/ids, /etc/caddy and the users; installing again keeps the dashboard's change and the fingerprint, and writes no starter file and no admin. `--purge --yes` removes the settings, records, state, users and groups, on Fedora and on Debian.
   4. With Fedora's own Caddy package (2.10.2) installed, the installer stops, names it and places nothing; `--no-caddy` then installs and runs the IDS and leaves the package as it was (`rpm -V caddy`). The message named the same Caddy twice through Fedora's merged folders (/usr/sbin is /usr/bin); each file is now named once.
7. Stage 7, 7 December 2026. The import, in new Fedora containers with the IDS installed.
   1. A setup made for it in a scratch folder: a copy of `configs/csic-shop.json` and its profile, records of `ids-offline` (4 of the path-traversal examples), a dashboard with an admin, and one change applied in that dashboard (942100 off for csic-shop), which made a version naming the profile by its absolute path. The import copied the policy and profile, kept the fingerprint (`67bd4ba8…`), moved the new install's records, state, machine file and `dashboard.json` aside, and moved the version's path to /etc/ids. Then: the owners and permissions of section 3.1; the dashboard came up with the setup's own certificate and address; the old admin's password logs in; 4 alerts in the records, 4 in the dashboard; undoing the version through the dashboard wrote the profile back as it was (0640 `ids-dashboard:ids`), and `ids-live` started a new run.
   2. A copy of the user's lab-site setup, at the same paths in the container, so that the versions' paths could be checked: the policy, profile and own rules, the records (2 MB), the dashboard's state (5 versions, 800 marks) and `dashboard.json`. The fingerprint is kept, `8db512fb…`, as in note 10 of the configuration-format plan. The installed `ids-offline` gives the 1,300 lab requests the same summary as the repository's run, line for line (799 flagged, 6 with a profile finding). With a user added to the copy for the check: 807 alerts in the records and 807 in the dashboard; the marks are there; the 6 file paths of the 5 versions name /etc/ids; undoing the newest version (an own-rules change) wrote the own-rules file back as it was before it, and `ids-live` started a new run. The containers, with the copy, were removed afterwards.
   3. The summary printed `https://0.0.0.0:8443` for a dashboard that listens on every address; it now says "THIS-MACHINE" and that it listens on every address.
8. Stage 8, 7 December 2026, on this machine, as the user approved ("go ahead with stage 8 and commit/push"). The dashboard the user ran by hand was not running, and nothing listened on its port.
   1. `sudo ./install.sh` from the archive of stage 4: the users and groups, the folders, the starter configuration and the first admin made; `ids-live`, `ids-dashboard` and Caddy running.
   2. `sudo ./install.sh import --config configs/lab-site.machine.json --dashboard-config ~/.config/ids-dashboard/dashboard.json`: the policy, profile and own rules copied, and the fingerprint kept (`8db512fb…`); the records (3 files) and the dashboard's state (27 files) copied, and what the new install had made moved aside; the 6 file paths of the versions moved to /etc/ids; the dashboard kept its address and its certificate, whose fingerprint is the one it had. `ids-live` started a new run in the imported records. The owners and permissions are those of section 3.1. The repository's files and `~/.config/ids-dashboard` were not changed.
   3. Found on the way: Caddy warned that the starter Caddyfile was not formatted (`caddy fmt` wants no blank line between its comments and the global block). The starter file is corrected, and the installed one, still the starter, was replaced and Caddy reloaded without the warning. Caddy also warns that its admin endpoint is "on open interface; host checking disabled" for any Unix socket; the socket's folder, 0750 `caddy:caddy`, is what keeps others out.
   4. The browser round. Adding a user for the check to the installed dashboard's state was refused by Claude Code's permission check, as that state holds the user's own accounts. The round ran instead with the installed programs (`/usr/local/bin/ids-live` and `ids-dashboard`) on a scratch copy of the lab-site setup with a user of its own; the copy was deleted afterwards. The three texts that name `systemctl` while `ids-live` runs (deleting records, the live settings, the Engine page) read as written, and the installed service serves the same `app.js`; the fourth, the "not running" banner, shows only after `ids-live` has been stopped for minutes, which was not done on this machine. No script error. `tools/spacing-check.js`: 26 pages in 3 views, 1 finding: on the Engine page the banner "Running, but no copier is connected." touches the list under it (0 px). That banner and its place are older than this plan; a banner inside a card has no value in the Spacing section yet, so it waits for the user's decision.
   5. The notes on how to reach and start the dashboard (outside the repository) now say that it runs as the `ids-dashboard` service, with its settings in /etc/ids/dashboard.json.
9. Stage 9, 7 December 2026. `install.md` (the Caddy warnings, the old way of starting a dashboard by hand, which must not run beside the service), `copy-format.md` section 6 (an install does what it describes), `context.md`, the main plan's section 11.48, `project-history.md` and the documents' index. Checks: `gofmt -l .` and `go vet ./...` find nothing; `go test ./...` passes; `go test -race` passes for `internal/record`, `cmd/ids-config` and `internal/dashboard`, run alone.
10. The release of the commit, 7 December 2026, after `031baa4` was pushed.
   1. Built from the commit, its programs said `0.1.0` with no revision: Go records no VCS information for a build in a Git worktree, whose `.git` is a file. `tools/release.sh` now builds in a temporary clone that shares the repository's objects (nothing is copied), and every program says `0.1.0 (revision 031baa4…)`, without `-modified`.
   2. Two builds of the same commit then gave archives that differed only in Caddy: its build information records the path of the IDS's source given to xcaddy, a random temporary folder. The build now runs in a fixed folder, `/tmp/ids-release`, refused when it exists; two builds give the same archive, byte for byte. The four IDS programs were the same in both builds already.
   3. Checks on that archive: `SHA256SUMS` passes; the five programs are static; Caddy is v2.11.9 with `http.handlers.ids_copy`.
   4. This machine updated with it (`sudo ./install.sh`): the three services restarted, as every program changed; the fingerprint (`8db512fb…`), the dashboard's certificate, the settings and the Caddyfile kept; the dashboard answers and `ids-live` writes a new run.

## 9. Sources

1. Suricata: [Debian wiki](https://wiki.debian.org/suricata), [installation](https://docs.suricata.io/en/suricata-7.0.15/install.html).
2. ModSecurity and CRS in Debian: [modsecurity-crs README.Debian](https://sources.debian.org/src/modsecurity-crs/3.3.8-1/debian/README.Debian), [modsecurity-apache README.Debian](https://sources.debian.org/src/modsecurity-apache/2.9.12-2/debian/README.Debian).
3. [coraza-spoa](https://github.com/corazawaf/coraza-spoa).
4. BunkerWeb: [quickstart](https://docs.bunkerweb.io/1.6.8/quickstart-guide/), [Linux packaging](https://www.greptile.com/grepository/bunkerity/bunkerweb/docs/linux-packaging).
5. SafeLine, from a community guide: [Docker Compose](https://dev.to/arina_cholee/deploy-safeline-waf-with-docker-compose-a-step-by-step-guide-1fk0).
6. CrowdSec: [cscli collections install](https://docs.crowdsec.net/docs/cscli/cscli_collections_install).
7. Caddy: [install](https://caddyserver.com/docs/install), [running as a service](https://caddyserver.com/docs/running), [its unit file](https://github.com/caddyserver/dist/blob/master/init/caddy.service), [a custom build in place of the packaged one](https://caddy.community/t/best-way-to-install-caddy-on-ubuntu-20-04-lts/14924).
