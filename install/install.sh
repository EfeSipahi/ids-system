#!/bin/bash
# Install, update, remove or import the IDS (docs/install/install.md;
# decisions Z1-Z11 of docs/install/development-plan-install.md).
#
#   ./install.sh [--listen ADDR] [--no-caddy] [--no-start] [--root DIR]
#       Install the IDS, or update the one installed. An update replaces
#       the programs, the rule sets' and ML model packages' files, the
#       units and our Caddy build;
#       it never changes /etc/ids, /var/lib/ids or /etc/caddy.
#       --listen ADDR  the dashboard's address on a new install
#                      (default 127.0.0.1:8443: this machine only)
#       --no-caddy     install no Caddy; build one with ids_copy yourself
#       --no-start     place everything but start no service
#       --root DIR     place the files under DIR only, without users,
#                      owners or services: a test of where files go
#
#   ./install.sh uninstall [--purge] [--yes]
#       Stop the services and remove what the installer placed. The
#       settings (/etc/ids), the records and the dashboard's state
#       (/var/lib/ids) and the users stay; --purge removes them too, after
#       you type "yes" (or with --yes).
#
#   ./install.sh import --config FILE [--records DIR] [--dashboard-config FILE]
#       Copy a setup of the repository's layout into this install: the
#       policy FILE names (or the policy of the machine file FILE) with its
#       profiles and own rules, its records, and with --dashboard-config the
#       dashboard's settings and state. What the new install made is kept
#       aside, nothing is merged.
#
# Once installed, this script is also /usr/local/share/ids/install.sh.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=""
BIN=/usr/local/bin
SHARE=/usr/local/share/ids
DOC=/usr/local/share/doc/ids
UNITS=/usr/local/lib/systemd/system
SYSUSERS=/usr/local/lib/sysusers.d
TMPFILES=/usr/local/lib/tmpfiles.d
ETC=/etc/ids
MACHINE=$ETC/configs/ids.machine.json
STATE=/var/lib/ids/dashboard
RECORDS=/var/lib/ids/records
ALERTS=/var/lib/ids/alerts
SECRETS=$ETC/alerts-secrets.json
PROGRAMS="ids-live ids-dashboard ids-config ids-offline ids-alerts ids-mcp"
SERVICES="ids-live.service ids-dashboard.service ids-alerts.service"

say() { printf '%s\n' "$*"; }
fail() {
	printf 'install.sh: %s\n' "$*" >&2
	exit 1
}

# r PATH is PATH under the root given with --root.
r() { printf '%s%s' "$ROOT" "$1"; }

need_root() {
	[ "$(id -u)" -eq 0 ] || fail "run it as root, such as: sudo $0 $*"
}

need_systemd() {
	[ -d /run/systemd/system ] || fail "this machine does not run systemd, which the IDS's services need"
}

# --- Placing files, and the manifest of what was placed ---------------------

NEW_MANIFEST=""

# put SRC DST MODE places a file and lists it in the manifest.
put() {
	install -D -m "$3" "$1" "$(r "$2")"
	printf '%s\n' "$2" >>"$NEW_MANIFEST"
}

# put_tree SRC DST places every file under SRC, 0644.
put_tree() {
	local src="$1" dst="$2" f
	while IFS= read -r -d '' f; do
		put "$src/$f" "$dst/$f" 0644
	done < <(cd "$src" && find . -type f -printf '%P\0' | LC_ALL=C sort -z)
}

# sums prints the checksum of each program and unit a service runs, so an
# update restarts only the services whose files changed.
sums() {
	local f
	for f in "$BIN/ids-live" "$UNITS/ids-live.service" "$BIN/ids-dashboard" "$UNITS/ids-dashboard.service" "$BIN/caddy" "$UNITS/caddy.service" "$BIN/ids-alerts" "$UNITS/ids-alerts.service"; do
		if [ -f "$(r "$f")" ]; then sha256sum "$(r "$f")" | cut -d' ' -f1; else echo none; fi
	done
}

# --- Caddy --------------------------------------------------------------------

# foreign_caddy prints the Caddy this machine has that the installer did
# not place, or nothing.
foreign_caddy() {
	local found="" p real seen=" "
	# /usr/sbin and /lib may be links to /usr/bin and /usr/lib: each file once.
	for p in /usr/bin/caddy /usr/local/bin/caddy /usr/sbin/caddy /etc/systemd/system/caddy.service /usr/lib/systemd/system/caddy.service /lib/systemd/system/caddy.service /usr/local/lib/systemd/system/caddy.service; do
		[ -e "$(r "$p")" ] || continue
		grep -qx "$p" "$(r "$SHARE/manifest")" 2>/dev/null && continue
		real=$(readlink -f "$(r "$p")")
		[[ "$seen" == *" $real "* ]] && continue
		seen="$seen$real "
		case "$p" in
		*.service) found="${found:+$found; }the unit $p" ;;
		*) found="${found:+$found; }the program $p" ;;
		esac
	done
	if [ -z "$ROOT" ]; then
		if command -v rpm >/dev/null 2>&1 && rpm -q caddy >/dev/null 2>&1; then
			found="${found:+$found; }the package caddy (rpm)"
		fi
		if command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W -f='${Status}' caddy 2>/dev/null | grep -q 'install ok installed'; then
			found="${found:+$found; }the package caddy (deb)"
		fi
	fi
	printf '%s' "$found"
}

# --- install ------------------------------------------------------------------

cmd_install() {
	local listen="" caddy=yes start=yes
	while [ $# -gt 0 ]; do
		case "$1" in
		--listen) listen="${2:-}"; shift 2 ;;
		--no-caddy) caddy=no; shift ;;
		--no-start) start=no; shift ;;
		--root) ROOT="${2:-}"; shift 2 ;;
		*) fail "unknown option $1 (see the top of $0)" ;;
		esac
	done
	if [ -n "$listen" ] && ! [[ "$listen" =~ ^(\[[0-9a-fA-F:.]+\]|[0-9.]+|localhost)?:[0-9]{1,5}$ ]]; then
		fail "--listen $listen: give HOST:PORT, such as 127.0.0.1:8443 or 0.0.0.0:8443"
	fi
	[ "$(uname -s)" = Linux ] || fail "the IDS runs on Linux"
	[ "$(uname -m)" = x86_64 ] || fail "these programs are for x86_64 (amd64); this machine is $(uname -m)"
	for p in $PROGRAMS; do
		[ -x "$HERE/bin/$p" ] || fail "bin/$p is missing: run the installer from the unpacked release archive"
	done
	if [ -n "$ROOT" ]; then
		mkdir -p "$ROOT"
		ROOT=$(cd "$ROOT" && pwd)
	else
		need_root "$@"
		need_systemd
	fi

	local old_manifest update=no ours=no
	old_manifest=$(r "$SHARE/manifest")
	[ -f "$old_manifest" ] && update=yes
	grep -qx "$BIN/caddy" "$old_manifest" 2>/dev/null && ours=yes
	if [ "$ours" = yes ] && [ "$caddy" = no ]; then
		fail "the installer placed this machine's Caddy, so an update keeps it; --no-caddy is only for a new install"
	fi
	if [ "$caddy" = yes ] && [ "$ours" = no ]; then
		local foreign
		foreign=$(foreign_caddy)
		if [ -n "$foreign" ]; then
			fail "this machine has a Caddy the installer did not place: $foreign.
The IDS needs a Caddy built with its copier, ids_copy, and the installer does
not replace a Caddy of a package, whose updates would then stop reaching it.
Nothing was changed. Either remove that Caddy and run the installer again,
or run it with --no-caddy and build Caddy with ids_copy yourself
(doc/copy-format.md, section 6.2)."
		fi
	fi
	[ "$caddy" = yes ] && [ ! -x "$HERE/bin/caddy" ] && fail "bin/caddy is missing from the archive"

	if [ "$update" = yes ]; then
		say "Updating the IDS to $(cat "$HERE/VERSION" 2>/dev/null || echo "this archive")."
	else
		say "Installing the IDS $(cat "$HERE/VERSION" 2>/dev/null || echo "")."
	fi
	NEW_MANIFEST=$(mktemp)
	trap 'rm -f "$NEW_MANIFEST" "$NEW_MANIFEST.sorted"' EXIT
	local before
	before=$(sums)

	# Users, groups and folders.
	put "$HERE/sysusers.d/ids.conf" "$SYSUSERS/ids.conf" 0644
	put "$HERE/tmpfiles.d/ids.conf" "$TMPFILES/ids.conf" 0644
	if [ "$caddy" = yes ]; then
		put "$HERE/sysusers.d/ids-caddy.conf" "$SYSUSERS/ids-caddy.conf" 0644
		put "$HERE/tmpfiles.d/ids-caddy.conf" "$TMPFILES/ids-caddy.conf" 0644
	fi
	local tmpfiles=("$HERE/tmpfiles.d/ids.conf")
	[ "$caddy" = yes ] && tmpfiles+=("$HERE/tmpfiles.d/ids-caddy.conf")
	if [ -z "$ROOT" ]; then
		local sysusers=("$(r "$SYSUSERS/ids.conf")")
		[ "$caddy" = yes ] && sysusers+=("$(r "$SYSUSERS/ids-caddy.conf")")
		systemd-sysusers "${sysusers[@]}"
		systemd-tmpfiles --create "$(r "$TMPFILES/ids.conf")"
		[ "$caddy" = yes ] && systemd-tmpfiles --create "$(r "$TMPFILES/ids-caddy.conf")"
	else
		local type path mode rest
		while read -r type path mode rest; do
			case "$type" in
			d) mkdir -p "$(r "$path")" ;;
			f) [ -e "$(r "$path")" ] || : >"$(r "$path")" ;;
			*) continue ;;
			esac
			chmod "$mode" "$(r "$path")"
		done < <(grep -h '^[df] ' "${tmpfiles[@]}")
	fi

	# The programs, the rule sets, the ML model packages, CRS's tests, the
	# units and the documents.
	for p in $PROGRAMS; do
		put "$HERE/bin/$p" "$BIN/$p" 0755
	done
	[ "$caddy" = yes ] && put "$HERE/bin/caddy" "$BIN/caddy" 0755
	put_tree "$HERE/share/rule-sets" "$SHARE/rule-sets"
	[ -d "$HERE/share/models" ] && put_tree "$HERE/share/models" "$SHARE/models"
	put_tree "$HERE/share/crs-tests" "$SHARE/crs-tests"
	put "$HERE/systemd/ids-live.service" "$UNITS/ids-live.service" 0644
	put "$HERE/systemd/ids-dashboard.service" "$UNITS/ids-dashboard.service" 0644
	put "$HERE/systemd/ids-alerts.service" "$UNITS/ids-alerts.service" 0644
	[ "$caddy" = yes ] && put "$HERE/systemd/caddy.service" "$UNITS/caddy.service" 0644
	put_tree "$HERE/doc" "$DOC"
	put_tree "$HERE/licenses" "$DOC/licenses"
	put "$HERE/VERSION" "$SHARE/VERSION" 0644
	put "$HERE/install.sh" "$SHARE/install.sh" 0755

	# What an older version placed and this one does not is removed, except
	# rule sets and ML model packages: a policy may still name an older
	# version (Z7; stage 10 of docs/ml/build-plan-ml-layer.md).
	if [ -f "$old_manifest" ]; then
		local f
		while IFS= read -r f; do
			[ "$f" = "$SHARE/manifest" ] && continue
			grep -qxF "$f" "$NEW_MANIFEST" && continue
			if [[ "$f" == "$SHARE/rule-sets/"* || "$f" == "$SHARE/models/"* ]]; then
				printf '%s\n' "$f" >>"$NEW_MANIFEST"
				continue
			fi
			rm -f "$(r "$f")"
		done <"$old_manifest"
	fi
	printf '%s\n' "$SHARE/manifest" >>"$NEW_MANIFEST"
	LC_ALL=C sort -u "$NEW_MANIFEST" >"$NEW_MANIFEST.sorted"
	install -D -m 0644 "$NEW_MANIFEST.sorted" "$old_manifest"

	# The starter configuration, only where there is none (Z7, choice 3).
	local own="" ownfile=""
	[ -z "$ROOT" ] && own="-o ids-dashboard -g ids"
	if ! ls "$(r "$ETC/configs")"/*.json >/dev/null 2>&1; then
		# shellcheck disable=SC2086 # own is two options or none
		install -m 0640 $own "$HERE/etc/ids/configs/ids.json" "$(r "$ETC/configs/ids.json")"
		# shellcheck disable=SC2086
		install -m 0640 $own "$HERE/etc/ids/configs/ids.machine.json" "$(r "$MACHINE")"
		say "Wrote the starter policy $ETC/configs/ids.json: CRS at level 1, no application yet."
	fi
	ownfile=$(r "$ETC/dashboard.json")
	if [ ! -f "$ownfile" ]; then
		# shellcheck disable=SC2086
		install -m 0600 $own "$HERE/etc/ids/dashboard.json" "$ownfile"
		if [ -n "$listen" ]; then
			sed -i "s|\"listen\": \"127.0.0.1:8443\"|\"listen\": \"$listen\"|" "$ownfile"
		fi
	elif [ -n "$listen" ]; then
		say "The dashboard's settings are there already, so --listen is not used: change the address on its Dashboard settings page, or in $ETC/dashboard.json, then: systemctl restart ids-dashboard"
	fi
	if [ "$caddy" = yes ] && [ ! -f "$(r /etc/caddy/Caddyfile)" ]; then
		if [ -z "$ROOT" ]; then
			install -m 0640 -o root -g caddy "$HERE/etc/caddy/Caddyfile" /etc/caddy/Caddyfile
		else
			install -D -m 0640 "$HERE/etc/caddy/Caddyfile" "$(r /etc/caddy/Caddyfile)"
		fi
	fi

	# Labels, on a machine with SELinux.
	if [ -z "$ROOT" ] && command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled; then
		restorecon -R "$BIN" "$SHARE" "$DOC" "$UNITS" "$SYSUSERS" "$TMPFILES" "$ETC" /var/lib/ids 2>/dev/null || true
		[ "$caddy" = yes ] && restorecon -R /etc/caddy /var/lib/caddy 2>/dev/null || true
	fi

	if [ -n "$ROOT" ]; then
		say "Placed the files under $ROOT; no users, owners or services were made (--root)."
		return 0
	fi

	# The configuration loads, read as ids-live reads it.
	local check
	if ! check=$(runuser -u ids-live -- "$BIN/ids-config" check "$MACHINE" 2>&1); then
		printf '%s\n' "$check" >&2
		fail "the configuration in $ETC does not load as ids-live; nothing was started"
	fi

	# The first admin, once (Z6).
	if [ ! -f "$STATE/users.json" ]; then
		local added
		added=$(runuser -u ids-dashboard -- "$BIN/ids-dashboard" -config "$ETC/dashboard.json" -add-user admin)
		say ""
		say "  $added"
		say "  Keep it now: it is not shown again. A new one, if it is lost:"
		say "  sudo runuser -u ids-dashboard -- $BIN/ids-dashboard -config $ETC/dashboard.json -reset-password admin"
		say ""
	fi

	systemctl daemon-reload
	local units="$SERVICES"
	[ "$caddy" = yes ] && units="$units caddy.service"
	# shellcheck disable=SC2086 # units is a list
	systemctl enable --quiet $units
	if [ "$start" = yes ]; then
		if [ "$update" = yes ]; then
			# Only what changed: a restart of Caddy interrupts the sites, and
			# one of ids-live drops the copies of those seconds (counted).
			local after restart="" i=0 u
			after=$(sums)
			for u in ids-live ids-dashboard caddy ids-alerts; do
				local b a
				b=$(sed -n "$((i * 2 + 1)),$((i * 2 + 2))p" <<<"$before")
				a=$(sed -n "$((i * 2 + 1)),$((i * 2 + 2))p" <<<"$after")
				[ "$b" != "$a" ] && [[ "$units" == *"$u.service"* ]] && restart="$restart $u.service"
				i=$((i + 1))
			done
			# shellcheck disable=SC2086
			[ -n "$restart" ] && systemctl restart $restart
			# shellcheck disable=SC2086
			systemctl start $units
			say "Restarted:${restart:- nothing, no program or unit changed}"
		else
			# shellcheck disable=SC2086
			systemctl start $units
		fi
	fi
	summary "$units" "$start"
}

# summary says what runs and where the dashboard is.
summary() {
	local units="$1" start="$2" u listen
	listen=$(sed -n 's/.*"listen": *"\([^"]*\)".*/\1/p' "$ETC/dashboard.json" | head -n 1)
	say ""
	say "Installed: $("$BIN/ids-config" version)"
	if [ "$start" = yes ]; then
		sleep 2
		for u in $units; do
			if systemctl is-active --quiet "$u"; then
				say "  $u runs"
			else
				say "  $u does not run; its last lines:"
				journalctl -u "$u" -n 8 --no-pager -o cat 2>/dev/null | sed 's/^/    /'
			fi
		done
	fi
	listen=${listen:-127.0.0.1:8443}
	case "$listen" in
	0.0.0.0:* | "[::]":* | :*) say "Dashboard: https://THIS-MACHINE:${listen##*:} (it listens on every address of this machine)" ;;
	*) say "Dashboard: https://$listen" ;;
	esac
	local fp
	fp=$(journalctl -u ids-dashboard.service -n 30 --no-pager -o cat 2>/dev/null | grep 'Certificate SHA-256 fingerprint' | tail -n 1 || true)
	[ -n "$fp" ] && say "  $fp"
	newer_rule_set
	say "Settings: $ETC (the policy: $MACHINE). Status: systemctl status ids-live ids-dashboard ids-alerts"
	say "Alerts sent out: the machine file's alerts section, secrets in $SECRETS (doc/policy-format.md, section 5.1)"
	say "An AI assistant: ids-mcp, with an access token from the dashboard's Account page ($DOC/mcp-server.md)"
	[[ "$units" == *caddy* ]] && say "Caddy: edit /etc/caddy/Caddyfile to give each site ids_copy, then: systemctl reload caddy"
	return 0
}

# newer_rule_set says when this machine has a newer rule set than the
# policy uses.
newer_rule_set() {
	local using newest
	using=$("$BIN/ids-config" check "$MACHINE" 2>/dev/null | sed -n 's/^Rule set: *owasp-crs \([^,]*\),.*/\1/p')
	newest=$(find "$SHARE/rule-sets" -maxdepth 1 -name 'coreruleset-*' -printf '%f\n' | sed 's/^coreruleset-//' | sort -V | tail -n 1)
	if [ -n "$using" ] && [ -n "$newest" ] && [ "$using" != "$newest" ] &&
		[ "$(printf '%s\n%s\n' "$using" "$newest" | sort -V | tail -n 1)" = "$newest" ]; then
		say "Rule set: the policy uses CRS $using; $newest is here too. What it would change: ids-config upgrade -to $newest $MACHINE"
	fi
}

# --- uninstall ----------------------------------------------------------------

cmd_uninstall() {
	local purge=no yes=no
	while [ $# -gt 0 ]; do
		case "$1" in
		--purge) purge=yes; shift ;;
		--yes) yes=yes; shift ;;
		*) fail "unknown option $1" ;;
		esac
	done
	need_root uninstall "$@"
	local manifest=$SHARE/manifest
	[ -f "$manifest" ] || fail "the IDS is not installed here ($manifest is missing)"
	local caddy=no
	grep -qx "$BIN/caddy" "$manifest" && caddy=yes
	if [ "$purge" = yes ] && [ "$yes" = no ]; then
		say "--purge deletes $ETC (the settings) and /var/lib/ids (the records and the dashboard's users and history)$([ "$caddy" = yes ] && echo ", /etc/caddy and /var/lib/caddy"), and the IDS's users."
		read -r -p 'Type yes to delete them: ' answer
		[ "$answer" = yes ] || fail "nothing was removed"
	fi

	local units="$SERVICES"
	[ "$caddy" = yes ] && units="$units caddy.service"
	# shellcheck disable=SC2086
	systemctl disable --now $units >/dev/null 2>&1 || true
	local list
	list=$(cat "$manifest")
	while IFS= read -r f; do
		rm -f "$f"
	done <<<"$list"
	find "$SHARE" "$DOC" -depth -type d -empty -delete 2>/dev/null || true
	systemctl daemon-reload
	say "Removed the programs, rule sets, units and documents."

	if [ "$purge" = yes ]; then
		rm -rf "$ETC" /var/lib/ids
		if [ "$caddy" = yes ]; then rm -rf /etc/caddy /var/lib/caddy; fi
		for u in ids-live ids-dashboard ids-alerts $([ "$caddy" = yes ] && echo caddy); do
			userdel "$u" 2>/dev/null || true
		done
		for g in ids ids-copy ids-alerts $([ "$caddy" = yes ] && echo caddy); do
			groupdel "$g" 2>/dev/null || true
		done
		say "Deleted the settings, records, state and users."
	else
		say "Kept: $ETC, /var/lib/ids$([ "$caddy" = yes ] && echo ", /etc/caddy, /var/lib/caddy") and the users; remove them with: $0 uninstall --purge"
	fi
}

# --- import -------------------------------------------------------------------

cmd_import() {
	local args=() config=""
	while [ $# -gt 0 ]; do
		case "$1" in
		--config) config="${2:-}"; shift 2 ;;
		--records) args+=(-records "${2:-}"); shift 2 ;;
		--dashboard-config) args+=(-dashboard-config "${2:-}"); shift 2 ;;
		*) fail "unknown option $1" ;;
		esac
	done
	[ -n "$config" ] || fail "give the setup's machine file or policy: $0 import --config FILE"
	need_root import "$@"
	need_systemd
	[ -f "$SHARE/manifest" ] || fail "install the IDS first, then import"

	# shellcheck disable=SC2086 # SERVICES is a list
	systemctl stop $SERVICES
	if ! "$BIN/ids-config" import "${args[@]}" "$config"; then
		# shellcheck disable=SC2086
		systemctl start $SERVICES || true
		fail "the import was refused or failed; the services run again as they were"
	fi
	# The alerts' places were in the records just replaced: kept aside, so
	# each destination starts at the end of the imported records.
	if [ -f "$ALERTS/state.json" ]; then
		mv "$ALERTS/state.json" "$ALERTS/state.json.before-import-$(date -u +%Y%m%dT%H%M%SZ)"
	fi

	# The owners and permissions of section 3.1.
	chown -R ids-dashboard:ids "$ETC"
	find "$ETC" -type d -exec chmod 2750 {} +
	find "$ETC" -type f -exec chmod 0640 {} +
	chmod 0600 "$ETC"/dashboard.json*
	# The alerts' secrets: never the group ids, which ids-live is in.
	[ -f "$SECRETS" ] || : >"$SECRETS"
	chown ids-dashboard:ids-alerts "$SECRETS"
	chmod 0640 "$SECRETS"
	chown -R ids-live:ids "$RECORDS"
	chmod 2770 "$RECORDS"
	find "$RECORDS" -type f -exec chmod 0660 {} +
	chown -R ids-dashboard:ids "$STATE"
	chmod 0700 "$STATE"
	if command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled; then
		restorecon -R "$ETC" /var/lib/ids 2>/dev/null || true
	fi

	local check
	if ! check=$(runuser -u ids-live -- "$BIN/ids-config" check "$MACHINE" 2>&1); then
		printf '%s\n' "$check" >&2
		fail "the imported configuration does not load as ids-live; the services stay stopped"
	fi
	# shellcheck disable=SC2086
	systemctl start $SERVICES
	if [[ " ${args[*]} " == *" -dashboard-config "* ]]; then
		say "The dashboard's users, marks and history are those of the setup you imported; its address is the one that setup had."
	fi
	summary "$SERVICES" yes
}

case "${1:-}" in
uninstall) shift; cmd_uninstall "$@" ;;
import) shift; cmd_import "$@" ;;
-h | --help | help) sed -n '2,29p' "$0" | sed 's/^# \{0,1\}//' ;;
*) cmd_install "$@" ;;
esac
