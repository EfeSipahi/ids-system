#!/bin/bash
# The lab of the proxy plan (T9, verification item 5): Caddy with ids_copy in
# front of a test application, ids-live behind the socket, and the 396 CSIC
# validation and test requests replayed over HTTPS.
#
#   lab/lab.sh build                 # the programs, Caddy and the CSIC files
#   lab/lab.sh equality              # 5.1: live gives the records offline gives
#   lab/lab.sh timing                # 5.2: the time ids_copy adds
#   lab/lab.sh overload              # 5.3: drops under a burst, all counted
#   lab/lab.sh stopstart             # 5.4: ids-live stopped during a replay
#   lab/lab.sh tls                   # 5.5: TLS, client IP, HTTP/2, HTTP/3
#   lab/lab.sh responses             # 5.6: response copies, max_wait, upgrade
#   lab/lab.sh leaks                 # 5.7: response rules, every encoding
#   lab/lab.sh alerts                # ids-alerts: syslog and webhooks, outages, a storm
#   lab/lab.sh rsyslog               # the alerts again, to rsyslog in a Fedora container
#   lab/lab.sh ml                    # the ML layer (lorica 6): equality, and the time and CPU off and on
#
# LIVE_CPUS and OTHER_CPUS, when set, pin ids-live and the other programs
# to those CPUs (taskset), to tell CPU sharing from waiting.
#
# Everything goes to $LAB (default /tmp/ids-lab), never to the repository,
# and Caddy's data too ($XDG_DATA_HOME). The CSIC files are made from the
# ids-model repository next to this one (tools/csic_to_examples.py).
set -u
REPO=$(cd "$(dirname "$0")/.." && pwd)
LAB=${LAB:-/tmp/ids-lab}
BIN=$LAB/bin
# podman keeps its images and containers under XDG_DATA_HOME: it gets the
# one from before the lab's (pm, for the rsyslog scenario).
HOME_XDG_DATA=${XDG_DATA_HOME-}
export LAB_DATA=$LAB XDG_DATA_HOME=$LAB/xdg
CA=$LAB/caddy/pki/authorities/local/root.crt
CSIC=$LAB/csic396
mkdir -p "$LAB" "$XDG_DATA_HOME"
# A socket path can't be longer than 107 bytes: the socket gets a short
# folder of its own.
SOCKDIR=$(cat "$LAB/sockdir" 2>/dev/null || true)
if [ -z "$SOCKDIR" ] || [ ! -d "$SOCKDIR" ]; then
	SOCKDIR=$(mktemp -d /tmp/idslab.XXXX)
	echo "$SOCKDIR" > "$LAB/sockdir"
fi
export IDS_SOCKET=$SOCKDIR/copy.sock
# The site without ids_copy: 8443, unless that port is taken, as it is where
# the IDS is installed (its dashboard listens there).
export LAB_PLAIN_PORT=${LAB_PLAIN_PORT:-8443}

say() { echo "== $*"; }
# pin CPUS: the command prefix that runs a program on those CPUs, or none.
# taskset replaces itself with the program, so a started program's $! is
# its own process ID, which stop() needs.
pin() { if [ -n "$1" ]; then echo "taskset -c $1"; fi; }
fail() { echo "FAILED: $*"; exit 1; }

build() {
	mkdir -p "$BIN"
	(cd "$REPO" && go build -o "$BIN/" ./cmd/ids-live ./cmd/ids-offline ./cmd/ids-alerts ./lab/testapp ./lab/replay ./lab/compare ./lab/alertsink) || fail "go build"
	if [ ! -x "$BIN/caddy" ]; then
		local xcaddy
		xcaddy=$(command -v xcaddy || echo "$(go env GOPATH)/bin/xcaddy")
		(cd "$REPO" && "$xcaddy" build v2.11.9 --with github.com/EfeSipahi/ids-system/caddy-module=./caddy-module \
			--replace github.com/EfeSipahi/ids-system=. --output "$BIN/caddy") || fail "xcaddy build"
	fi
	if [ ! -d "$CSIC" ]; then
		python3 "$REPO/tools/csic_to_examples.py" --splits --out "$LAB/csic" || fail "CSIC conversion"
		mkdir -p "$CSIC"
		for f in validation-normal validation-anomalous test-normal test-anomalous; do
			cp "$LAB/csic/csic-$f.json" "$CSIC/"
		done
	fi
	# Machine files in the lab folder for the CSIC shop's policy, by absolute
	# paths (docs/engine/policy-format.md): one without records or live
	# settings, given as flags, and one with other live settings. And one
	# for a copy of the policy with the ML layer on, lorica 6 in alert mode
	# from the repository's models, its profile beside it as in the
	# repository (stage 11 of docs/ml/build-plan-ml-layer.md).
	python3 - "$REPO" "$LAB" <<'PY'
import json, sys, os, shutil
repo, lab = sys.argv[1], sys.argv[2]
m = {"format": 1, "policy": os.path.join(repo, "configs", "csic-shop.json"), "rule_sets": repo}
json.dump(m, open(os.path.join(lab, "csic-live.json"), "w"), indent=2)
m["live"] = {"socket": "unused", "workers": 1, "queue_copies": 5}
json.dump(m, open(os.path.join(lab, "csic-overload.json"), "w"), indent=2)
ml = os.path.join(lab, "ml-config")
for d in ("configs", "profiles"):
    os.makedirs(os.path.join(ml, d), exist_ok=True)
p = json.load(open(os.path.join(repo, "configs", "csic-shop.json")))
p["ml"] = {"model": {"name": "lorica", "version": "6"}, "mode": "alert"}
json.dump(p, open(os.path.join(ml, "configs", "csic-shop.json"), "w"), indent=2)
shutil.copy(os.path.join(repo, "profiles", "csic-shop.json"), os.path.join(ml, "profiles", "csic-shop.json"))
m = {"format": 1, "policy": os.path.join(ml, "configs", "csic-shop.json"), "rule_sets": repo, "models": os.path.join(repo, "models")}
json.dump(m, open(os.path.join(lab, "csic-ml.json"), "w"), indent=2)
PY
	say "built: $(ls "$BIN" | tr '\n' ' ')"
}

FILES() { echo "$CSIC"/csic-validation-normal.json "$CSIC"/csic-validation-anomalous.json "$CSIC"/csic-test-normal.json "$CSIC"/csic-test-anomalous.json; }

APP_PID=""; CADDY_PID=""; LIVE_PID=""; ALERTS_PID=""; SINK_PID=""; HOOK_PID=""
start_app() {
	$(pin "${OTHER_CPUS:-}") "$BIN/testapp" -listen 127.0.0.1:9000 > "$LAB/testapp.log" 2>&1 & APP_PID=$!
	for i in $(seq 50); do curl -s -o /dev/null http://127.0.0.1:9000/ && return; sleep 0.1; done
	fail "testapp did not start"
}
start_caddy() {
	$(pin "${OTHER_CPUS:-}") "$BIN/caddy" run --config "$REPO/lab/Caddyfile" > "$LAB/caddy.log" 2>&1 & CADDY_PID=$!
	for i in $(seq 100); do [ -f "$CA" ] && curl -s -o /dev/null --cacert "$CA" "https://localhost:$LAB_PLAIN_PORT/" && return; sleep 0.1; done
	fail "Caddy did not start; see $LAB/caddy.log"
}
start_live() { # start_live RECORDS-DIR [CONFIG]
	# Ready when this run prints its "Listening on" line, not when a socket
	# exists: one may be left by an earlier run.
	local before
	before=$(grep -c "^Listening on" "$LAB/ids-live.log" 2>/dev/null || true)
	$(pin "${LIVE_CPUS:-}") "$BIN/ids-live" -config "${2:-$LAB/csic-live.json}" -socket "$IDS_SOCKET" -records "$1" >> "$LAB/ids-live.log" 2>&1 & LIVE_PID=$!
	for i in $(seq 150); do
		[ "$(grep -c "^Listening on" "$LAB/ids-live.log")" -gt "${before:-0}" ] && return
		kill -0 "$LIVE_PID" 2>/dev/null || fail "ids-live stopped; see $LAB/ids-live.log"
		sleep 0.1
	done
	fail "ids-live did not start; see $LAB/ids-live.log"
}
stop() { # stop PID...: SIGTERM, then wait
	for p in "$@"; do [ -n "$p" ] && kill -TERM "$p" 2>/dev/null; done
	for p in "$@"; do [ -n "$p" ] && wait "$p" 2>/dev/null; done
}
stop_all() {
	stop "$ALERTS_PID" "$LIVE_PID" "$CADDY_PID" "$APP_PID" "$SINK_PID" "$HOOK_PID"
	ALERTS_PID=""; LIVE_PID=""; CADDY_PID=""; APP_PID=""; SINK_PID=""; HOOK_PID=""
}
trap stop_all EXIT
# wait_copier: until Caddy's copier is connected to ids-live.
wait_copier() {
	for i in $(seq 50); do
		grep -q "copier connected" "$LAB/ids-live.log" 2>/dev/null && [ "$(grep -c 'copier connected' "$LAB/ids-live.log")" -gt "$(grep -c 'copier disconnected' "$LAB/ids-live.log")" ] && return
		sleep 0.1
	done
	fail "the copier did not connect"
}
replay() { $(pin "${OTHER_CPUS:-}") "$BIN/replay" -ca "$CA" "$@"; }

# summary DIR: what the records of a folder say.
summary() {
	python3 - "$1" <<'PY'
import json, sys, glob, os, collections
d = sys.argv[1]
analysed = recorded = 0; gaps = collections.Counter(); copiers = []
for f in sorted(glob.glob(os.path.join(d, "records-*.jsonl"))) + [os.path.join(d, "records.jsonl")]:
    if not os.path.exists(f): continue
    for l in open(f):
        r = json.loads(l)
        if r["type"] == "counts":
            analysed += r["analysed"]; recorded += r["recorded"]
        elif r["type"] == "gap":
            gaps[f'{r["source"]}: {r["reason"]}'] += r["missed"]
print(f"analysed {analysed}, recorded {recorded}, not analysed {sum(gaps.values())} {dict(gaps)}")
PY
}

memory() { # memory PID NAME: the most memory the process used
	echo "$2: $(grep -E 'VmHWM' /proc/"$1"/status | tr -s ' ')"
}

equality() {
	say "5.1 equality: the 396 CSIC requests, offline and through Caddy"
	local off=$LAB/eq/offline live=$LAB/eq/live
	rm -rf "$LAB/eq"; mkdir -p "$LAB/eq"
	"$BIN/ids-offline" -config "$LAB/csic-live.json" -requests "$CSIC" -summary -records "$off" | tail -n 4
	start_app; start_caddy; start_live "$live"; wait_copier
	replay -addr localhost:8080 $(FILES) || fail "replay"
	sleep 1
	stop "$LIVE_PID"; LIVE_PID=""
	tail -n 1 "$LAB/ids-live.log"
	"$BIN/compare" "$off" "$live"
	local same=$?
	stop_all
	return $same
}

timing() {
	say "5.2 added time: 396 requests × 10, kept connections, sequential and 8 at a time"
	rm -rf "$LAB/timing"; mkdir -p "$LAB/timing"
	start_app; start_caddy; start_live "$LAB/timing/records"; wait_copier
	for par in 1 8; do
		echo "-- $par at a time"
		printf "without ids_copy (%s):       " "$LAB_PLAIN_PORT"; replay -addr "localhost:$LAB_PLAIN_PORT" -keepalive -repeat 10 -parallel $par $(FILES)
		printf "with ids_copy, ids-live runs:  "; replay -addr localhost:8080 -keepalive -repeat 10 -parallel $par $(FILES)
		kill -STOP "$LIVE_PID"
		printf "with ids_copy, ids-live hangs: "; replay -addr localhost:8080 -keepalive -repeat 10 -parallel $par $(FILES)
		kill -CONT "$LIVE_PID"
		stop "$LIVE_PID"; LIVE_PID=""
		printf "with ids_copy, ids-live off:   "; replay -addr localhost:8080 -keepalive -repeat 10 -parallel $par $(FILES)
		start_live "$LAB/timing/records"; wait_copier
	done
	memory "$CADDY_PID" caddy
	stop_all
	summary "$LAB/timing/records"
}

overload() {
	say "5.3 overload: ids-live with 1 worker and a queue of 5, the copier's queue 20, a burst of 16 at a time, ids-live paused for 2 s"
	rm -rf "$LAB/overload"; mkdir -p "$LAB/overload"
	export COPIER_QUEUE=20
	start_app; start_caddy; start_live "$LAB/overload/records" "$LAB/csic-overload.json"; wait_copier
	( sleep 1; kill -STOP "$LIVE_PID"; sleep 2; kill -CONT "$LIVE_PID" ) &
	local pauser=$!
	local out
	out=$(replay -addr localhost:8080 -keepalive -repeat 20 -parallel 16 -json $(FILES)) || fail "replay: $out"
	wait $pauser
	echo "$out"
	sleep 2
	memory "$LIVE_PID" ids-live; memory "$CADDY_PID" caddy
	stop "$LIVE_PID"; LIVE_PID=""
	tail -n 1 "$LAB/ids-live.log"
	stop_all
	unset COPIER_QUEUE
	local sent
	sent=$(echo "$out" | python3 -c 'import json,sys; print(json.load(sys.stdin)["sent"])')
	echo "sent $sent; records: $(summary "$LAB/overload/records")"
}

stopstart() {
	say "5.4 stop and start: 132 requests, ids-live stopped, 132 requests, ids-live started, 132 requests"
	rm -rf "$LAB/stopstart"; mkdir -p "$LAB/stopstart"
	start_app; start_caddy; start_live "$LAB/stopstart/records"; wait_copier
	replay -addr localhost:8080 -limit 132 $(FILES) || fail "replay 1"
	stop "$LIVE_PID"; LIVE_PID=""
	replay -addr localhost:8080 -skip 132 -limit 132 $(FILES) || fail "replay 2"
	start_live "$LAB/stopstart/records"; wait_copier
	sleep 1.5
	replay -addr localhost:8080 -skip 264 $(FILES) || fail "replay 3"
	sleep 1
	stop_all
	echo "sent 396; records: $(summary "$LAB/stopstart/records")"
}

# fields DIR: the live fields of the request records, one line each.
fields() {
	python3 - "$1" <<'PY'
import json, sys, os
for l in open(os.path.join(sys.argv[1], "records.jsonl")):
    r = json.loads(l)
    if r["type"] != "request": continue
    t, resp = r.get("tls") or {}, r.get("response") or {}
    print(f'{r["request"]["method"]} {r["request"]["path"][:32]:32} {r["request"].get("version",""):9} client {r["client"].get("ip","-"):14} conn {r.get("connection",{}).get("ip","-"):10} '
          f'tls {t.get("version","-")} {t.get("cipher","")} sni {t.get("server_name","-")} alpn {t.get("alpn","-")} | resp {resp.get("status","-")} {resp.get("content_type","")} '
          f'{resp.get("encoding","")} length {resp.get("body_length","-")} copied {resp.get("body_copied","-")} {resp.get("note","")}')
PY
}

tls_ip() {
	say "5.5 TLS and client IP: X-Forwarded-For untrusted, then trusted; HTTP/2; HTTP/3"
	rm -rf "$LAB/tls"; mkdir -p "$LAB/tls"
	start_app; start_caddy; start_live "$LAB/tls/records"; wait_copier
	replay -addr localhost:8080 -limit 2 -xff 198.51.100.7 "$CSIC/csic-test-anomalous.json"
	stop "$CADDY_PID"; CADDY_PID=""
	LAB_TRUSTED="127.0.0.1/32 ::1/128" start_caddy; wait_copier
	replay -addr localhost:8080 -skip 2 -limit 2 -xff 198.51.100.7 "$CSIC/csic-test-anomalous.json"
	replay -addr localhost:8080 -skip 4 -limit 2 -h2 "$CSIC/csic-test-anomalous.json"
	echo "HTTP/3: $(curl -s -o /dev/null -w '%{http_version} %{http_code}' --http3-only --cacert "$CA" "https://localhost:8080/tienda1/publico/caracteristicas.jsp?id=2+union+select+1")"
	sleep 1
	stop_all
	fields "$LAB/tls/records"
}

responses() {
	say "5.6 responses: types, sizes, max_wait, an upgrade"
	rm -rf "$LAB/resp"; mkdir -p "$LAB/resp"
	start_app; start_caddy; start_live "$LAB/resp/records"; wait_copier
	# The query makes each request an attack, so that it gets a record.
	local q="q=1+union+select+2"
	for p in "lab/text" "lab/html" "lab/image.png" "lab/big?kb=600&"; do
		case $p in *\&) url="https://localhost:8080/${p}$q" ;; *) url="https://localhost:8080/$p?$q" ;; esac
		curl -s -o /dev/null -w "$p %{http_code} %{size_download} bytes\n" --cacert "$CA" "$url"
	done
	# A client that takes gzip gets it as the application sent it. Without
	# Accept-Encoding, Caddy's proxy asks the application for gzip itself
	# and unzips the answer (Go's transport), so no gzip reaches the copier.
	curl -s -o /dev/null -w "lab/gzip (Accept-Encoding: gzip) %{http_code} %{size_download} bytes\n" -H "Accept-Encoding: gzip" --cacert "$CA" "https://localhost:8080/lab/gzip?$q"
	curl -s -o /dev/null -w "lab/gzip (no Accept-Encoding) %{http_code} %{size_download} bytes\n" --cacert "$CA" "https://localhost:8080/lab/gzip?$q&plain=1"
	local t0=$(date +%s.%N)
	curl -s -o /dev/null -w "lab/slow %{http_code} after %{time_total} s\n" --cacert "$CA" "https://localhost:8080/lab/slow?ms=12000&$q" &
	local slow=$!
	curl -s -o /dev/null -w "lab/ws %{http_code}\n" --max-time 3 --http1.1 --cacert "$CA" -H "Connection: Upgrade" -H "Upgrade: websocket" \
		-H "Sec-WebSocket-Version: 13" -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==" "https://localhost:8080/lab/ws?$q"
	sleep 10.5
	echo "after 10.5 s, the slow request is still running: $(kill -0 $slow 2>/dev/null && echo yes || echo no); its record: $(grep -c 'not finished' "$LAB/resp/records/records.jsonl") with 'not finished'"
	wait $slow
	sleep 1
	stop_all
	fields "$LAB/resp/records"
}

# 5.7 (docs/engine/development-plan-response-rules.md, choice 12): pages
# that leak what CRS's response rules find, plain and in each encoding the
# IDS unzips, a normal page, and a leak after 600 KB, past the copier's
# 512 KB. Each record must name the rules the leak should give. The client
# sends Accept-Encoding as a browser does: without it, Caddy's proxy asks the
# application for gzip itself and unzips the answer (copy-format.md, 4.3),
# so the copier would never see gzip.
leaks() {
	say "5.7 leaks: the response rules on live copies, in every encoding"
	rm -rf "$LAB/leaks"; mkdir -p "$LAB/leaks"
	start_app; start_caddy; start_live "$LAB/leaks/records"; wait_copier
	local n=0
	for kind in oracle listing php webshell normal; do
		for enc in none gzip deflate br zstd; do
			curl -s -o /dev/null -H "Accept-Encoding: gzip, deflate, br, zstd" --cacert "$CA" "https://localhost:8080/lab/leak?kind=$kind&enc=$enc"
			n=$((n + 1))
		done
	done
	curl -s -o /dev/null -H "Accept-Encoding: gzip, deflate, br, zstd" --cacert "$CA" "https://localhost:8080/lab/leak?kind=oracle&enc=gzip&pad=600"
	curl -s -o /dev/null -H "Accept-Encoding: gzip, deflate, br, zstd" --cacert "$CA" "https://localhost:8080/lab/leak?kind=oracle&enc=none&pad=600"
	n=$((n + 2))
	sleep 1.5
	stop_all
	python3 - "$LAB/leaks/records/records.jsonl" "$n" <<'PY'
import json, sys
path, sent = sys.argv[1], int(sys.argv[2])
# The Oracle page answers 500, which rule 950100 (level 2; the lab runs the
# shop's level 2) finds from the status even when the body is not read.
want = {"oracle": {950100, 951120, 952110}, "listing": {950130}, "php": {953120}, "webshell": {955110}, "normal": set(), "oracle-after-600kb": {950100}}
analysed, rows, bad = 0, {}, 0
for l in open(path):
    r = json.loads(l)
    if r["type"] == "counts":
        analysed += r["analysed"]
    if r["type"] != "request":
        continue
    q = r["request"].get("query", "")
    case = dict(p.split("=", 1) for p in q.split("&") if "=" in p)
    kind = case.get("kind") + ("-after-600kb" if case.get("pad") else "")
    enc = case.get("enc", "none")
    found = {f["rule_id"] for f in r["findings"] if f.get("side") == "response" and f["rule_id"] < 959000}
    resp = r.get("response", {})
    rows[(kind, enc)] = (found, resp.get("analysis"), resp.get("decoded"), (r.get("outbound_score") or {}).get("total"))
print(f"analysed {analysed} of {sent} sent")
for kind in want:
    for enc in ["none", "gzip", "deflate", "br", "zstd"]:
        if (kind, enc) not in rows:
            if want[kind] and not kind.endswith("600kb"):
                print(f"  {kind:20} {enc:8} NO RECORD"); bad += 1
            continue
        found, analysis, decoded, out = rows[(kind, enc)]
        # A compressed body must have been unzipped by the IDS.
        ok = found == want[kind] and (enc == "none" or decoded == [enc] or kind.endswith("600kb"))
        bad += not ok
        print(f"  {kind:20} {enc:8} {'ok ' if ok else 'BAD'} rules {sorted(found)}, body {analysis}, unzipped {decoded}, outbound {out}")
print("all as expected" if bad == 0 and analysed >= sent else f"{bad} not as expected")
PY
}

# The alerts scenario (docs/alerts/development-plan-alerts-out.md, section 13,
# item 6, and the checks of section 15). ids-alerts follows ids-live's
# records and sends to alertsink: syslog over TLS (JSON), TCP (CEF, with a
# heartbeat a minute) and UDP (JSON); a TCP listener that never reads, as a
# SIEM that hangs; and three signed webhooks: without a limit, with 30 a
# minute, and with an age limit of 5 minutes. The record files rotate at
# 1 MB, and none is deleted. The UDP receiver has a buffer of 4 MB, as a
# SIEM's UDP input would set (rsyslog's rcvbufSize). OUTAGE is the length of each outage in seconds, 600 by default; the
# age limit and the failing destination are checked only when it is over
# 330 s.
start_sink() { # start_sink DIR: the syslog listeners
	"$BIN/alertsink" -out "$1/got.jsonl" -tls 127.0.0.1:16514 -ca-out "$1/ca.pem" -tcp 127.0.0.1:16515 \
		-udp 127.0.0.1:16516 -udp-buffer 4194304 -hang 127.0.0.1:16517 >> "$1/sink.log" 2>&1 & SINK_PID=$!
	for i in $(seq 50); do [ -s "$1/ca.pem" ] && return; sleep 0.1; done
	fail "alertsink did not start; see $1/sink.log"
}
start_hooks() { # start_hooks DIR: the webhooks' receiver
	"$BIN/alertsink" -out "$1/got.jsonl" -http 127.0.0.1:18090 -secret "$(cat "$1/secret")" >> "$1/sink.log" 2>&1 & HOOK_PID=$!
	for i in $(seq 50); do curl -s -o /dev/null http://127.0.0.1:18090/ && return; sleep 0.1; done
	fail "the webhooks' alertsink did not start; see $1/sink.log"
}
start_alerts() { # start_alerts DIR
	mkdir -p -m 750 "$1/state"
	"$BIN/ids-alerts" -config "$1/machine.json" -state "$1/state" >> "$1/ids-alerts.log" 2>&1 & ALERTS_PID=$!
	# At the first start it takes its places at the end of the files, and
	# writes the state file: an alert written before that is not its.
	for i in $(seq 100); do [ -s "$1/state/state.json" ] && break; sleep 0.1; done
	sleep 0.5
	kill -0 "$ALERTS_PID" 2>/dev/null || fail "ids-alerts stopped; see $1/ids-alerts.log"
}

alerts_lab() {
	local A=$LAB/alerts outage=${OUTAGE:-600} failed=0 t0 t1 minute
	say "alerts: the live alerts to syslog (TLS, TCP with CEF, UDP), a SIEM that hangs and three signed webhooks; outages of $outage s"
	[ "$outage" -ge 60 ] || fail "OUTAGE must be 60 s or more"
	rm -rf "$A"; mkdir -p "$A"
	python3 - "$REPO" "$A" <<'PY'
import base64, json, os, sys
repo, a = sys.argv[1], sys.argv[2]
secret = "whsec_" + base64.b64encode(os.urandom(32)).decode()
marker = os.urandom(8).hex()
open(os.path.join(a, "secret"), "w").write(secret)
open(os.path.join(a, "marker"), "w").write(marker)
path = {n: f"/hooks/{n}-{marker}" for n in ("hook", "hook-30", "hook-aged")}
hook = lambda name, **more: dict({"name": name, "kind": "webhook", "shown_as": "http://127.0.0.1:18090/\u2026"}, **more)
m = {"format": 1, "policy": os.path.join(repo, "configs", "csic-shop.json"), "rule_sets": repo,
     "records": {"dir": os.path.join(a, "records"), "max_file_mb": 1, "keep_files": 1000},
     "alerts": {"hostname": "ids-lab", "dashboard_url": "https://ids.example.org:8443", "secrets": os.path.join(a, "secrets.json"),
                "destinations": [
                    {"name": "siem-tls", "kind": "syslog", "address": "localhost:16514", "ca_file": os.path.join(a, "ca.pem")},
                    {"name": "siem-cef", "kind": "syslog", "address": "127.0.0.1:16515", "transport": "tcp", "format": "cef", "heartbeat_minutes": 1},
                    {"name": "siem-udp", "kind": "syslog", "address": "127.0.0.1:16516", "transport": "udp"},
                    {"name": "siem-stuck", "kind": "syslog", "address": "127.0.0.1:16517", "transport": "tcp"},
                    hook("hook", per_minute=0), hook("hook-30"), hook("hook-aged", per_minute=0, max_age_minutes=5)]}}
json.dump(m, open(os.path.join(a, "machine.json"), "w"), indent=2)
sec = {"schema": 1, "destinations": {n: {"url": "http://127.0.0.1:18090" + p, "signing_secrets": [secret]} for n, p in path.items()}}
fd = os.open(os.path.join(a, "secrets.json"), os.O_WRONLY | os.O_CREAT, 0o600)
os.write(fd, json.dumps(sec).encode()); os.close(fd)
dests = {"siem-tls": {"via": "tls", "max_bytes": 8192}, "siem-cef": {"via": "tcp", "max_bytes": 8192},
         "siem-udp": {"via": "udp", "max_bytes": 1452, "lossy": True}, "siem-stuck": {"via": "hang", "max_bytes": 8192, "ignore": True},
         "hook": {"via": "http", "path": path["hook"], "max_bytes": 20480},
         "hook-30": {"via": "http", "path": path["hook-30"], "max_bytes": 20480, "limit": 30},
         "hook-aged": {"via": "http", "path": path["hook-aged"], "max_bytes": 20480, "max_age": 5}}
json.dump(dests, open(os.path.join(a, "dests.json"), "w"), indent=2)
PY
	check() { python3 "$REPO/lab/alerts-check.py" "$A/records" "$A/got.jsonl" "$A/dests.json" "$@"; }
	caught_up() { # caught_up SECONDS: until every destination has every alert
		for i in $(seq "$1"); do check complete && return 0; sleep 1; done
		echo "   FAILED: not every alert arrived within $1 s"; failed=1
	}
	# flushed T: until ids-live has written its gap records of the
	# requests before T; it writes them once a minute, with its counts.
	flushed() {
		for i in $(seq 75); do check flushed --after "$1" && return 0; sleep 1; done
		echo "   FAILED: ids-live wrote no counts within 75 s"; failed=1
	}
	now() { date -u +%Y-%m-%dT%H:%M:%S.%NZ; }
	rotated() { ls "$A/records"/records-*.jsonl 2>/dev/null | wc -l; }
	start_sink "$A"; start_hooks "$A"
	"$BIN/ids-alerts" -check -config "$A/machine.json" > "$A/check.txt" 2>&1 || { cat "$A/check.txt"; fail "ids-alerts -check"; }
	start_app; start_caddy; start_live "$A/records" "$A/machine.json"; wait_copier
	start_alerts "$A"

	say "1. the 396 CSIC requests through Caddy: every alert once, within 5 s, 2 s at the median"
	t0=$(now)
	replay -addr localhost:8080 $(FILES) > /dev/null || fail "replay"
	# The limited webhook's summary goes when its minute is over.
	caught_up 90
	check report --since "$t0" --delay siem-tls,siem-cef,hook,hook-aged || failed=1

	say "2. ids-alerts stopped for $outage s while requests come and the record files rotate"
	local before
	before=$(rotated)
	stop "$ALERTS_PID"; ALERTS_PID=""
	replay -addr localhost:8080 -keepalive -repeat 3 "$CSIC/csic-validation-anomalous.json" "$CSIC/csic-test-anomalous.json" > /dev/null || fail "replay"
	sleep $((outage - outage / 5))
	replay -addr localhost:8080 "$CSIC/csic-test-anomalous.json" > /dev/null || fail "replay"
	sleep $((outage / 5))
	echo "   record files rotated while it was stopped: $(($(rotated) - before))"
	start_alerts "$A"
	caught_up 120
	if [ "$outage" -gt 330 ]; then check report --expect-not-sent hook-aged || failed=1; else check report || failed=1; fi

	say "3. the webhooks' receiver down for $outage s"
	stop "$HOOK_PID"; HOOK_PID=""
	replay -addr localhost:8080 "$CSIC/csic-test-anomalous.json" > /dev/null || fail "replay"
	sleep $((outage / 2))
	replay -addr localhost:8080 "$CSIC/csic-validation-anomalous.json" > /dev/null || fail "replay"
	sleep $((outage - outage / 2))
	start_hooks "$A"
	# A failed destination waits at most 5 minutes between tries.
	caught_up 360
	if [ "$outage" -gt 330 ]; then check report --failing hook,hook-30,hook-aged || failed=1; else check report || failed=1; fi

	# One at a time: 8 at a time are about 3,000 a second, more than
	# ids-live's 2 workers analyse, and its queue drops the rest (T7); the
	# storm is of alerts, so every request of it must be analysed.
	say "4. a storm: the anomalous requests 32 times over, one at a time, in one minute (at least 1,000 alerts, every request analysed)"
	sleep $(((60 - 10#$(date +%S)) % 60 + 1))
	t0=$(now); minute=$(date -u +%Y-%m-%dT%H:%M:00Z)
	replay -addr localhost:8080 -keepalive -repeat 32 -parallel 1 "$CSIC/csic-validation-anomalous.json" "$CSIC/csic-test-anomalous.json" || fail "replay"
	caught_up 120
	flushed "$(now)"
	check report --since "$t0" --storm "$minute" || failed=1
	local hwm
	hwm=$(awk '/VmHWM/ {print $2}' /proc/"$ALERTS_PID"/status)
	echo "   ids-alerts used at most $((hwm / 1024)) MB ($hwm kB) since it started again in step 2"
	[ "$hwm" -le 30720 ] || { echo "   FAILED: more than 30 MB"; failed=1; }

	say "5. the requests' time through Caddy, 396 requests x 10, 8 at a time, ids-alerts stopped and sending; the CPU seconds each program used meanwhile"
	# cpu PID...: the CPU seconds the processes used so far.
	cpu() { for p in "$@"; do awk '{printf "%.2f ", ($14 + $15) / 100}' /proc/"$p"/stat; done; }
	# Started again, ids-alerts first sends the alerts of the round it was
	# stopped for: the round sending is measured once it has, so it holds
	# only its own alerts (until 9 December 2026 it held part of both). After
	# each round, ids-live's gap records of it are waited for: they come
	# once a minute, and a gap record of two rounds would count in both.
	local c0 c1 r0 t1 rounds=""
	for round in 1 2; do
		for state in stopped sending; do
			if [ $state = stopped ]; then stop "$ALERTS_PID"; ALERTS_PID=""; else start_alerts "$A"; caught_up 120; fi
			c0=$(cpu "$CADDY_PID" "$APP_PID" "$LIVE_PID" "$SINK_PID" "$HOOK_PID" ${ALERTS_PID:+"$ALERTS_PID"})
			r0=$(now)
			printf "   ids-alerts %s: " $state; replay -addr localhost:8080 -keepalive -repeat 10 -parallel 8 $(FILES)
			sleep 3
			t1=$(now)
			rounds="$rounds $state,$r0,$t1"
			c1=$(cpu "$CADDY_PID" "$APP_PID" "$LIVE_PID" "$SINK_PID" "$HOOK_PID" ${ALERTS_PID:+"$ALERTS_PID"})
			python3 -c 'import sys; a, b = sys.argv[1].split(), sys.argv[2].split(); n = ["caddy", "testapp", "ids-live", "syslog receivers", "webhook receiver", "ids-alerts"]
print("      CPU seconds, during the replay and 3 s after:", ", ".join(f"{n[i]} {float(b[i]) - float(a[i]):.2f}" for i in range(len(a))))' "$c0" "$c1"
			flushed "$t1"
		done
	done
	caught_up 300
	# 8 at a time are more than ids-live's 2 workers analyse, and its queue
	# drops the rest (T7): how many of each round's requests it did not
	# analyse, from the gap records, with ids-alerts stopped and sending.
	local r
	for r in $rounds; do
		IFS=, read -r state r0 t1 <<<"$r"
		echo "   ids-alerts $state: not analysed of the 3960, from the gap records: $(check gaps --since "$r0" --until "$t1")"
	done
	check report || failed=1

	say "6. the secrets: the webhooks' addresses and the signing secret, looked for where ids-alerts and ids-live write"
	local where
	for secret in "$(cat "$A/marker")" "$(cut -c7- "$A/secret")"; do
		where=$(grep -rlF -- "$secret" "$A/ids-alerts.log" "$A/check.txt" "$A/state" "$A/records" "$LAB/ids-live.log" 2>/dev/null)
		[ -z "$where" ] || { echo "   FAILED: a secret in $where"; failed=1; }
	done
	echo "   searched $(ls "$A/state" | wc -l) state files, $(ls "$A/records" | wc -l) record files and the logs"
	echo "   the stuck SIEM's state: $(python3 -c 'import json,sys; d=json.load(open(sys.argv[1]))["destinations"]["siem-stuck"]; d.pop("recent",None); d.pop("place",None); print(json.dumps(d)[:600])' "$A/state/state.json")"
	stop_all
	[ "$failed" = 0 ] && say "alerts: all as expected" || say "alerts: NOT as expected"
	return $failed
}

# rsyslog, the real one (section 13, item 5): every alert of the last
# alerts scenario sent again, over TLS (JSON), TCP (CEF) and UDP (JSON), to
# rsyslog in a container made from the install plan's Fedora test image,
# with lab/rsyslog-ids.conf. rsyslog, its TLS module and mmjsonparse are
# installed in the container, never on this machine; the container stays,
# stopped, for the next run.
RSYSLOG_CT=ids-rsyslog
pm() {
	if [ -n "$HOME_XDG_DATA" ]; then XDG_DATA_HOME=$HOME_XDG_DATA podman "$@"; else env -u XDG_DATA_HOME podman "$@"; fi
}
rsyslog_lab() {
	local R=$LAB/rsyslog failed=0
	[ -d "$LAB/alerts/records" ] || fail "run lab.sh alerts first: its records are sent again"
	if ! pm container exists $RSYSLOG_CT; then
		pm run -d --name $RSYSLOG_CT --network host localhost/ids-test-fedora sleep infinity > /dev/null || fail "pm run"
	fi
	pm start $RSYSLOG_CT > /dev/null || fail "pm start"
	pm exec $RSYSLOG_CT rpm -q rsyslog-gnutls rsyslog-mmjsonparse openssl > /dev/null 2>&1 ||
		pm exec $RSYSLOG_CT dnf install -y -q rsyslog rsyslog-gnutls rsyslog-mmjsonparse openssl > /dev/null || fail "dnf install in the container"
	say "rsyslog: $(pm exec $RSYSLOG_CT rpm -q rsyslog) in the container $RSYSLOG_CT; the alerts of the alerts scenario over TLS, TCP and UDP"
	rm -rf "$R"; mkdir -p "$R/records"
	pm cp "$REPO/lab/rsyslog-ids.conf" $RSYSLOG_CT:/etc/rsyslog-ids.conf || fail "pm cp"
	pm exec $RSYSLOG_CT bash -c '
		set -e
		mkdir -p /etc/rsyslog-ids /var/log/ids-alerts /var/lib/rsyslog
		cd /etc/rsyslog-ids
		if [ ! -s cert.pem ]; then
			openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj "/CN=ids lab rsyslog CA" \
				-addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign -keyout ca-key.pem -out ca.pem 2>/dev/null
			openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=localhost" -keyout key.pem -out req.csr 2>/dev/null
			openssl x509 -req -in req.csr -CA ca.pem -CAkey ca-key.pem -CAcreateserial -days 30 -out cert.pem \
				-extfile <(printf "subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature") 2>/dev/null
			chmod 600 key.pem ca-key.pem
		fi
		[ -s /run/rsyslog-ids.pid ] && kill "$(cat /run/rsyslog-ids.pid)" 2>/dev/null && sleep 1 || true
		rm -f /var/log/ids-alerts/got.jsonl
		rsyslogd -N1 -f /etc/rsyslog-ids.conf > /dev/null
		rsyslogd -f /etc/rsyslog-ids.conf -i /run/rsyslog-ids.pid' || fail "rsyslog in the container"
	pm cp $RSYSLOG_CT:/etc/rsyslog-ids/ca.pem "$R/ca.pem" || fail "pm cp"
	python3 - "$R" "$REPO" <<'PY'
import json, os, sys
r, repo = sys.argv[1], sys.argv[2]
d = lambda name, **kw: dict({"name": name, "kind": "syslog", "max_age_minutes": 1440}, **kw)
m = {"format": 1, "policy": os.path.join(repo, "configs", "csic-shop.json"), "rule_sets": repo,
     "records": {"dir": os.path.join(r, "records"), "keep_files": 1000},
     "alerts": {"hostname": "ids-lab", "dashboard_url": "https://ids.example.org:8443", "secrets": os.path.join(r, "secrets.json"), "destinations": [
         d("rs-tls", address="localhost:36514", ca_file=os.path.join(r, "ca.pem")),
         d("rs-tcp", address="127.0.0.1:36515", transport="tcp", format="cef"),
         d("rs-udp", address="127.0.0.1:36516", transport="udp")]}}
json.dump(m, open(os.path.join(r, "machine.json"), "w"), indent=2)
fd = os.open(os.path.join(r, "secrets.json"), os.O_WRONLY | os.O_CREAT, 0o600)
os.write(fd, b'{"schema": 1, "destinations": {}}'); os.close(fd)
PY
	# ids-alerts takes its places at the end of an empty folder; the
	# records come after, all at once.
	start_alerts "$R"
	cat $(ls "$LAB/alerts/records"/records-*.jsonl 2>/dev/null | sort) "$LAB/alerts/records/records.jsonl" > "$R/records/records.jsonl"
	local want got
	want=$(grep -c '"alert":true' "$R/records/records.jsonl")
	for i in $(seq 240); do
		got=$(pm exec $RSYSLOG_CT grep -c '"input": *"tls"' /var/log/ids-alerts/got.jsonl 2>/dev/null)
		[ "${got:-0}" -ge "$want" ] && break
		sleep 1
	done
	sleep 3
	stop "$ALERTS_PID"; ALERTS_PID=""
	pm exec $RSYSLOG_CT bash -c 'kill "$(cat /run/rsyslog-ids.pid)"; rm -f /run/rsyslog-ids.pid'
	pm cp $RSYSLOG_CT:/var/log/ids-alerts/got.jsonl "$R/got.jsonl" || fail "pm cp"
	pm stop -t 2 $RSYSLOG_CT > /dev/null
	python3 - "$R" <<'PY' || failed=1
import collections, glob, json, os, re, sys
r = sys.argv[1]
live, alerts = set(), {}
for line in open(os.path.join(r, "records", "records.jsonl")):
    x = json.loads(line)
    if x["type"] == "start" and (x.get("input") or {}).get("kind") == "live":
        live.add(x["run"])
    elif x["type"] == "request" and x.get("alert") and x["run"] in live:
        alerts[x["id"]] = x["time"]
got = collections.defaultdict(list)
for line in open(os.path.join(r, "got.jsonl")):
    g = json.loads(line)
    got[g["input"]].append(g)
ok = True
print(f"  the records hold {len(alerts)} alerts of live runs")
for inp in ("tls", "tcp", "udp"):
    lines = got[inp]
    bad = []
    ids = collections.Counter()
    for g in lines:
        if g["hostname"] != "ids-lab" or g["app"] != "ids" or 'sequenceId="' not in g["sd"]:
            bad.append("header: " + json.dumps({k: g[k] for k in ("hostname", "app", "msgid", "sd")}))
        if inp == "tcp":
            m = re.search(r"externalId=(\S+)", g["msg"])
            if not g["msg"].startswith("CEF:0|ids-system|ids|") or not m or "cs3=https://ids.example.org:8443/" not in g["msg"]:
                bad.append("a CEF line cut or wrong: " + g["msg"][-80:])
                continue
            if g["msgid"] == "alert":
                ids[m.group(1)] += 1
        else:
            if g["parsed"] != "OK" or g["schema"] != "1" or g["type"] != g["msgid"]:
                bad.append(f"not parsed by mmjsonparse ({g['parsed']}), {len(g['msg'])} bytes: {g['msg'][-60:]}")
                continue
            if g["type"] == "alert":
                ids[g["id"]] += 1
    missing = [i for i in alerts if i not in ids]
    strange = [i for i in ids if i not in alerts]
    twice = sum(1 for c in ids.values() if c > 1)
    longest = max((len(g["msg"]) for g in lines), default=0)
    shortened = collections.Counter(g.get("shortened") for g in lines if g.get("shortened"))
    print(f"  {inp}: {len(lines)} messages; {len(ids)} of {len(alerts)} alerts, {twice} more than once, {len(missing)} missing; "
          f"{len(bad)} not read right; the longest MSG {longest} bytes; made smaller: {dict(shortened)}")
    for b in bad[:3]:
        print("    " + b)
    if bad or twice or strange or (missing and inp != "udp"):
        ok = False
        print("    FAILED")
    elif missing:
        print(f"    UDP is best effort: {len(missing)} lost")
print("  all as expected" if ok else "  NOT as expected")
sys.exit(0 if ok else 1)
PY
	[ "$failed" = 0 ] && say "rsyslog: all as expected" || say "rsyslog: NOT as expected"
	return $failed
}

# The ML layer (stage 11 of docs/ml/build-plan-ml-layer.md): the 396 CSIC
# requests offline and through Caddy with lorica 6 on give the same
# records, the ML section included; then the requests' time through Caddy
# and ids-live's CPU, with the layer off and on.
ml_lab() {
	local M=$LAB/ml failed=0
	rm -rf "$M"; mkdir -p "$M"
	# mlfound DIR: what the ML layer found in a folder's request records.
	mlfound() {
		python3 - "$1" <<'PY'
import json, sys, os, collections
n = ml = found = alerts = only = 0; rules = collections.Counter()
for l in open(os.path.join(sys.argv[1], "records.jsonl")):
    r = json.loads(l)
    if r["type"] != "request": continue
    n += 1
    if "ml" not in r: continue
    ml += 1
    fb, ab = r.get("found_by") or [], r.get("alert_by") or []
    found += "ml" in fb; alerts += "ml" in ab; only += ab == ["ml"]
    for h in r["ml"].get("rules") or []: rules[h["rule"]] += 1
print(f"   {n} request records, {ml} with an ml section; found by ml {found}, alert by ml {alerts}, by ml alone {only}; side rules {dict(rules)}")
PY
	}
	# analysed DIR: how many requests ids-live analysed, from the counts.
	analysed() {
		python3 - "$1" <<'PY'
import json, sys, os
n = 0
for l in open(os.path.join(sys.argv[1], "records.jsonl")):
    r = json.loads(l)
    if r["type"] == "counts": n += r["analysed"]
print(n)
PY
	}
	cpu() { awk '{printf "%.2f", ($14 + $15) / 100}' /proc/"$1"/stat; }

	say "ML 1: equality with lorica 6 on, in alert mode: the 396 CSIC requests, offline and through Caddy, the ML section included"
	"$BIN/ids-offline" -config "$LAB/csic-ml.json" -requests "$CSIC" -summary -records "$M/offline" | tail -n 4
	start_app; start_caddy; start_live "$M/live" "$LAB/csic-ml.json"; wait_copier
	replay -addr localhost:8080 $(FILES) || fail "replay"
	sleep 1
	stop "$LIVE_PID"; LIVE_PID=""
	tail -n 1 "$LAB/ids-live.log"
	"$BIN/compare" "$M/offline" "$M/live" || failed=1
	echo "   offline:"; mlfound "$M/offline"
	echo "   live:"; mlfound "$M/live"

	say "ML 2: the requests' time through Caddy, 396 requests x 10, kept connections, the ML layer off and on, twice; ids-live's CPU during the replay and 3 s after"
	local par round state conf c0 c1 n
	for par in 1 8; do
		echo "-- $par at a time"
		for round in 1 2; do
			for state in off on; do
				if [ $state = off ]; then conf=$LAB/csic-live.json; else conf=$LAB/csic-ml.json; fi
				start_live "$M/speed-$par-$round-$state" "$conf"; wait_copier
				c0=$(cpu "$LIVE_PID")
				printf "   ML %-3s " $state; replay -addr localhost:8080 -keepalive -repeat 10 -parallel $par $(FILES)
				sleep 3
				c1=$(cpu "$LIVE_PID")
				stop "$LIVE_PID"; LIVE_PID=""
				n=$(analysed "$M/speed-$par-$round-$state")
				python3 -c 'import sys; c = float(sys.argv[2]) - float(sys.argv[1]); n = int(sys.argv[3]); print(f"      ids-live: {c:.2f} CPU seconds for {n} requests analysed, {1000 * c / max(n, 1):.3f} ms each")' "$c0" "$c1" "$n"
			done
		done
	done
	stop_all
	return $failed
}

[ $# -gt 0 ] || { sed -n '2,20p' "$0"; exit 2; }
for s in "$@"; do
	case $s in
	build) build ;;
	equality) equality ;;
	timing) timing ;;
	overload) overload ;;
	stopstart) stopstart ;;
	tls) tls_ip ;;
	responses) responses ;;
	leaks) leaks ;;
	alerts) alerts_lab ;;
	rsyslog) rsyslog_lab ;;
	ml) ml_lab ;;
	*) echo "unknown: $s"; exit 2 ;;
	esac
done
