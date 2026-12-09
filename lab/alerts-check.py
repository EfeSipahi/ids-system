#!/usr/bin/env python3
"""The checks of lab.sh alerts (docs/alerts/development-plan-alerts-out.md,
section 15): what each destination got, from alertsink's lines, against the
live runs' alerts in the record files.

  alerts-check.py RECORDS GOT DESTS report [--since T] [--until T] [--storm T]
  alerts-check.py RECORDS GOT DESTS complete
  alerts-check.py RECORDS GOT DESTS gaps --since T --until T
  alerts-check.py RECORDS GOT DESTS flushed --after T

DESTS is a JSON file: {name: {"via": "tls"|"tcp"|"udp"|"http", "path": a
webhook's path, "max_bytes": n, "limit": per_minute, "max_age": minutes,
"lossy": true for UDP}}. "complete" exits 0 once every destination has
every alert, sent one by one or counted in a summary or a not_sent event.
"report" prints, per destination, what it got, and exits 1 on a failed
check. --since and --until bound the alerts whose delay is measured;
--storm names the minute of the storm, for the limit's check; a request
of that minute not analysed (a gap record) fails it. "gaps" prints how many
requests of the live input were not analysed between two times. ids-live
writes its gap records once a minute, with its counts: "flushed" exits 0
once it has written counts that end after T, so that the gaps of the
requests before T are in the files.
"""
import collections
import glob
import json
import os
import re
import statistics
import sys
from datetime import datetime, timezone


def when(s):
    """An RFC 3339 time with up to nanoseconds, as a datetime."""
    m = re.match(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)$", s)
    if not m:
        raise ValueError("not a time: " + s)
    frac = (m.group(2) or "0")[:6].ljust(6, "0")
    zone = "+00:00" if m.group(3) == "Z" else m.group(3)
    return datetime.fromisoformat(f"{m.group(1)}.{frac}{zone}")


def live_alerts(d):
    """id -> time of every alert of a live run in the record files."""
    files = sorted(glob.glob(os.path.join(d, "records-*.jsonl"))) + [os.path.join(d, "records.jsonl")]
    live, out = set(), {}
    for f in files:
        if not os.path.exists(f):
            continue
        for line in open(f):
            r = json.loads(line)
            if r["type"] == "start" and (r.get("input") or {}).get("kind") == "live":
                live.add(r["run"])
            elif r["type"] == "request" and r.get("alert") and r["run"] in live:
                out[r["id"]] = when(r["time"])
    return out, len(files) - 1


def gaps(d):
    """(from, to, missed, reason) of every gap record in the record files."""
    out = []
    for f in glob.glob(os.path.join(d, "records*.jsonl")):
        for line in open(f):
            r = json.loads(line)
            if r["type"] == "gap":
                out.append((when(r["from"]), when(r["to"]), r["missed"], r["reason"]))
    return out


def flushed(d, after):
    """Whether a counts record ends after the time after."""
    for f in glob.glob(os.path.join(d, "records*.jsonl")):
        for line in open(f):
            r = json.loads(line)
            if r["type"] == "counts" and when(r["to"]) > after:
                return True
    return False


def missed_between(d, since, until):
    """How many requests were not analysed between since and until, by reason."""
    n = collections.Counter()
    for f, t, m, reason in gaps(d):
        if t >= since and f <= until:
            n[reason] += m
    return n


def received(path, dests):
    """name -> the lines alertsink wrote for that destination."""
    by = collections.defaultdict(list)
    for line in open(path) if os.path.exists(path) else []:
        g = json.loads(line)
        for name, d in dests.items():
            if g["via"] == d["via"] and (g["via"] != "http" or g.get("path") == d.get("path")):
                by[name].append(g)
    return by


def minute(t):
    return t.replace(second=0, microsecond=0)


def account(alerts, lines, name):
    """What a destination did with the alerts: sent once, sent twice,
    counted in a summary, counted as not sent, missing. A not_sent event
    counts for the destination it names, which gets it too."""
    sent = collections.Counter(g["id"] for g in lines if g.get("type") == "alert")
    summed = sum(g.get("alerts", 0) for g in lines if g.get("type") == "summary")
    not_sent = sum(g.get("not_sent", 0) for g in lines
                   if g.get("type") == "health" and g.get("check") == "not_sent" and g.get("destination") == name)
    missing = [i for i in alerts if i not in sent]
    return sent, summed, not_sent, missing


def complete(alerts, by, dests):
    for name, d in dests.items():
        if d.get("ignore"):
            continue
        sent, summed, not_sent, missing = account(alerts, by[name], name)
        if d.get("lossy"):
            continue
        if len(missing) > summed + not_sent:
            return False
    return True


def report(alerts, by, dests, since, until, storm, failing):
    ok = True
    def bad(msg):
        nonlocal ok
        ok = False
        print("    FAILED: " + msg)
    print(f"  the records hold {len(alerts)} alerts of live runs")
    if storm:
        # Check 3 of the plan's section 15: a storm of 1,000 alerts in a minute.
        n = sum(1 for t in alerts.values() if minute(t) == minute(when(storm)))
        print(f"  the storm's minute holds {n} alerts")
        if n < 1000:
            bad(f"the storm is {n} alerts, fewer than 1,000")
        m = minute(when(storm))
        lost = missed_between(RECORDS, m, m.replace(second=59, microsecond=999999))
        if lost:
            bad(f"requests of the storm's minute not analysed: {dict(lost)}")
    for name, d in dests.items():
        lines = by[name]
        sent, summed, not_sent, missing = account(alerts, lines, name)
        invalid = [g for g in lines if not g.get("valid")]
        over = [g for g in lines if g["size"] > d["max_bytes"]]
        print(f"  {name} ({d['via']}{' ' + d['path'].split('-')[0] if d.get('path') else ''}): {len(lines)} messages; "
              f"{len(sent)} of {len(alerts)} alerts sent one by one, {sum(1 for c in sent.values() if c > 1)} of them more than once; "
              f"{summed} counted in summaries, {not_sent} in not_sent events, {len(missing)} not sent")
        if d.get("ignore"):
            print("    (a destination that never reads: what it got is not checked)")
            continue
        types = collections.Counter(g.get("type") for g in lines)
        print(f"    by type: {dict(types)}; largest {max((g['size'] for g in lines), default=0)} bytes of at most {d['max_bytes']}; "
              f"made smaller: {dict(collections.Counter(g.get('shortened') for g in lines if g.get('shortened')))}")
        sigs = collections.Counter(g.get("sig") for g in lines if g["via"] == "http")
        if sigs:
            print(f"    signatures: {dict(sigs)}")
            if set(sigs) != {"ok"}:
                bad("a webhook not signed right")
        if invalid:
            bad(f"{len(invalid)} messages that don't parse, first: {invalid[0].get('problem')}")
        strange = [i for i in sent if i not in alerts]
        if strange:
            bad(f"{len(strange)} alerts that are not alerts of a live run in the records, first {strange[0]}")
        if over:
            bad(f"{len(over)} messages over {d['max_bytes']} bytes")
        if d["via"] == "tls" or d["via"] == "tcp":
            seqs = [g["seq"] for g in lines]
            # The sequence starts again from 1 when ids-alerts starts again.
            if any(b != a + 1 and b != 1 for a, b in zip(seqs, seqs[1:])):
                bad("sequenceId skips")
        if d.get("lossy"):
            print(f"    UDP is best effort: {len(missing)} of {len(alerts)} lost on the way, not checked")
        else:
            dup = sum(1 for c in sent.values() if c > 1)
            if dup:
                bad(f"{dup} alerts sent more than once")
            if len(missing) != summed + not_sent:
                bad(f"{len(missing)} alerts not sent one by one, but {summed + not_sent} counted")
        if d.get("limit"):
            per = collections.Counter(minute(alerts[i]) for i in sent if i in alerts)
            if per and max(per.values()) > d["limit"]:
                bad(f"{max(per.values())} alerts sent in one minute, past the limit of {d['limit']}")
            if storm:
                m = minute(when(storm))
                n = sum(1 for t in alerts.values() if minute(t) == m)
                got = sum(1 for i in sent if i in alerts and minute(alerts[i]) == m)
                sums = [g for g in lines if g.get("type") == "summary" and g.get("from") and minute(when(g["from"])) == m]
                counted = sum(g["alerts"] for g in sums)
                print(f"    the storm's minute: {n} alerts; {got} sent one by one, {len(sums)} summary counting {counted}")
                if got != min(n, d["limit"]) or got + counted != n or len(sums) != (1 if n > d["limit"] else 0):
                    bad("the storm's minute is not the limit and one summary of the rest")
        health = [g for g in lines if g.get("type") == "health"]
        seen = collections.Counter(" ".join(x for x in (g.get("check"), g.get("state"), g.get("destination")) if x) for g in health)
        if seen:
            print(f"    health events: {dict(sorted(seen.items()))}")
        if d.get("expect_not_sent") and not_sent == 0:
            bad("no not_sent event after an outage longer than its age limit")
        for other in failing:
            if other == name or d.get("lossy"):
                continue
            for state in ("began", "ended"):
                if seen[f"destination_failing {state} {other}"] != 1:
                    bad(f"destination_failing {state} for {other}: {seen[f'destination_failing {state} {other}']} events, not 1")
        beats = sorted(when(g["at"]) for g in lines if g.get("type") == "heartbeat")
        if beats:
            gaps = [(b - a).total_seconds() for a, b in zip(beats, beats[1:])]
            print(f"    heartbeats: {len(beats)}" + (f", {min(gaps):.1f} to {max(gaps):.1f} s apart" if gaps else ""))
        if since:
            lo, hi = when(since), when(until) if until else datetime.max.replace(tzinfo=timezone.utc)
            delays = sorted((when(g["at"]) - alerts[g["id"]]).total_seconds() for g in lines
                            if g.get("type") == "alert" and g["id"] in alerts and lo <= alerts[g["id"]] < hi)
            if delays:
                p95 = delays[min(len(delays) - 1, int(len(delays) * 0.95))]
                print(f"    delay after the record, {len(delays)} alerts: median {statistics.median(delays):.3f} s, "
                      f"95% {p95:.3f} s, most {delays[-1]:.3f} s")
                if d.get("delay") and (delays[-1] > 5 or statistics.median(delays) > 2):
                    bad("an alert later than 5 s, or a median over 2 s")
    return ok


def main():
    global RECORDS
    records, got, dests_file, mode = sys.argv[1:5]
    RECORDS = records
    opts = dict(zip(sys.argv[5::2], sys.argv[6::2]))
    if mode == "gaps":
        lost = missed_between(records, when(opts["--since"]), when(opts["--until"]))
        print(sum(lost.values()), dict(lost))
        return
    if mode == "flushed":
        sys.exit(0 if flushed(records, when(opts["--after"])) else 1)
    dests = json.load(open(dests_file))
    alerts, rotated = live_alerts(records)
    by = received(got, dests)
    if mode == "complete":
        sys.exit(0 if complete(alerts, by, dests) else 1)
    for flag in opts.get("--expect-not-sent", "").split(","):
        if flag in dests:
            dests[flag]["expect_not_sent"] = True
    for flag in opts.get("--delay", "").split(","):
        if flag in dests:
            dests[flag]["delay"] = True
    print(f"  record files: the current one and {rotated} rotated")
    failing = [x for x in opts.get("--failing", "").split(",") if x]
    ok = report(alerts, by, dests, opts.get("--since"), opts.get("--until"), opts.get("--storm"), failing)
    print("  all as expected" if ok else "  NOT as expected")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
