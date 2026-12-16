"""Write Lorica's deserialization-rule answers on its whole data, for tools/ml-check.

Lorica's score files hold the model's score, the top field and the path rule of every request,
but not the deserialization rule's answer: this script adds it, from Lorica's own
deser_rules.request_scan on the same field lists. The sources are the validation and injected
test requests of training-set-v6 and the six test sets.

Output (gzip, JSON lines): one line per request with an alarm,
    {"src": "csic-2010", "id": "<sample_id>", "deser": [location, name, format, check, decoding]}
and one line per source, {"src": "csic-2010", "requests": n, "alarms": k}.

The output holds values of test sets that have no licence (CSIC 2010, ECML/PKDD 2007, ATRDF):
keep it on this machine and never commit it.

Run with Lorica's venv, isolated (about 10 minutes on 4 cores):
    /home/esip/Documents/ids-model/.venv/bin/python -I tools/ml-export/rules_dump.py \
        --lorica /home/esip/Documents/ids-model --out <scratch>/deser.jsonl.gz
"""

from __future__ import annotations

import argparse
import gzip
import json
import multiprocessing
import sys
import time
from pathlib import Path

PYTHON = "3.14.3"
SETS = ["csic-2010", "srbh-2020", "ecml-pkdd-2007", "modsec-logs", "modsec-wp", "atrdf"]
BATCH = 2000

dr = None


def init(lorica: str):
    global dr
    sys.path.insert(0, str(Path(lorica) / "scripts"))
    import deser_rules  # noqa: E402

    dr = deser_rules


def scan(batch):
    src, items = batch
    out = []
    for rid, fields in items:
        alarm, _ = dr.request_scan(fields)
        if alarm:
            out.append({"src": src, "id": rid, "deser": list(alarm)})
    return src, len(items), out


def batches(lorica: Path):
    sys.path.insert(0, str(lorica / "scripts"))
    import common_format as cf  # noqa: E402
    import evaluate_model as em  # noqa: E402

    model = lorica / "data/processed/model/training-set-v6"
    for src, name in (("val", "val-requests"), ("test", "test-requests")):
        items = []
        for r in cf.read_jsonl(model / f"{name}.jsonl.gz"):
            items.append((r["request_id"], r["fields"]))
            if len(items) == BATCH:
                yield src, items
                items = []
        if items:
            yield src, items
    for src in SETS:
        items = []
        for sid, fields in em.iter_requests(cf.COMMON_DIR / f"{src}-fields-v1" / "fields.jsonl.gz"):
            items.append((sid, fields))
            if len(items) == BATCH:
                yield src, items
                items = []
        if items:
            yield src, items


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lorica", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--workers", type=int, default=4)
    args = ap.parse_args()
    if sys.version.split()[0] != PYTHON:
        sys.exit(f"Python {PYTHON} is needed (this is {sys.version.split()[0]})")
    lorica = args.lorica.resolve()
    t0 = time.time()
    counts, alarms = {}, {}
    with gzip.open(args.out, "wt", encoding="utf-8") as fh, \
            multiprocessing.Pool(args.workers, initializer=init, initargs=(str(lorica),)) as pool:
        for src, n, out in pool.imap_unordered(scan, batches(lorica), chunksize=1):
            counts[src] = counts.get(src, 0) + n
            alarms[src] = alarms.get(src, 0) + len(out)
            for rec in out:
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        for src in counts:
            fh.write(json.dumps({"src": src, "requests": counts[src], "alarms": alarms[src]}) + "\n")
    for src in counts:
        print(f"{src}: {counts[src]:,} requests, {alarms[src]:,} alarms", file=sys.stderr)
    print(f"{time.time() - t0:.0f} s", file=sys.stderr)


if __name__ == "__main__":
    main()
