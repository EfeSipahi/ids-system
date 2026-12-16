"""Export Lorica's baseline-v6 model as a model package of the IDS (decision ML9).

The package is a folder (docs/ml/build-plan-ml-layer.md, section 6, and
docs/ml/development-plan-ml-layer.md, section 5.1):

    model.json        the manifest: engine, settings, threshold, rules, facts, file hashes
    weights.f32       the coefficients, little-endian float32
    path-rules.json   the sensitive-path patterns
    vectors.jsonl.gz  test vectors: Lorica's own answers, which the IDS must reproduce

model.joblib is a pickle, and loading a pickle runs code; it is loaded only after its
SHA-256 matches the one Lorica's manifest gives. The IDS itself never reads a pickle.

Run it with Lorica's Python, from the repository root:

    /home/esip/Documents/ids-model/.venv/bin/python -I tools/ml-export/export.py \\
        --lorica ../ids-model --out models/lorica-6
"""

from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import json
import os
import pickle
import random
import struct
import subprocess
import sys
from pathlib import Path

ENGINE = "ngram-logreg"
HISTOGRAM = {"from": -4, "to": 6, "width": 0.25}
SEED = 20261217


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_lorica(lorica: Path):
    sys.path.insert(0, str(lorica / "scripts"))
    global cf, mf, tm, sf, pr, dr
    import common_format as cf  # noqa: E402
    import model_features as mf  # noqa: E402
    import train_model as tm  # noqa: E402
    import split_fields as sf  # noqa: E402
    import path_rules as pr  # noqa: E402
    import deser_rules as dr  # noqa: E402


def load_model(lorica: Path):
    model_dir = lorica / "data/processed/model/baseline-v6"
    manifest = json.loads((model_dir / "manifest.json").read_text())
    want = next(o["sha256"] for o in manifest["outputs"] if o["path"] == "model.joblib")
    got = sha256(model_dir / "model.joblib")
    if got != want:
        sys.exit(f"model.joblib has SHA-256 {got}; Lorica's manifest gives {want}: not loaded")
    import joblib
    d = joblib.load(model_dir / "model.joblib")
    return d, got, manifest


def iter_jsonl_gz(path: Path):
    with gzip.open(path, "rt", encoding="utf-8") as f:
        for line in f:
            yield json.loads(line)


class Scorer:
    def __init__(self, d):
        self.model = d["model"]
        self.version = d["norm_version"]
        self.fv = d["feature_version"]
        self.min_chars = d["min_chars"]
        self.threshold = d["thresholds"]["C"]

    def pt(self, pairs):
        return mf.transform(pairs, version=self.version, feature_version=self.fv)

    def pairs(self, pairs):
        return [float(x) for x in self.model.decision_function(self.pt(pairs))] if pairs else []

    def requests(self, field_lists):
        """Score, top entry and rules of each request, as Lorica's main system."""
        table = tm.FieldTable(field_lists, self.min_chars, True, self.version, keep_names=True)
        s = table.pair_scores([self.model], self.pt)[0]
        best, top = table.request_scores(s)
        out = []
        for r, fields in enumerate(field_lists):
            b, j = float(best["C"][r]), int(top["C"][r])
            entry = None
            if j >= 0:
                loc, value = table.pairs[table.pid[j]]
                entry = {"loc": loc, "name": table.names[j], "b64": bool(table.kind[j] == 1), "value": value}
            alarm, _ = dr.request_scan(fields)
            deser = None
            if alarm:
                deser = dict(zip(("loc", "name", "format", "check", "decoding"), alarm))
            out.append({"score": None if j < 0 else b, "top": entry, "path": pr.request_match(fields), "deser": deser})
        return out


# -- field vectors -----------------------------------------------------------------------------

def field_kinds(loc, v):
    kinds = [f"loc:{loc}"]
    if any(ord(c) > 0x7F for c in v):
        kinds.append("non-ascii")
    if any(c.isspace() and c not in " \t\n\r\x0b\x0c" for c in v):
        kinds.append("unicode-space")
    if "\u0130" in v or "\u03a3" in v:
        kinds.append("dotted-i-sigma")
    if mf._PERCENT.search(v):
        kinds.append("percent")
        if any(v[i] == "%" and v[i + 1:i + 2] in tuple("89abcdefABCDEF") for i in range(len(v) - 2)):
            kinds.append("percent-high")
    if "%u" in v:
        kinds.append("percent-u")
    if mf._ENTITY.search(v):
        kinds.append("entity")
    if "+" in v:
        kinds.append("plus")
    if "\n" in v or "\r" in v:
        kinds.append("line-break")
    if len(v) > mf.MAX_CHARS:
        kinds.append("long")
    if 16 <= len(v) <= mf.B64_MAX_VALUE and mf._B64_TOKEN.search(v) and mf.base64_text(v) is not None:
        kinds.append("base64")
    if mf._SURROGATE.search(v):
        kinds.append("surrogate")
    if len(v.strip()) < 3:
        kinds.append("short")
    return kinds


def choose_fields(lorica: Path, rnd, per_kind=150, extra=1000):
    path = lorica / "data/processed/model/training-set-v6/val-requests.jsonl.gz"
    chosen, seen, counts, pool = [], set(), {}, []
    for n, req in enumerate(iter_jsonl_gz(path)):
        for f in req["fields"]:
            loc, v = f[0], f[2]
            key = (loc, v)
            if key in seen or len(v) > 6000:  # long enough to be cut; keeps the vectors small
                continue
            took = False
            for k in field_kinds(loc, v):
                if counts.get(k, 0) < per_kind:
                    counts[k] = counts.get(k, 0) + 1
                    took = True
            if took:
                seen.add(key)
                chosen.append(key)
            elif rnd.random() < 0.002:
                pool.append(key)
    rnd.shuffle(pool)
    added = 0
    for key in pool:
        if added >= extra:
            break
        if key not in seen:
            seen.add(key)
            chosen.append(key)
            added += 1
    extra_values = [
        ("query", "1' or '1'='1"), ("query", "istanbul hava durumu"), ("cookie", "(min-width: 1024px) and (max-aspect-ratio: 1/1)"),
        ("query", "\u0130STANBUL \u03a3\u0391\u03a3"), ("query", "%C3%28%E3%80A%u0130"), ("body-json", "a&#1;b &notit; &#x80;"),
        ("header", "x" * 5000), ("query", "a\u3000\u2028b  \t c\r\n d"), ("cookie", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0"),
        ("query", "rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcAUH2sHDFmDRAwACRgAKbG9hZEZhY3RvckkACXRocmVzaG9sZHhwP0AAAAAAAAx3CAAAABAAAAAA"),
    ]
    for key in extra_values:
        if key not in seen:
            seen.add(key)
            chosen.append(key)
    return chosen, counts


def field_vectors(scorer, fields):
    scores = scorer.pairs(fields)
    out = []
    for (loc, v), s in zip(fields, scores):
        norm, passes = mf.normalize_passes(v, scorer.version)
        b = mf.base64_text(v)
        out.append({"k": "field", "loc": loc, "v": v, "norm": norm, "passes": passes, "b64": b, "score": s})
    return out


# -- request vectors ---------------------------------------------------------------------------

# The request vectors hold whole requests, committed with the package, so they come only from the
# test sets whose licences allow that: SR-BH 2020 (CC0), the 30-day ModSecurity logs and ModSec-WP
# (CC-BY-4.0; credited in model.json's licences). CSIC 2010 and ECML/PKDD 2007 have no licence and
# ATRDF is for local use only: tools/ml-check compares all six sets in full on this machine
# without copying them anywhere.
SETS = ["srbh-2020", "modsec-logs", "modsec-wp"]


def request_kinds(req, fields):
    kinds = []
    ct = (cf.header_value(req["headers"], "content-type") or "").split(";")[0].strip().lower()
    kinds.append("body:" + cf.body_kind(cf.header_value(req["headers"], "content-type"), req["body"]))
    kinds.append("ct:" + (ct or "none"))
    names = {n.lower() for n, _ in req["headers"]}
    if "cookie" in names:
        kinds.append("cookie")
    if "referer" in names:
        kinds.append("referer")
        ref = cf.header_value(req["headers"], "referer")
        kinds.append("referer-url" if sf._URL_WITH_SCHEME.match(ref) else "referer-other")
    if req["meta"].get("encoding", "utf-8") != "utf-8":
        kinds.append("latin-1")
    t = req["request_target"]
    if "?" in t:
        q = t.split("?", 1)[1]
        if any("=" not in p for p in q.split("&") if p):
            kinds.append("query-part-without-equals")
        if "+" in q:
            kinds.append("query-plus")
    if "%u" in t:
        kinds.append("percent-u")
    if any(len(f[2]) > mf.MAX_CHARS for f in fields):
        kinds.append("long-value")
    if any(ord(c) > 0x7F for c in t + req["body"]):
        kinds.append("non-ascii")
    if "multipart" in ct:
        kinds.append("multipart")
    if len(fields) > 60:
        kinds.append("many-fields")
    return kinds


def same_alone(text, enc):
    """Whether text, as bytes of its request's encoding, reads back the same alone."""
    return cf.decode_bytes(cf.to_bytes(text, enc))[0] == text


def request_bytes(req):
    enc = req["meta"].get("encoding", "utf-8")
    parts = [req["request_target"], req["body"]] + [x for h in req["headers"] for x in h]
    if not all(same_alone(p, enc) for p in parts):
        return None
    b = lambda t: base64.b64encode(cf.to_bytes(t, enc)).decode()  # noqa: E731
    return {"method": req["method"], "target": b(req["request_target"]),
            "headers": [[b(n), b(v)] for n, v in req["headers"]], "body": b(req["body"])}


def choose_requests(lorica: Path, rnd, per_kind=24, per_set_random=50, max_lines=150000):
    chosen = []
    for name in SETS:
        path = lorica / f"data/processed/common/{name}-v1/requests.jsonl.gz"
        counts, pool = {}, []
        for n, req in enumerate(iter_jsonl_gz(path)):
            if n >= max_lines:
                break
            if len(req["request_target"]) + len(req["body"]) + sum(len(a) + len(b) for a, b in req["headers"]) > 16000:
                continue
            splitter = sf.Splitter()
            try:
                fields = [[r["location"], r["name"], r["value"]] for r in splitter.split(req)]
            except Exception:  # noqa: BLE001  a request Lorica itself cannot split is not a vector
                continue
            took = False
            for k in request_kinds(req, fields):
                if counts.get(k, 0) < per_kind:
                    counts[k] = counts.get(k, 0) + 1
                    took = True
            if took:
                chosen.append((req, fields))
            elif rnd.random() < 0.01:
                pool.append((req, fields))
        rnd.shuffle(pool)
        chosen += pool[:per_set_random]
    return chosen


def request_vectors(scorer, chosen):
    kept = [(req, fields, request_bytes(req)) for req, fields in chosen]
    kept = [k for k in kept if k[2] is not None]
    results = scorer.requests([fields for _, fields, _ in kept])
    out = []
    for (req, fields, raw), res in zip(kept, results):
        v = {"k": "request", "id": req["sample_id"], **raw, "fields": fields}
        v.update(res)
        out.append(v)
    return out


# -- rule vectors ------------------------------------------------------------------------------

PATHS = [
    "/.env", "/.env.local", "/app/.env.bak", "/.git/config", "/.git/HEAD", "/repo.git", "/.svn/entries", "/.hg/store",
    "/.git-credentials", "/.DS_Store", "/.htaccess", "/.htpasswd", "/.aws/credentials", "/.ssh/id_rsa", "/id_rsa",
    "/id_ed25519.pub", "/.docker/config.json", "/.npmrc", "/.bash_history", "/wp-config.php", "/wp-config.php.bak",
    "/config.php~", "/settings.yml.old", "/index.php.swp", "/db.sql", "/dump.sql.gz", "/backup.zip", "/www.tar.gz",
    "/server-status", "/server-info", "/phpinfo.php", "/php_info.php", "/web.config", "/.idea/workspace.xml",
    "/.vscode/settings.json", "/sftp-config.json", "/docker-compose.yml", "/.gitlab-ci.yml", "/error_log",
    "/logs/debug.log", "/actuator/env", "/actuator/heapdump", "/jolokia/", "/heapdump",
    "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "/environment", "/envelope", "/gitlab", "/.github/x",
    "/github.com", "/id_rsa_x", "/backup", "/status", "/server-statuses", "/web.configs", "/.ENV", "/%2Egit/config",
    "/a/.git", "/.env;x", "/.env?x", "/x/www.zip", "/site.rar", "/images/logo.png", "/", "/index.html",
]


def java_stream(name: bytes) -> bytes:
    return (dr.JAVA_MAGIC + b"\x73\x72" + struct.pack(">H", len(name)) + name + bytes(8) + b"\x02\x00\x00\x78\x70")


class _Payload:
    def __reduce__(self):
        return (os.system, ("id",))


def deser_values(rnd):
    raws = []
    for proto in range(0, 6):
        raws.append(pickle.dumps(_Payload(), protocol=proto))
        raws.append(pickle.dumps({"a": [1, 2, 3], "b": "x"}, protocol=proto))
    raws += [java_stream(b"java.util.Date"), java_stream(b"org.apache.commons.collections.Transformer"),
             dr.JAVA_MAGIC + b"\x74\x00\x05hello", dr.JAVA_MAGIC + b"\x73", dr.JAVA_MAGIC + b"\x73\x72\x00\x40ab",
             dr.JAVA_MAGIC + b"\x73\x7d\x00\x00", dr.DOTNET_HEADER + b"\x0c\x02\x00\x00\x00",
             dr.DOTNET_HEADER[:9] + b"\x02\x00", b"\x80\x04\xff\xff\xff\xff\xff", b"\x80\x05", b"\x80\x02c\nos",
             b"cos\nsystem\n(S'id'\ntR.", b"(dp0\nS'a'\np1\nI1\ns.", b"cposix\nsystem\n(V\\u00e9\ntR.",
             b"(lp0\nF1.5\naL12L\na.", b"I01\n.", b"Ix\n."]
    mutated = []
    for raw in raws[:14]:
        for _ in range(6):
            b = bytearray(raw)
            if rnd.random() < 0.5 and len(b) > 3:
                del b[rnd.randrange(2, len(b)):]
            else:
                b[rnd.randrange(len(b))] = rnd.randrange(256)
            mutated.append(bytes(b))
    raws += mutated
    values = []
    for raw in raws:
        values.append(base64.b64encode(raw).decode())
        values.append(base64.urlsafe_b64encode(raw).decode().rstrip("="))
        values.append(raw.hex())
        values.append("0x" + raw.hex().upper())
        values.append("".join(f"%{c:02X}" for c in raw))
        values.append(raw.decode("latin-1"))
    values += [
        'O:8:"stdClass":1:{s:1:"a";i:1;}', 'a:1:{i:0;O:4:"Evil":0:{}}', 'O:3:"a b":0:{} and more', 'O:2:"\u00e9":0:{}',
        'O:4:"ab":0:{}', "O:%22x", '{"$type":"System.Collections.Generic.List`1, mscorlib"}',
        '{"$type":"Customer","name":"x"}', '{"$type" : "System.Windows.Data.ObjectDataProvider, PresentationFramework"}',
        '{"a":"_$$ND_FUNC$$_function(){return 1}"}', "%7B%22%24type%22%3A%22System.IO.FileInfo%22%7D",
        "O%3A8%3A%22stdClass%22%3A0%3A%7B%7D", "&#79;:8:\"stdClass\":0:{}", "plain value", "a" * 9,
    ]
    return values


def rule_vectors(lorica: Path, rnd):
    out = []
    for p in PATHS:
        out.append({"k": "rule", "rule": "path", "v": p, "path": pr.match(p)})
    for v in deser_values(rnd):
        out.append({"k": "rule", "rule": "deser", "v": v, "scan": [list(o) for o in dr.scan(v)]})
    path = lorica / "data/processed/model/training-set-v6/val-requests.jsonl.gz"
    pool = []
    for n, req in enumerate(iter_jsonl_gz(path)):
        if n >= 4000:
            break
        for f in req["fields"]:
            if rnd.random() < 0.003:
                pool.append(f[2])
    for v in pool[:300]:
        out.append({"k": "rule", "rule": "deser", "v": v, "scan": [list(o) for o in dr.scan(v)]})
    return out


# -- the package -------------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--lorica", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    lorica, out = args.lorica.resolve(), args.out
    load_lorica(lorica)
    d, joblib_sha, manifest = load_model(lorica)
    rnd = random.Random(SEED)

    feats = d["features"]
    coef = d["model"].coef_
    assert coef.dtype.name == "float32" and coef.shape == (1, feats["columns"])
    assert feats["n_hash"] == mf.N_HASH and tuple(feats["ngrams"]) == mf.NGRAMS
    assert list(feats["locations"]) == mf.LOCATIONS
    out.mkdir(parents=True, exist_ok=True)
    (out / "weights.f32").write_bytes(coef[0].astype("<f4").tobytes())
    (out / "path-rules.json").write_text(json.dumps(
        {"version": pr.RULE_VERSION, "normalisation": 2,
         "patterns": [{"name": n, "pattern": p} for n, p in pr.PATTERNS]}, indent=1) + "\n")

    scorer = Scorer(d)
    fields, kinds = choose_fields(lorica, rnd)
    vectors = field_vectors(scorer, fields)
    print(f"field vectors: {len(vectors)}", file=sys.stderr)
    reqs = request_vectors(scorer, choose_requests(lorica, rnd))
    print(f"request vectors: {len(reqs)}", file=sys.stderr)
    rules = rule_vectors(lorica, rnd)
    print(f"rule vectors: {len(rules)}", file=sys.stderr)
    commit = subprocess.run(["git", "-C", str(lorica), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    about = {"k": "about", "python": sys.version.split()[0], "lorica_commit": commit, "seed": SEED,
             "fields": len(vectors), "requests": len(reqs), "rules": len(rules), "field_kinds": kinds}
    with gzip.GzipFile(out / "vectors.jsonl.gz", "wb", compresslevel=9, mtime=0) as f:
        for v in [about] + vectors + reqs + rules:
            f.write((json.dumps(v, ensure_ascii=True, separators=(",", ":")) + "\n").encode())

    files = {name: "sha256:" + sha256(out / name) for name in ("weights.f32", "path-rules.json", "vectors.jsonl.gz")}
    model_json = {
        "name": "lorica",
        "version": "6",
        "engine": ENGINE,
        "source": {"project": "Lorica", "model": d["training_set"].replace("training-set", "baseline"),
                   "joblib_sha256": joblib_sha, "lorica_commit": commit, "exported_with": "tools/ml-export/export.py"},
        "files": files,
        "settings": {
            "weights": {"count": int(coef.shape[1]), "bias": float(d["model"].intercept_[0])},
            "feature_version": d["feature_version"],
            "normalisation": d["norm_version"],
            "hash_columns": feats["n_hash"],
            "ngrams": list(feats["ngrams"]),
            "max_chars": feats["max_chars"], "head": mf.HEAD, "tail": mf.TAIL,
            "min_chars": d["min_chars"],
            "base64": bool(d["decode_base64"]),
            "header_option": "C",
            "locations": list(feats["locations"]),
        },
        "threshold": d["thresholds"]["C"],
        "histogram": HISTOGRAM,
        "rules": {"path": {"version": pr.RULE_VERSION, "file": "path-rules.json"}, "deser": {"version": dr.RULE_VERSION}},
        "data": ("Normal traffic of 692 sites from open-appsec (531 for training, 80 for the threshold, 81 unseen for the "
                 "test); attack values of six sources (HttpParams, GoTestWAF, SecLists, PayloadsAllTheThings, modsec-learn, "
                 "Lorica's own), injected into normal requests."),
        "licences": [["open-appsec", "Apache-2.0 / mostly MIT"], ["HttpParams", "MIT"], ["GoTestWAF", "MIT"],
                     ["SecLists", "MIT"], ["PayloadsAllTheThings", "MIT"], ["modsec-learn", "none"],
                     ["SR-BH 2020 (request vectors only)", "CC0-1.0"],
                     ["30-day ModSecurity logs, Zenodo 17178461 (request vectors only)", "CC-BY-4.0"],
                     ["ModSec-WP, Zenodo 21872151 (request vectors only)", "CC-BY-4.0"]],
        "results": {"validation": "98.8 % of attacks found, 1.85 % false alarms",
                    "injected_test": "99.2 % of attacks found, 1.65 % false alarms on 81 unseen sites"},
    }
    (out / "model.json").write_text(json.dumps(model_json, indent=2, ensure_ascii=False) + "\n")
    print(f"wrote {out}", file=sys.stderr)


if __name__ == "__main__":
    main()
