"""Write the splitter's test cases from Lorica's own code.

Each case is a request (its bytes, base64) with the fields that Lorica's
Splitter gives for it, or a float with json.dumps of it. The requests are
hand-made edge cases (JSON numbers and keys, Referers that urlsplit refuses,
cookies, content types) and seeded random mixes of them.

Run with Lorica's venv, isolated:
    /home/esip/Documents/ids-model/.venv/bin/python -I tools/ml-export/gen_split_cases.py \
        --lorica /home/esip/Documents/ids-model --out internal/ml/lorica/testdata/split_cases.jsonl.gz
"""

from __future__ import annotations

import argparse
import base64
import gzip
import json
import math
import random
import struct
import sys
from pathlib import Path

PYTHON = "3.14.3"

JSON_BODIES = [
    '{"a": 1}', '{"a": -0}', '{"a": -0.0}', '{"a": 1E5}', '{"a": 1e16}', '{"a": 1e17}', '{"a": 0.0001}',
    '{"a": 0.00001}', '{"a": 123456789012345678901234567890}', '{"a": 1.5e-5}', '{"a": 1e400}',
    '{"a": -1e400}', '{"a": 1e-400}', '{"a": NaN}', '{"a": Infinity}', '{"a": -Infinity}',
    '{"a": 0.1}', '{"a": 1.0}', '{"a": 100.0}', '{"a": 2.5e+20}', '{"a": 9007199254740993}',
    '{"a": 1, "b": 2, "a": 3}', '{"a": {}, "b": [], "c": null}', '{"": "empty key"}',
    '{"a": {"": "x"}}', '{"": {"b": "y"}}', '{"a.b": {"c": [1, [2, "x"]]}}', '[1, "two", true, false, null]',
    '{"u": "\\u00e9\\ud83d\\ude00\\u0041"}', '{"u": "\\ud800x"}', '{"u": "\\udc00"}',
    '{"u": "\\ud800\\u0041"}', '{"s": "line\\nbreak\\t\\/\\\\"}', '  {"a": "space around"}  ',
    '{"a": 1,}', "{'a': 1}", '{"a": 01}', '{"a": 1.}', '{"a": .5}', '{"a": 1e}', '{"a": +1}',
    '{"a": "ctrl\x01"}', '{"a": "tab\there"}', '"just a string"', '42', 'null', '[]', '{}',
    '{"a": tru}', '\ufeff{"a": 1}', '{"a": [1, 2, 3]} x', '{"a": 1e5x}', '{"a": -}', '{"a": -a}',
    '{"deep": ' + '[' * 40 + '"x"' + ']' * 40 + '}',
    '{"big": 1' + '0' * 4299 + '}', '{"toobig": 1' + '0' * 4300 + '}', '{"neg": -1' + '0' * 4299 + '}',
    '{"k\\u0000": "nul key"}', '{"a": "x", "a": null}', '{"a": null, "a": "x"}',
]

CONTENT_TYPES = [None, "application/json", "APPLICATION/JSON; charset=utf-8", "text/plain",
                 " text/plain ;x", "application/vnd.api+json", "application/x-www-form-urlencoded",
                 "multipart/form-data; boundary=x", "text/html", ""]

FORM_BODIES = ["a=1&b=2", "a=1&b", "=x&a=1", "a=%ff%fe&b=%41", "a+b=c+d", "x=1 y=2", "a=1&&b=2",
               "q=%3Cscript%3E&r=%u0041", "noequals", "a==b", "a=%e2%82%ac&b=%e2%82"]

REFERERS = ["http://example.com/a/b?x=1&y=%3C#frag", "https://[::1]:8443/p?q=2", "http://[v1.x]/",
            "http://[1.2.3.4]/", "http://[::1/", "http://::1]/", "http://a\u2100b/x", "http://a\uff0fb/",
            "  http://lead.space/", "javascript:alert(1)", "ftp://host#f?x", "http://host?x#y",
            "http://h/p%2fq%ZZ", "HTTP://UPPER/Path", "http://user:pw@[::1]:80/", "http://[fe80::1%25eth0]/",
            "http://[vz.x]/", "http://[v1.]/", "x://", "1http://no/", "http://h/\u00e9?\u00e9=\u00e9",
            "http://[::ffff:1.2.3.4]/", "http://h\t\r\n/tabs", "relative/path", "http://h/?a&b=&=c"]

COOKIES = ["a=1; b=2", " a = 1 ;b=%41%ZZ; ;c", "sess=abc%3D%3D; x=y=z", "only", "a=+plus+", "=v; n="]

PATHS = ["/", "/a/b.php", "/a%2fb%2e%2e/", "/%ff%fe", "/\u00e9t\u00e9", "/a?b?c", "/a?", "/a?&", "/x;y=1",
         "/a?q=1&r=%3Cs%3E&t", "/a?q=+1+&q=2", "/%u0041%41", "/a?%=1&b=%", "/?a=\u0130"]

HEADER_NAMES = ["User-Agent", "X-Forwarded-For", "COOKIE", "Referer", "REFERER", "x-api-key", "Accept",
                "Content-TYPE", "\u0130cookie", "Cookie2"]

FLOATS_FIXED = [0.0, -0.0, 1.0, 0.1, 1e16, 1e17, 9999999999999998.0, 1e-4, 1e-5, 0.0001234, 123456789.123,
                5e-324, 1.7976931348623157e308, 2.0 ** 60, 1 / 3, 100.0, 1e22, 1e21, 12345678901234567.0]


def request(target, headers, body):
    return {"sample_id": "t", "source": "t", "group": "t", "method": "POST", "request_target": target,
            "headers": headers, "body": body, "label": 0, "meta": {}}


def fields(sf, req):
    out = []
    for r in sf.Splitter().split(req):
        out.append([r["location"], r["name"], r["value"]])
    return out


def b64(s: str) -> str:
    return base64.b64encode(s.encode("utf-8")).decode()


def case(sf, target, headers, body):
    req = request(target, headers, body)
    return {"k": "request", "target": b64(target), "headers": [[b64(n), b64(v)] for n, v in headers],
            "body": b64(body), "fields": fields(sf, req)}


def random_case(rng, sf):
    headers = []
    for _ in range(rng.randrange(0, 5)):
        name = rng.choice(HEADER_NAMES)
        low = name.lower()
        if low in ("cookie",):
            value = rng.choice(COOKIES)
        elif low == "referer":
            value = rng.choice(REFERERS)
        elif low == "content-type":
            value = rng.choice([c for c in CONTENT_TYPES if c is not None])
        else:
            value = rng.choice(["Mozilla/5.0", "1.2.3.4, 5.6.7.8", "", " x ", "\u00e9\u00e8", "a=b; c=d"])
        headers.append((name, value))
    body = rng.choice(JSON_BODIES + FORM_BODIES + ["", "raw text", "<xml/>"])
    if rng.random() < 0.6:
        ct = rng.choice(CONTENT_TYPES)
        if ct is not None:
            headers.insert(rng.randrange(0, len(headers) + 1), ("Content-Type", ct))
    return case(sf, rng.choice(PATHS), headers, body)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lorica", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--random", type=int, default=3000)
    args = ap.parse_args()
    if sys.version.split()[0] != PYTHON:
        sys.exit(f"Python {PYTHON} is needed (this is {sys.version.split()[0]})")
    sys.path.insert(0, str(args.lorica / "scripts"))
    import split_fields as sf  # noqa: E402

    cases = []
    for body in JSON_BODIES:
        for ct in (None, "application/json", "text/plain"):
            headers = [] if ct is None else [("Content-Type", ct)]
            cases.append(case(sf, "/j", headers, body))
    for body in FORM_BODIES:
        for ct in (None, "application/x-www-form-urlencoded", "text/xml"):
            headers = [] if ct is None else [("Content-Type", ct)]
            cases.append(case(sf, "/f", headers, body))
    for ref in REFERERS:
        cases.append(case(sf, "/r", [("Referer", ref)], ""))
    for c in COOKIES:
        cases.append(case(sf, "/c", [("Cookie", c), ("cookie", c)], ""))
    for p in PATHS:
        cases.append(case(sf, p, [], ""))
    rng = random.Random(20261217)
    for _ in range(args.random):
        cases.append(random_case(rng, sf))

    floats = list(FLOATS_FIXED)
    for _ in range(3000):
        f = struct.unpack("<d", struct.pack("<Q", rng.getrandbits(64)))[0]
        if not math.isnan(f):
            floats.append(f)
    for _ in range(1000):
        floats.append(rng.uniform(-1e6, 1e6))
        floats.append(round(rng.uniform(0, 1000), rng.randrange(0, 6)))
    for f in floats:
        cases.append({"k": "float", "bits": struct.unpack("<Q", struct.pack("<d", f))[0], "dumps": json.dumps(f)})

    args.out.parent.mkdir(parents=True, exist_ok=True)
    with gzip.GzipFile(args.out, "wb", compresslevel=9, mtime=0) as fh:
        for c in cases:
            fh.write((json.dumps(c, ensure_ascii=True) + "\n").encode("ascii"))
    print(f"{len(cases)} cases written to {args.out}")


if __name__ == "__main__":
    main()
