"""PDF machine-learning layer: byte-level features + the same portable tree-ensemble inference as pe_ml (ml/train_file_pdf.py, EMBER2024 PDF records).

Only features whose definition is identical on both sides are used: file size, the exact 256-bin byte histogram and entropy, and raw counts of literal
PDF/URL tokens. The file is only READ as bytes. See ml/models/file/pdf_v1/metadata.json for the evaluation and its limits."""
import json
import math
import os

from .. import config

MODEL = os.path.join(config.ROOT, "ml", "models", "file", "pdf_v1")
_M = {}
TOKENS = [b"/FlateDecode", b"http://", b"https://", b"/URI", b"/EmbeddedFile", b"javascript", b"<script", b"base64"]
TOKEN_NAMES = [t.decode() for t in TOKENS]
MIN_SIZE = 25000                # EMBER2024 benign PDFs start at ~26 KB (1st percentile); smaller PDFs are outside the training range and scored wrongly on real files
MAX = 10 * 1024 * 1024        # EMBER2024 caps PDFs at 10 MiB; the same cap is applied here


def summary_from_bytes(b):
    b = b[:MAX]
    hist = [0] * 256
    for x in b:
        hist[x] += 1
    low = b.lower()
    return {"size": len(b), "hist": hist, "tokens": [low.count(t.lower()) for t in TOKENS]}


def summary_from_ember(r):
    sc = r["strings"].get("string_counts") or {}
    return {"size": r["general"]["size"], "hist": r["histogram"], "tokens": [sc.get(t, 0) for t in TOKEN_NAMES]}


def vectorize(s):
    n = max(1, sum(s["hist"]))
    ent = -sum(c / n * math.log2(c / n) for c in s["hist"] if c)
    dense = [math.log1p(s["size"]), ent] + [math.log1p(c) for c in s["tokens"]]
    out = {i: v for i, v in enumerate(dense) if v}
    for i, c in enumerate(s["hist"]):
        if c:
            out[len(dense) + i] = c / n
    return out


def available():
    return os.path.exists(os.path.join(MODEL, "model.json"))


def predict_summary(s):
    if not _M:
        with open(os.path.join(MODEL, "model.json"), encoding="utf-8") as f:
            _M.update(json.load(f))
    m, x = _M, vectorize(s)
    raw = m["baseline"]
    for root in m["roots"]:
        i = root
        while m["f"][i] >= 0:
            i = m["l"][i] if x.get(m["f"][i], 0.0) <= m["t"][i] else m["r"][i]
        raw += m["v"][i]
    return 1 / (1 + math.exp(-raw))


def predict(b):
    if not available() or not b.startswith(b"%PDF") or len(b) < MIN_SIZE:
        return None
    return {"p": predict_summary(summary_from_bytes(b)), "kind": "pdf"}
