"""E-mail text model (email-v2; v1 kept as fallback): TF-IDF + logistic regression stored as portable JSON, trained by ml/train_email.py.

Pure-python inference (no sklearn at run time). Returns the probability that the body reads like phishing/spam
plus the words that pushed the score up, so the verdict stays explainable.
"""
import json
import math
import os
import re

from .. import config

PATH = os.path.join(config.ROOT, "ml", "models", "email", "v2", "model.json")   # v2: 6 training corpora, source-held-out evaluation (see its metadata.json)
if not os.path.exists(PATH):
    PATH = os.path.join(config.ROOT, "ml", "models", "email", "v1", "model.json")
TOKEN_RE = r"(?u)\b\w+\b|[$£€!?%]"
# names of the companies / mailing lists the public corpora came from: removed so the model learns content, not source
SOURCE_WORDS = {"enron", "ect", "hou", "vince", "kaminski", "houston", "linguistics", "linguistic", "linguist",
                "language", "languages", "university", "edu", "paliourg", "spamassassin", "exmh", "slashdot",
                "razor", "zdnet", "cnet", "wrote", "url", "date", "subject", "cc", "fw", "fwd", "re", "sex",
                "lang", "conference", "workshop", "louise", "kitchen", "jeff", "skilling", "sally", "beck"}
_M = {}


def normalise(t):
    t = str(t).lower()
    t = re.sub(r"h\s*t\s*t\s*p\s*s?\s*:\s*/\s*/\s*\S+", " urltoken ", t)
    t = re.sub(r"https?://\S+|www\.\S+", " urltoken ", t)
    t = re.sub(r"\S+@\S+\.\w+", " emailtoken ", t)
    t = re.sub(r"\d+", " 0 ", t)
    t = re.sub(r"[^\w\s$£€!?%]", " ", t)
    return re.sub(r"\s+", " ", t).strip()[:20000]


def available():
    return os.path.exists(PATH)


def _load():
    if not _M:
        with open(PATH, encoding="utf-8") as f:
            _M.update(json.load(f))
    return _M


def score(text):
    """-> {"p": probability 0..1, "terms": [top words pushing towards phishing]} or None when no model/text."""
    if not available():
        return None
    n = normalise(text)
    toks = [w for w in re.findall(TOKEN_RE, n) if w not in SOURCE_WORDS]
    if len(toks) < 5:
        return None
    m = _load()
    grams = toks + [a + " " + b for a, b in zip(toks, toks[1:])]
    tf = {}
    for g in grams:
        j = m["vocab"].get(g)
        if j is not None:
            tf[j] = tf.get(j, 0) + 1
    if not tf:
        return None
    w = {j: (1 + math.log(c)) * m["idf"][j] for j, c in tf.items()}
    norm = math.sqrt(sum(v * v for v in w.values())) or 1.0
    contrib = {j: v / norm * m["coef"][j] for j, v in w.items()}
    z = m["intercept"] + sum(contrib.values())
    inv = {i: t for t, i in m["vocab"].items()} if "inv" not in _M else _M["inv"]
    _M["inv"] = inv
    top = [inv[j] for j, v in sorted(contrib.items(), key=lambda kv: -kv[1])[:6] if v > 0]
    return {"p": 1 / (1 + math.exp(-z)), "terms": top}
