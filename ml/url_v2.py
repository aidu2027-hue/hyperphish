"""URL model v2 — portable runtime (pure numpy + JSON, no pickle, works with ANY scikit-learn version).

Model = stacking of (1) character 3-5-gram TF-IDF + logistic regression and (2) gradient-boosted trees over the
31 lexical features of ml/pipeline.lexical_features, combined by a logistic regression, then isotonic calibration.
Trained by ml/train_url_v2.py; files in ml/models/url/v2/.
"""

import json
import math
import os
import re

import numpy as np

DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "models", "url", "v2")
_WS = re.compile(r"\s\s+")
_M = {}


def available():
    return os.path.exists(os.path.join(DIR, "model_portable.json"))


def load():
    if not _M:
        with open(os.path.join(DIR, "model_portable.json"), encoding="utf-8") as f:
            m = json.load(f)
        m["vocab"] = {t: i for i, t in enumerate(m["char"]["terms"])}
        m["idf"] = np.array(m["char"]["idf"])
        m["coef"] = np.array(m["char"]["coef"])
        m["trees"] = [{k: np.array(t[k]) for k in t} for t in m["lex"]["trees"]]
        with open(os.path.join(DIR, "metadata.json"), encoding="utf-8") as f:
            m["meta"] = json.load(f)
        _M.update(m)
    return _M


def _grams(text):
    text = _WS.sub(" ", text.lower())
    out = {}
    for n in range(3, 6):
        for i in range(len(text) - n + 1):
            g = text[i:i + n]
            out[g] = out.get(g, 0) + 1
    return out


def char_vector(text):
    """-> (indices, l2-normalised tf-idf values) exactly like TfidfVectorizer(char, 3-5, sublinear_tf)."""
    m = load()
    idx, val = [], []
    for g, c in _grams(text).items():
        j = m["vocab"].get(g)
        if j is not None:
            idx.append(j)
            val.append((1 + math.log(c)) * m["idf"][j])
    if not idx:
        return np.array([], dtype=int), np.array([])
    v = np.array(val)
    return np.array(idx), v / np.linalg.norm(v)


def p_char(text):
    m = load()
    i, v = char_vector(text)
    z = m["char"]["intercept"] + float(np.dot(m["coef"][i], v)) if len(i) else m["char"]["intercept"]
    return 1 / (1 + math.exp(-z))


def lex_raw(X):
    """X: 2-D array (rows x lexical features) -> raw log-odds of the gradient-boosted trees."""
    m = load()
    X = np.asarray(X, dtype=float)
    raw = np.full(len(X), m["lex"]["baseline"])
    for t in m["trees"]:
        node = np.zeros(len(X), dtype=int)
        for _ in range(64):
            leaf = t["is_leaf"][node].astype(bool)
            if leaf.all():
                break
            v = X[np.arange(len(X)), t["feature_idx"][node]]
            left = np.where(np.isnan(v), t["missing_go_to_left"][node].astype(bool), v <= t["num_threshold"][node])
            node = np.where(leaf, node, np.where(left, t["left"][node], t["right"][node]))
        raw += t["value"][node]
    return raw


def p_lex(X):
    return 1 / (1 + np.exp(-lex_raw(X)))


def predict(feats, text):
    """-> dict(raw, prob, p_char, p_lex) for one URL (feats = lexical_features dict, text = normalize_for_text)."""
    m = load()
    cols = m["lex"]["features"]
    x = np.array([[feats[c] for c in cols]], dtype=float)
    pc, pl = p_char(text), float(p_lex(x)[0])
    s = m["stack"]
    z = s["intercept"] + s["coef"][0] * pc + s["coef"][1] * pl
    if len(s["coef"]) > 2:          # v3: reputation features go straight into the stacker
        z += s["coef"][2] * feats["rep_log_rank"] + s["coef"][3] * feats["is_multi_tenant"]
    raw = 1 / (1 + math.exp(-z))
    cal = m["calibration"]
    prob = float(np.interp(raw, cal["x"], cal["y"]))
    return {"raw": raw, "prob": prob, "p_char": pc, "p_lex": pl, "x": x}


def explain(feats, text, legit_median, names):
    """Top reasons: lexical what-if (feature -> typical legit value) + strongest character patterns."""
    m = load()
    cols = m["lex"]["features"]
    x = np.array([[feats[c] for c in cols]], dtype=float)
    base = float(lex_raw(x)[0])
    out = []
    rows, which = [], []
    for j, c in enumerate(cols):
        if c in legit_median and x[0, j] != legit_median[c]:
            r = x[0].copy()
            r[j] = legit_median[c]
            rows.append(r)
            which.append(c)
    if rows:
        deltas = base - lex_raw(np.array(rows))
        for c, d in zip(which, deltas):
            if abs(d) >= 0.1:
                out.append({"factor": names.get(c, c), "feature": c, "value": float(feats[c]),
                            "typical_legit": float(legit_median[c]), "effect": round(float(d), 3),
                            "source": "lexical model (log-odds)"})
    lexf = sorted(out, key=lambda f: -abs(f["effect"]))[:3]
    i, v = char_vector(text)
    terms = m["char"]["terms"]
    contrib = m["coef"][i] * v if len(i) else np.array([])
    kept, charf = [], []
    for k in np.argsort(-np.abs(contrib))[:20]:
        g = terms[i[k]]
        if any(g in q or q in g for q in kept):
            continue
        if len(kept) >= 3:
            break
        kept.append(g)
        if abs(contrib[k]) >= 0.15:
            charf.append({"factor": f"character pattern '{g}'", "feature": "char_ngram", "value": g,
                          "effect": round(float(contrib[k]), 3), "source": "character model (log-odds)"})
    return lexf + charf
