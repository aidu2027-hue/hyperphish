"""Intent models v2: THREE separate one-vs-rest classifiers, one per attack goal, each judged on its own.

  credential_theft : steals logins / account access
  financial_theft  : steals money or wallets (crypto_theft + banking_fraud)
  malware_scam     : delivers malware or runs a scam (malware_delivery + scam_other)

Data : ml/data/intent/labels.jsonl - phishing pages with ONE primary intent each, labelled by a reviewer from title, visible text,
       URL and form fields (annotator field says who). Pages with no visible lure (clone/spam/not_phish) are not used.
Model: TF-IDF (word 1-2-grams) + logistic regression, class_weight balanced, one per goal.
Eval : StratifiedGroupKFold (groups = registered domain, so one site never sits in train and test), 5 repeats, out-of-fold scores:
       ROC-AUC, average precision (PR-AUC), precision/recall/F1 at the chosen threshold, compared with the transparent keyword rules.
Gate : a model is deployable only if positives >= MIN_POS, AUC >= 0.80, precision >= 0.75 at the chosen threshold,
       and its F1 beats the rules for that goal. A failing model is exported as a candidate but flagged `deploy: false`.
Export: portable JSON per model (terms, idf, coef, intercept, threshold) -> ml/models/intent/ovr_v1/ (no pickle).
Usage : python ml/train_intent_ovr.py
"""

import json
import os
import re
import sys

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold
from urllib.parse import urlparse

ML = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(ML))
LABELS = os.path.join(ML, "data", "intent", "labels.jsonl")
OUT = os.path.join(ML, "models", "intent", "ovr_v1")
MIN_POS, MIN_AUC, MIN_PREC = 15, 0.80, 0.75
GOALS = {"credential_theft": ("credential_theft",),
         "financial_theft": ("crypto_theft", "banking_fraud"),
         "malware_scam": ("malware_delivery", "scam_other")}
SHARED = ("github.io", "blogspot", "vercel.app", "pages.dev", "workers.dev", "web.app", "square.site", "webflow.io")


def doc(r):
    f = r.get("features", {})
    hints = []
    if f.get("n_password"):
        hints.append("__has_password_field__")
    if f.get("n_email_inputs"):
        hints.append("__has_email_or_phone_field__")
    if f.get("n_inputs", 0) >= 4:
        hints.append("__many_fields__")
    url = re.sub(r"[^a-z0-9]+", " ", r.get("url", "").lower())
    return " ".join([r.get("info", {}).get("title", "")] * 2 + [r.get("text", "")[:2000], url] + hints).lower()


def reg(u):
    h = (urlparse(u).hostname or "").lower()
    p = h.split(".")
    return ".".join(p[-3:]) if any(x in h for x in SHARED) else ".".join(p[-2:])


def vec():
    return TfidfVectorizer(analyzer="word", ngram_range=(1, 2), min_df=2, max_features=20000, sublinear_tf=True, token_pattern=r"(?u)\b\w\w+\b")


def prf(y, pred):
    tp = int(((pred == 1) & (y == 1)).sum()); fp = int(((pred == 1) & (y == 0)).sum()); fn = int(((pred == 0) & (y == 1)).sum())
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    return p, r, (2 * p * r / (p + r) if p + r else 0.0)


def main():
    from hyper.analysis.intent import rules_primary
    rows = [json.loads(l) for l in open(LABELS, encoding="utf-8") if l.strip()]
    rows = [r for r in rows if r.get("page_verdict") == "phishing" and r.get("intent") not in (None, "unclear")]
    X = [doc(r) for r in rows]
    lab = np.array([r["intent"] for r in rows])
    groups = np.array([reg(r.get("final_url") or r["url"]) for r in rows])
    rule = np.array([rules_primary(r) for r in rows])
    print(f"{len(rows)} labelled phishing pages, {len(set(groups))} domains")
    os.makedirs(OUT, exist_ok=True)
    meta = {"data": {"pages": len(rows), "domains": int(len(set(groups))), "by_intent": {c: int((lab == c).sum()) for c in sorted(set(lab))}},
            "cv": "StratifiedGroupKFold k=3 grouped by registered domain, 5 repeats, out-of-fold scores", "models": {},
            "gate": {"min_positives": MIN_POS, "min_auc": MIN_AUC, "min_precision": MIN_PREC, "must_beat_rules_f1": True},
            "labels_by": sorted({r.get("annotator", "?") for r in rows}),
            "caveat": "labels were assigned by one reviewer (not independent annotators) and the keyword rules were tuned on these same pages, so rule scores are optimistic"}
    for name, members in GOALS.items():
        y = np.isin(lab, members).astype(int)
        n_pos = int(y.sum())
        oof = np.zeros((5, len(y)))
        for seed in range(5):
            for a, b in StratifiedGroupKFold(3, shuffle=True, random_state=seed).split(X, y, groups):
                v = vec().fit([X[i] for i in a])
                clf = LogisticRegression(C=5, max_iter=3000, class_weight="balanced").fit(v.transform([X[i] for i in a]), y[a])
                oof[seed, b] = clf.predict_proba(v.transform([X[i] for i in b]))[:, 1]
        auc = float(np.mean([roc_auc_score(y, o) for o in oof])) if 0 < n_pos < len(y) else float("nan")
        ap = float(np.mean([average_precision_score(y, o) for o in oof]))
        # operating threshold: smallest score whose OOF precision is >= 0.80 with the best recall (chosen on pooled OOF scores)
        pooled = oof.mean(0)
        best = (0.5, -1)
        for t in np.linspace(0.2, 0.9, 36):
            p, r, f = prf(y, (pooled >= t).astype(int))
            if p >= 0.80 and r > best[1]:
                best = (float(t), r)
        thr = best[0]
        P, R, F = (float(np.mean(z)) for z in zip(*[prf(y, (o >= thr).astype(int)) for o in oof]))
        rp, rr, rf = prf(y, np.isin(rule, members).astype(int))
        gate_ok = n_pos >= MIN_POS and auc >= MIN_AUC and P >= MIN_PREC and F > rf
        print(f"{name:17s} n={n_pos:2d}  AUC={auc:.3f} AP={ap:.3f}  @t={thr:.2f}: P={P:.2f} R={R:.2f} F1={F:.2f} | rules P={rp:.2f} R={rr:.2f} F1={rf:.2f} | deploy={gate_ok}")
        v = vec().fit(X)
        clf = LogisticRegression(C=5, max_iter=3000, class_weight="balanced").fit(v.transform(X), y)
        json.dump({"goal": name, "members": list(members), "terms": v.get_feature_names_out().tolist(), "idf": np.round(v.idf_, 5).tolist(),
                   "coef": np.round(clf.coef_[0], 5).tolist(), "intercept": round(float(clf.intercept_[0]), 5), "threshold": round(thr, 3)},
                  open(os.path.join(OUT, f"{name}.json"), "w"), separators=(",", ":"))
        meta["models"][name] = {"members": list(members), "positives": n_pos, "negatives": int(len(y) - n_pos), "cv_roc_auc": round(auc, 4),
                                "cv_average_precision": round(ap, 4), "threshold": round(thr, 3), "cv_precision": round(P, 3), "cv_recall": round(R, 3),
                                "cv_f1": round(F, 3), "rules_precision": round(rp, 3), "rules_recall": round(rr, 3), "rules_f1": round(rf, 3), "deploy": bool(gate_ok)}
    json.dump(meta, open(os.path.join(OUT, "metadata.json"), "w"), indent=1, ensure_ascii=False)


if __name__ == "__main__":
    main()
