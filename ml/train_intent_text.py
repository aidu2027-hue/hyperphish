"""Text-only intent heads trained on STRUCTURAL labels (hard page evidence), validated on hand-labelled gold pages.

Why: when the page DOM is missing or thin (archive copy, text-only fetch, JS shell, blocked), the structural rules (password field, card fields,
OTP field) cannot fire. These heads learn to predict those same structural facts from visible TEXT + URL words only, so intent can still be
estimated from wording. The labels come from the DOM of ~11k real phishing/malware snapshots (nyuuzyou/phishing-snapshots, CC0, captured 2024):
  credential_theft : page has a password input
  payment_theft    : an input name/placeholder looks like card number / CVV / expiry
  otp_theft        : an input name/placeholder asks for a one-time / verification code
Evaluation (never trained on): (a) GroupKFold by registered domain on the weak labels; (b) the hand-labelled gold pages (credential_theft only,
the one goal the gold labels cover), whose domains are removed from training.
Usage: python train_intent_text.py snap_meta.pkl gold_labels.jsonl OUT_DIR
"""
import json
import os
import re
import sys

import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.model_selection import GroupKFold

CARD = re.compile(r"card|cvv|cvc|ccnum|cc-num|expir|exp[_-]?(date|month|year)|mm\s*/\s*yy|security code", re.I)
OTP = re.compile(r"\botp\b|one[- ]time|verification code|sms code|2fa|authenticator|\bpin\b|passcode|sicherheitscode|رمز التحقق", re.I)


def reg(host):
    p = (host or "").lower().split(".")
    return ".".join(p[-3:]) if len(p) >= 3 and p[-2] in ("co", "com", "org", "net", "gov", "ac") else ".".join(p[-2:])


def fields_text(v):
    out = []
    for f in (v if v is not None else []):
        out.append(" ".join(str(f.get(k) or "") for k in ("type", "name", "placeholder", "id")))
    return " ".join(out)


def doc(title, text, url):
    title, text, url = (x if isinstance(x, str) else "" for x in (title, text, url))
    u = re.sub(r"[^a-z0-9]+", " ", url.lower())
    return " ".join([title] * 2 + [text[:2000], u]).lower()


def vec():
    return TfidfVectorizer(analyzer="word", ngram_range=(1, 2), min_df=3, max_features=30000, sublinear_tf=True, token_pattern=r"(?u)\b\w\w+\b")


def main(meta_pkl, gold_path, out_dir):
    d = pd.read_pickle(meta_pkl)
    gold = [json.loads(l) for l in open(gold_path, encoding="utf-8")]
    gold_regs = {reg(re.sub(r"^https?://([^/:]+).*", r"\1", g["url"])) for g in gold}
    d["reg"] = d.domain.map(reg)
    d = d[(d.extracted_text.fillna("").str.len() >= 200) & (d.http_status.fillna(200) == 200)].copy()
    d = d[~d.reg.isin(gold_regs)].drop_duplicates("domain")
    ft = d.input_fields.map(fields_text)
    d["y_credential_theft"] = d.has_password_field.fillna(False).astype(int)
    d["y_payment_theft"] = ft.map(lambda s: int(bool(CARD.search(s))))
    d["y_otp_theft"] = ft.map(lambda s: int(bool(OTP.search(s))))
    d["doc"] = [doc(a, b, c) for a, b, c in zip(d.title, d.extracted_text, d.url)]
    print("rows", len(d), "domains", d.reg.nunique(), {k: int(d[k].sum()) for k in d if k.startswith("y_")})
    X_docs, groups = d.doc.tolist(), d.reg.values
    meta = {"data": {"rows": int(len(d)), "source": "nyuuzyou/phishing-snapshots (CC0), shards 0/13/27, deduplicated by domain, gold domains removed"}, "models": {}}
    os.makedirs(out_dir, exist_ok=True)
    gold_docs = [doc((g.get("info") or {}).get("title", ""), g.get("text", ""), g["url"]) for g in gold]
    for goal in ("credential_theft", "payment_theft", "otp_theft"):
        y = d["y_" + goal].values
        oof = np.zeros(len(d))
        for tr, te in GroupKFold(5).split(X_docs, y, groups):
            v = vec(); Xtr = v.fit_transform([X_docs[i] for i in tr])
            m = LogisticRegression(C=4, max_iter=2000, class_weight="balanced").fit(Xtr, y[tr])
            oof[te] = m.predict_proba(v.transform([X_docs[i] for i in te]))[:, 1]
        auc, ap = roc_auc_score(y, oof), average_precision_score(y, oof)
        # threshold: highest F1 on out-of-fold scores
        best = max(((2 * p * r / (p + r + 1e-9), t, p, r) for t in np.arange(.1, .96, .02)
                    for p, r in [(((oof >= t) & (y == 1)).sum() / max(1, (oof >= t).sum()), ((oof >= t) & (y == 1)).sum() / max(1, y.sum()))]))
        f1, th, pr, rc = best
        v = vec(); X = v.fit_transform(X_docs); m = LogisticRegression(C=4, max_iter=2000, class_weight="balanced").fit(X, y)
        info = {"positives": int(y.sum()), "negatives": int((1 - y).sum()), "cv": "GroupKFold k=5 by registered domain (weak structural labels)",
                "cv_roc_auc": round(auc, 4), "cv_average_precision": round(ap, 4), "threshold": round(float(th), 2),
                "cv_precision": round(float(pr), 3), "cv_recall": round(float(rc), 3), "cv_f1": round(float(f1), 3)}
        if goal == "credential_theft":
            yg = np.array([int(g["intent"] == "credential_theft") for g in gold]); keep = [i for i, g in enumerate(gold) if g["intent"] != "unclear"]
            sg = m.predict_proba(v.transform(gold_docs))[:, 1]
            info["gold_external"] = {"n": len(keep), "positives": int(yg[keep].sum()), "roc_auc": round(roc_auc_score(yg[keep], sg[keep]), 4),
                                     "average_precision": round(average_precision_score(yg[keep], sg[keep]), 4),
                                     "precision_at_threshold": round(float(((sg[keep] >= th) & (yg[keep] == 1)).sum() / max(1, (sg[keep] >= th).sum())), 3),
                                     "recall_at_threshold": round(float(((sg[keep] >= th) & (yg[keep] == 1)).sum() / max(1, yg[keep].sum())), 3),
                                     "note": "gold = hand-labelled phishing pages (credential_theft vs the other labelled intents, 'unclear' excluded); trained without these domains"}
        info["deploy"] = bool(auc >= 0.85 and f1 >= 0.6 and (goal != "credential_theft" or info["gold_external"]["roc_auc"] >= 0.85))
        meta["models"][goal] = info
        json.dump({"goal": goal, "terms": v.get_feature_names_out().tolist(), "idf": np.round(v.idf_, 5).tolist(), "coef": np.round(m.coef_[0], 5).tolist(),
                   "intercept": round(float(m.intercept_[0]), 5), "threshold": info["threshold"]}, open(os.path.join(out_dir, goal + ".json"), "w"))
        print(goal, json.dumps(info, ensure_ascii=False))
    json.dump(meta, open(os.path.join(out_dir, "metadata.json"), "w"), indent=1, ensure_ascii=False)


if __name__ == "__main__":
    main(*sys.argv[1:4])
