"""E-mail text model v2: several public corpora, source-held-out evaluation.

Train sources (each its own group):  ceas08, nazario5 (phishing + legit), nigerian5 (advance-fee fraud + legit), spamassassin, enron, hf_email (ealvaradob e-mails)
Test-only sources (never in training, de-duplicated against it): zefang (phishing-email-dataset), llmgen (GPT-written phishing/legit mails, 2023+)
Reported: (1) leave-one-source-out on the training sources, (2) the final model on the two test-only sources, (3) the deployed v1 model on the same data.
Label: 1 = phishing or spam / fraud, 0 = legitimate (same meaning as v1). Texts are normalised by hyper.analysis.email_model.normalise (same code at inference).
Usage: python train_email_v2.py MAIL_DIR HF_TEXTS_JSON OUT_DIR
"""
import hashlib
import json
import os
import re
import sys

import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from hyper.analysis.email_model import SOURCE_WORDS, TOKEN_RE, normalise  # noqa: E402


def load(mail, hf_json):
    A = os.path.join(mail, "aura-phishing-email-corpus")
    rows = []

    def add(src, subj, body, y):
        t = (str(subj or "") + "\n" + str(body or "")).strip()
        if len(t) >= 30:
            rows.append((src, t[:6000], int(y)))
    for f, src in (("CEAS_08.csv", "ceas08"), ("Nazario_5.csv", "nazario5"), ("Nigerian_5.csv", "nigerian5"), ("SpamAssasin.csv", "spamassassin")):
        d = pd.read_csv(os.path.join(A, f), usecols=["subject", "body", "label"])
        for s, b, y in zip(d.subject, d.body, d.label):
            add(src, s, b, y)
    d = pd.read_csv(os.path.join(mail, "enron_spam", "enron_spam_data.csv"))
    for s, m, y in zip(d["Subject"], d["Message"], d["Spam/Ham"]):
        add("enron", s, m, str(y).lower() == "spam")
    for r in json.load(open(hf_json, encoding="utf-8")):
        if len(r["text"]) >= 200:
            add("hf_email", "", r["text"], r["label"])
    d = pd.read_csv(os.path.join(mail, "phishing-email-dataset", "Phishing_Email.csv"))
    for t, y in zip(d["Email Text"], d["Email Type"]):
        add("zefang", "", t, y == "Phishing Email")
    d = pd.read_csv(os.path.join(mail, "LLMGen-Phishing-Email-Dataset", "GPT_Phishing_Email_dataset.csv"))
    for t, y in zip(d["content"], d["label"]):
        add("llmgen", "", t, y)
    return pd.DataFrame(rows, columns=["src", "text", "y"])


def vec():
    return TfidfVectorizer(ngram_range=(1, 2), min_df=3, max_features=40000, sublinear_tf=True, token_pattern=TOKEN_RE, stop_words=sorted(SOURCE_WORDS))


def fit(X, y):
    v = vec(); M = v.fit_transform(X)
    return v, LogisticRegression(C=4, max_iter=3000, class_weight="balanced").fit(M, y)


def metrics(y, p):
    out = {"n": int(len(y)), "positives": int(y.sum())}
    if 0 < y.sum() < len(y):
        out.update(roc_auc=round(float(roc_auc_score(y, p)), 4), pr_auc=round(float(average_precision_score(y, p)), 4))
    for th in (0.5, 0.8, 0.9):
        pred = p >= th
        tp = int((pred & (y == 1)).sum()); fp = int((pred & (y == 0)).sum())
        out["th%s" % th] = {"precision": round(tp / max(1, tp + fp), 4), "recall": round(tp / max(1, y.sum()), 4),
                            "fpr": round(fp / max(1, (y == 0).sum()), 4) if (y == 0).sum() else None}
    return out


def main(mail, hf_json, out_dir):
    d = load(mail, hf_json)
    d["norm"] = d.text.map(normalise)
    d["h"] = d.norm.map(lambda s: hashlib.md5(s.encode()).hexdigest())
    order = {s: i for i, s in enumerate(["ceas08", "nazario5", "nigerian5", "spamassassin", "enron", "hf_email", "zefang", "llmgen"])}
    d = d.sort_values("src", key=lambda c: c.map(order)).drop_duplicates("h", keep="first")  # train sources keep priority over test-only sources
    d = d[d.norm.str.len() >= 20].reset_index(drop=True)
    print(d.groupby("src").y.agg(["count", "mean"]).round(3).to_string())
    test_src = ["zefang", "llmgen"]
    tr = d[~d.src.isin(test_src)].reset_index(drop=True)
    rep = {"rows_by_source": {s: {"n": int(n), "positive_rate": round(float(m), 3)} for s, (n, m) in d.groupby("src").y.agg(["count", "mean"]).iterrows()},
           "leave_one_source_out": {}, "test_only": {}}
    for s in sorted(tr.src.unique()):
        a, b = tr[tr.src != s], tr[tr.src == s]
        v, m = fit(a.norm.tolist(), a.y.values)
        rep["leave_one_source_out"][s] = metrics(b.y.values, m.predict_proba(v.transform(b.norm.tolist()))[:, 1])
        print("LOSO", s, json.dumps(rep["leave_one_source_out"][s]), flush=True)
    v, m = fit(tr.norm.tolist(), tr.y.values)
    from hyper.analysis import email_model
    for s in test_src:
        b = d[d.src == s]
        p2 = m.predict_proba(v.transform(b.norm.tolist()))[:, 1]
        sc = [email_model.score(t) for t in b.text]
        p1 = np.array([x["p"] if x else 0.5 for x in sc])
        rep["test_only"][s] = {"v2": metrics(b.y.values, p2), "v1_deployed": metrics(b.y.values, p1)}
        print("TEST", s, json.dumps(rep["test_only"][s]), flush=True)
    os.makedirs(out_dir, exist_ok=True)
    names = v.get_feature_names_out()
    json.dump({"vocab": {t: i for i, t in enumerate(names)}, "idf": np.round(v.idf_, 5).tolist(), "coef": np.round(m.coef_[0], 5).tolist(), "intercept": round(float(m.intercept_[0]), 5)},
              open(os.path.join(out_dir, "model.json"), "w"))
    rep["name"] = "email-v2"
    rep["train_rows"] = int(len(tr))
    json.dump(rep, open(os.path.join(out_dir, "metadata.json"), "w"), indent=1)


if __name__ == "__main__":
    main(*sys.argv[1:4])
