"""Train the e-mail text model (email-v1) on the public phishing-dataset texts.json (Apache-2.0).

Data: e-mail and SMS bodies, label 1 = phishing/spam, 0 = legitimate (README of ealvaradob/phishing-dataset).
Steps: normalise -> drop exact duplicates (after normalisation, so no copy sits in both train and test)
-> random 80/20 split -> TF-IDF word 1-2 grams -> logistic regression -> portable JSON (no pickle).
Corpus-specific words (company / mailing-list names) are removed so the model cannot learn the source instead of the content.
The test set comes from the same compilation; this is reported in metadata as a limitation.
"""
import hashlib, json, os, random, re, sys
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score, precision_recall_fscore_support, confusion_matrix

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from hyper.analysis.email_model import normalise, SOURCE_WORDS, TOKEN_RE  # same code at training and inference

SRC = os.path.join(ROOT, "ml", "data", "raw", "external", "hf_phishing", "texts.json")
OUT = os.path.join(ROOT, "ml", "models", "email", "v1")


def main():
    d = json.load(open(SRC, encoding="utf-8"))
    seen, X, y, kind = set(), [], [], []
    for r in d:
        n = normalise(r["text"])
        k = hashlib.md5(n.encode()).hexdigest()
        if len(n) < 3 or k in seen:
            continue
        seen.add(k); X.append(n); y.append(int(r["label"]))
        kind.append("sms" if len(r["text"]) < 200 else "email")
    y = np.array(y); idx = list(range(len(X))); random.Random(42).shuffle(idx)
    cut = int(.8 * len(idx)); tr, te = idx[:cut], idx[cut:]
    vec = TfidfVectorizer(ngram_range=(1, 2), min_df=3, max_features=30000, sublinear_tf=True,
                          token_pattern=TOKEN_RE, stop_words=sorted(SOURCE_WORDS))
    Xtr = vec.fit_transform([X[i] for i in tr]); Xte = vec.transform([X[i] for i in te])
    clf = LogisticRegression(C=4, max_iter=3000, class_weight="balanced").fit(Xtr, y[tr])
    p = clf.predict_proba(Xte)[:, 1]; yt = y[te]
    rep = {"rows_raw": len(d), "rows_after_dedup": len(X), "train": len(tr), "test": len(te),
           "test_positive": int(yt.sum()), "roc_auc": round(float(roc_auc_score(yt, p)), 4), "thresholds": {}}
    for th in (0.5, 0.8, 0.9, 0.95):
        pr, rc, f, _ = precision_recall_fscore_support(yt, p >= th, average="binary", zero_division=0)
        tn, fp, fn, tp = confusion_matrix(yt, p >= th).ravel()
        rep["thresholds"][str(th)] = {"precision": round(pr, 4), "recall": round(rc, 4), "f1": round(f, 4),
                                      "fpr": round(fp / (fp + tn), 4)}
    ka = np.array([kind[i] for i in te])
    rep["by_kind_auc"] = {k: round(float(roc_auc_score(yt[ka == k], p[ka == k])), 4) for k in ("email", "sms")}
    names = vec.get_feature_names_out(); c = clf.coef_[0]; o = np.argsort(c)
    rep["top_phish_terms"] = [str(t) for t in names[o[-25:]][::-1]]
    rep["top_legit_terms"] = [str(t) for t in names[o[:25]]]
    os.makedirs(OUT, exist_ok=True)
    model = {"vocab": {str(t): int(i) for t, i in vec.vocabulary_.items()}, "idf": [round(float(v), 5) for v in vec.idf_],
             "coef": [round(float(v), 5) for v in c], "intercept": float(clf.intercept_[0]), "ngram": [1, 2]}
    json.dump(model, open(os.path.join(OUT, "model.json"), "w"), separators=(",", ":"))
    meta = {"name": "email-v1", "data": "ealvaradob/phishing-dataset texts.json (Apache-2.0)",
            "label_meaning": "1 = phishing or spam, 0 = legitimate", "model": "TF-IDF (1-2 grams) + logistic regression",
            "evaluation": rep, "limitation": "test split is from the same public compilation (no independent e-mail corpus was reachable); "
            "old corpora (Enron/SpamAssassin era), English only; one signal among headers, SPF/DKIM/DMARC, links and attachments."}
    json.dump(meta, open(os.path.join(OUT, "metadata.json"), "w", encoding="utf-8"), indent=1, ensure_ascii=False)
    print(json.dumps(rep, indent=1))


if __name__ == "__main__":
    main()
