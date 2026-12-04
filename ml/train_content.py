"""Content model v1 + learned fusion + conformal prediction + adversarial tests.

Run from the project root:
    python ml/train_content.py

Data (already in ml/data): the PhiUSIIL dataset (page-content features of 235,795 pages) joined with the
URL dataset v1 so that every page keeps the SAME domain-disjoint train/test split as the URL model.

Outputs (ml/models/content/v1/):
    model_robust.json   portable gradient-boosted trees (no pickle -> loads with any scikit-learn version)
    fusion.json         learned fusion (logistic regression over URL-model and content-model scores)
    conformal.json      class-conditional split-conformal thresholds (alpha = 0.05)
    metadata.json       all metrics, comparisons and adversarial results (shown on the Model Lab page)
"""

import json
import os
import sys
import time
import zipfile

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.model_selection import StratifiedKFold

ML = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ML)
OUT = os.path.join(ML, "models", "content", "v1")
SEED = 42
ALPHA = 0.05

# page features we can measure on a live page (see hyper/analysis/content_model.py for the extractor)
ROBUST = ["HasTitle", "HasFavicon", "Robots", "IsResponsive", "HasDescription", "NoOfPopup", "NoOfiFrame",
          "HasExternalFormSubmit", "HasSocialNet", "HasSubmitButton", "HasHiddenFields", "HasPasswordField",
          "Bank", "Pay", "Crypto", "HasCopyrightInfo"]
# size / link-count features: very strong on PhiUSIIL but they encode how the dataset was collected
# (many phishing pages in it are tiny or half-dead); a full cloned phishing kit looks "big" like a real site
SIZE = ["LineOfCode", "LargestLineLength", "NoOfImage", "NoOfCSS", "NoOfJS", "NoOfSelfRef", "NoOfEmptyRef",
        "NoOfExternalRef"]
FULL = ROBUST + SIZE


def metrics(y, p, t=0.5):
    pred = (p >= t).astype(int)
    tp, fp = int(((pred == 1) & (y == 1)).sum()), int(((pred == 1) & (y == 0)).sum())
    fn, tn = int(((pred == 0) & (y == 1)).sum()), int(((pred == 0) & (y == 0)).sum())
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    return {"roc_auc": round(float(roc_auc_score(y, p)), 4), "pr_auc": round(float(average_precision_score(y, p)), 4),
            "accuracy": round((tp + tn) / len(y), 4), "precision": round(prec, 4), "recall": round(rec, 4),
            "f1": round(2 * prec * rec / (prec + rec), 4) if prec + rec else 0.0,
            "fpr": round(fp / (fp + tn), 4) if fp + tn else 0.0, "n": int(len(y))}


def export_trees(clf, features):
    """Portable dump of a fitted HistGradientBoostingClassifier (binary)."""
    trees = []
    for it in clf._predictors:
        nodes = it[0].nodes
        trees.append({k: nodes[k].tolist() for k in ("value", "feature_idx", "num_threshold", "missing_go_to_left",
                                                     "left", "right", "is_leaf")})
    return {"features": features, "baseline": float(np.ravel(clf._baseline_prediction)[0]), "trees": trees}


def predict_portable(model, X):
    """Same maths as hyper/analysis/content_model.py (kept here to check the export is exact)."""
    X = np.asarray(X, dtype=float)
    raw = np.full(len(X), model["baseline"])
    for t in model["trees"]:
        node = np.zeros(len(X), dtype=int)
        for _ in range(64):
            leaf = np.array(t["is_leaf"])[node].astype(bool)
            if leaf.all():
                break
            f = np.array(t["feature_idx"])[node]
            thr = np.array(t["num_threshold"])[node]
            v = X[np.arange(len(X)), f]
            go_left = np.where(np.isnan(v), np.array(t["missing_go_to_left"])[node].astype(bool), v <= thr)
            nxt = np.where(go_left, np.array(t["left"])[node], np.array(t["right"])[node])
            node = np.where(leaf, node, nxt)
        raw += np.array(t["value"])[node]
    return 1 / (1 + np.exp(-raw))


def logit(p):
    p = np.clip(p, 1e-4, 1 - 1e-4)
    return np.log(p / (1 - p))


def conformal_sets(p, q):
    """class-conditional (Mondrian) split conformal: score_y = 1 - P(y)."""
    in1 = (1 - p) <= q["phishing"]
    in0 = p <= q["legit"]
    return in1, in0


def main():
    t0 = time.time()
    zpath = os.path.join(ML, "data", "raw", "phiusiil", "phiusiil_phishing_url_dataset.zip")
    with zipfile.ZipFile(zpath) as z:
        ph = pd.read_csv(z.open([n for n in z.namelist() if n.endswith(".csv")][0]))
    ph = ph.rename(columns={"URL": "url"})
    ph["y"] = 1 - ph["label"]                                    # PhiUSIIL: 1 = legitimate -> we use 1 = phishing
    urls = pd.read_csv(os.path.join(ML, "data", "processed", "url_dataset_v1.csv"))
    d = urls.merge(ph[["url", "y"] + FULL], on="url", how="inner").drop_duplicates("url")
    assert (d["y"] == d["label"]).all(), "label mismatch between datasets"
    tr, te = d[d.split == "train"].reset_index(drop=True), d[d.split == "test"].reset_index(drop=True)
    print(f"pages: train {len(tr)} | test {len(te)} (domain-disjoint, same split as URL model v1)")

    res = {"data": {"source": "PhiUSIIL (UCI 967) joined with url_dataset_v1", "train": len(tr), "test": len(te),
                    "train_phishing": int(tr.y.sum()), "test_phishing": int(te.y.sum())}}
    hgb = dict(max_iter=300, learning_rate=0.08, max_leaf_nodes=31, l2_regularization=1.0, random_state=SEED)

    # 1) content models: full vs robust feature set
    models = {}
    for name, feats in (("full", FULL), ("robust", ROBUST)):
        clf = HistGradientBoostingClassifier(**hgb).fit(tr[feats], tr.y)
        p = clf.predict_proba(te[feats])[:, 1]
        res[f"content_{name}"] = {"features": feats, "test": metrics(te.y.values, p)}
        models[name] = (clf, p)
        print(name, res[f"content_{name}"]["test"])

    # 2) adversarial test: "full phishing kit" -> phishing pages get the size/link counts of a typical legit page
    legit_med = tr[tr.y == 0][SIZE].median()
    adv = te[te.y == 1].copy()
    for c in SIZE:
        adv[c] = legit_med[c]
    res["adversarial_cloned_kit"] = {}
    for name, feats in (("full", FULL), ("robust", ROBUST)):
        clf = models[name][0]
        before = float((clf.predict_proba(te[te.y == 1][feats])[:, 1] >= 0.5).mean())
        after = float((clf.predict_proba(adv[feats])[:, 1] >= 0.5).mean())
        res["adversarial_cloned_kit"][name] = {"recall_before": round(before, 4), "recall_after": round(after, 4)}
    print("adversarial", res["adversarial_cloned_kit"])

    # deployed content model = robust (does not depend on collection artefacts)
    clf_r = models["robust"][0]
    portable = export_trees(clf_r, ROBUST)
    p_chk = predict_portable(portable, te[ROBUST].values)
    assert np.abs(p_chk - models["robust"][1]).max() < 1e-6, "portable export differs from scikit-learn"

    # 3) out-of-fold content scores on train (for fusion / conformal fitting without leakage)
    oof_c = np.zeros(len(tr))
    for a, b in StratifiedKFold(5, shuffle=True, random_state=SEED).split(tr, tr.y):
        oof_c[b] = HistGradientBoostingClassifier(**hgb).fit(tr.iloc[a][ROBUST], tr.y.iloc[a]).predict_proba(
            tr.iloc[b][ROBUST])[:, 1]

    # 4) URL-model scores: out-of-fold on train (already saved), real model on test
    import joblib
    import pipeline
    oof = pd.read_csv(os.path.join(ML, "models", "url", "v1", "oof_train_probs.csv"))
    cal = joblib.load(os.path.join(ML, "models", "url", "v1", "calibrator.joblib"))
    tr = tr.merge(oof[["sample_id", "oof_hybrid_stacking"]], on="sample_id", how="left")
    u_tr = cal.predict(tr["oof_hybrid_stacking"].values)
    m = pipeline._load_url_model()
    u_te = pipeline._score_frame(te, m)
    p_c_te = models["robust"][1]
    res["url_v1_on_same_pages"] = {"test": metrics(te.y.values, u_te)}

    # 5) learned fusion (logistic regression on logits) fitted on 80% of train OOF scores, conformal on 20%
    rng = np.random.RandomState(SEED)
    idx = rng.permutation(len(tr))
    fit_i, cal_i = idx[: int(0.8 * len(tr))], idx[int(0.8 * len(tr)):]
    Z = lambda u, c: np.column_stack([logit(u), logit(c), logit(u) * logit(c)])  # noqa: E731
    fus = LogisticRegression(C=1.0, max_iter=1000).fit(Z(u_tr[fit_i], oof_c[fit_i]), tr.y.values[fit_i])
    pf_cal = fus.predict_proba(Z(u_tr[cal_i], oof_c[cal_i]))[:, 1]
    pf_te = fus.predict_proba(Z(u_te, p_c_te))[:, 1]
    res["fusion"] = {"test": metrics(te.y.values, pf_te), "inputs": ["logit(url)", "logit(content)", "interaction"],
                     "coef": [round(float(c), 4) for c in fus.coef_[0]], "intercept": round(float(fus.intercept_[0]), 4)}
    # simple baseline: average of the two probabilities
    res["average_baseline"] = {"test": metrics(te.y.values, (u_te + p_c_te) / 2)}

    # 6) class-conditional split conformal (finite-sample corrected quantile)
    ycal = tr.y.values[cal_i]
    q = {}
    for lab, name in ((1, "phishing"), (0, "legit")):
        s = np.sort(1 - pf_cal[ycal == 1]) if lab == 1 else np.sort(pf_cal[ycal == 0])
        k = int(np.ceil((len(s) + 1) * (1 - ALPHA))) - 1
        q[name] = float(s[min(k, len(s) - 1)])
    in1, in0 = conformal_sets(pf_te, q)
    single = in1 ^ in0
    yte = te.y.values
    covered = np.where(yte == 1, in1, in0)
    pred_single = np.where(in1, 1, 0)[single]
    res["conformal"] = {"alpha": ALPHA, "q": q, "test_coverage": round(float(covered.mean()), 4),
                        "coverage_phishing": round(float(covered[yte == 1].mean()), 4),
                        "coverage_legit": round(float(covered[yte == 0].mean()), 4),
                        "decided_rate": round(float(single.mean()), 4),
                        "accuracy_when_decided": round(float((pred_single == yte[single]).mean()), 4),
                        "unknown_rate": round(float((~single).mean()), 4)}
    print("fusion", res["fusion"]["test"], "\nconformal", res["conformal"])

    # 7) adversarial tests on the URL side (do perturbations flip phishing URLs to safe?)
    sample = te[te.y == 1].sample(min(1500, int(te.y.sum())), random_state=SEED)
    perturb = {
        "add_https": lambda u: u.replace("http://", "https://", 1),
        "trusted_word_path": lambda u: u.rstrip("/") + "/secure/google/microsoft",
        "strip_query": lambda u: u.split("?")[0],
        "homoglyph_o_to_0": lambda u: u.replace("o", "0", 1),
        "long_benign_subdomain": lambda u: u.replace("://", "://www.secure-portal-login-", 1),
    }
    base = pipeline._score_frame(sample, m) >= m["meta"]["decision"]["phishing_if_p_at_least"]
    res["adversarial_url"] = {"n": int(len(sample)), "detected_before": round(float(base.mean()), 4), "attacks": {}}
    for k, fn in perturb.items():
        s2 = sample.copy()
        s2["url"] = s2["url"].map(fn)
        det = pipeline._score_frame(s2, m) >= m["meta"]["decision"]["phishing_if_p_at_least"]
        res["adversarial_url"]["attacks"][k] = round(float(det.mean()), 4)
    print("adv url", res["adversarial_url"])

    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, "model_robust.json"), "w") as f:
        json.dump(portable, f)
    with open(os.path.join(OUT, "fusion.json"), "w") as f:
        json.dump({"coef": fus.coef_[0].tolist(), "intercept": float(fus.intercept_[0]),
                   "inputs": res["fusion"]["inputs"]}, f, indent=2)
    with open(os.path.join(OUT, "conformal.json"), "w") as f:
        json.dump({"alpha": ALPHA, "q": q, "method": "Mondrian split conformal on fused probability"}, f, indent=2)
    legit_ref = tr[tr.y == 0][ROBUST].mean().round(4).to_dict()
    res.update(model_version="content-v1", trained_utc=time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
               deployed="robust", background_mean=legit_ref, seconds=round(time.time() - t0, 1))
    with open(os.path.join(OUT, "metadata.json"), "w") as f:
        json.dump(res, f, indent=2)
    print("saved to", OUT)


if __name__ == "__main__":
    main()
