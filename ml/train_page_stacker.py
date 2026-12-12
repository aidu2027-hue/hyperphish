"""Page-content stacker v1: URL-model score + content-v1 score + 51 page features -> one calibrated page score.

Why: on 962 pages fetched and measured live (data the content model was NOT trained on) the deployed fusion catches 51% of
phishing at 2% false positives. This stacker is trained and evaluated ONLY on those pages, with domain-grouped cross-validation
(no domain is ever in train and test together), and is compared with the deployed fusion on the very same pages.

Usage:  python ml/train_page_stacker.py <pages_round2.jsonl> [<labels.jsonl>]
Output: ml/models/content/stacker_v1/{stacker.json, metadata.json}  (only if the quality gate in this file passes)
Honest limits (also written to metadata): 98 phishing pages from public feeds, ~650 domains; labels from feeds with 62 reviewed by hand.
"""
import json, os, sys, time, warnings
warnings.filterwarnings("ignore")
ML = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(ML)
sys.path.insert(0, ROOT)
import numpy as np, tldextract
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GroupKFold
from sklearn.metrics import roc_auc_score, average_precision_score, roc_curve
from hyper.analysis import content_model as CM, page_features as PF
from ml.pipeline import predict_url

OUT = os.path.join(ML, "models", "content", "stacker_v1")
C = 0.05                      # fixed a priori (not tuned on the test folds); sensitivity is reported
REPEATS = 5
ext = tldextract.TLDExtract(suffix_list_urls=())
lg = lambda p: np.log(np.clip(p, 1e-4, 1 - 1e-4) / (1 - np.clip(p, 1e-4, 1 - 1e-4)))


def load(path, labels_path=None):
    drop = set()
    if labels_path and os.path.exists(labels_path):
        for l in open(labels_path, encoding="utf-8"):
            x = json.loads(l)
            if x["page_verdict"] in ("not_phish", "spam"):
                drop.add(x["url"])                 # hand-reviewed: NOT credential phishing although the feed said so
    ver = {}
    if labels_path and os.path.exists(labels_path):
        ver = {json.loads(l)["url"]: json.loads(l)["page_verdict"] for l in open(labels_path, encoding="utf-8")}
    rows, nremoved = [], 0
    for l in open(path, encoding="utf-8"):
        r = json.loads(l)
        if r["url"] in drop and r.get("label") == 1:
            nremoved += 1
        if r.get("ok") and r.get("features_v1") and r.get("features") and r.get("label") in (0, 1) and r["url"] not in drop:
            r["_verified"] = ver.get(r["url"]) in ("phishing", "clone")
            rows.append(r)
    return rows, nremoved


def matrix(rows):
    names = CM._load()["model_robust"]["features"]
    if CM.v3_available():       # content-v3 (trained on old + new data, never on these pages) is the content score
        pc = np.array([CM.predict_v3(r["features"], n_perm=1)["prob_phishing"] for r in rows])
    else:
        pc = CM.proba(np.array([[r["features_v1"][n] for n in names] for r in rows], float))
    pu = np.array([(predict_url(r["url"]).get("prob_phishing") or 0.0) for r in rows])
    v2 = np.array([[float(r["features"].get(k, 0) or 0) for k in PF.FEATURES] for r in rows])
    return pu, pc, v2


def design(pu, pc, v2, use=("url", "content", "v2")):
    a, b = lg(pu), lg(pc)
    cols = []
    if "url" in use: cols.append(a[:, None])
    if "content" in use: cols.append(b[:, None])
    if "url" in use and "content" in use: cols.append((a * b)[:, None])
    if "v2" in use: cols.append(v2)
    return np.hstack(cols)


class Std:
    def fit(self, X): self.m, self.s = X.mean(0), X.std(0) + 1e-6; return self
    def tf(self, X): return (X - self.m) / self.s


def fit_lr(X, y):
    sc = Std().fit(X)
    return sc, LogisticRegression(C=C, max_iter=5000).fit(sc.tf(X), y)


def oof_predict(X, y, groups, repeats=REPEATS):
    oof = np.zeros(len(y))
    ug = np.unique(groups)
    for seed in range(repeats):
        perm = dict(zip(ug, np.random.RandomState(seed).permutation(len(ug))))
        g2 = np.array([perm[g] for g in groups])
        for tr, te in GroupKFold(5).split(X, y, g2):
            sc, m = fit_lr(X[tr], y[tr]); oof[te] += m.predict_proba(sc.tf(X[te]))[:, 1] / repeats
    return oof


def leg_scores(p, y):
    return np.sort(p[y == 0])


def rec_at(y, p, fpr):
    f, t, _ = roc_curve(y, p); return float(t[np.searchsorted(f, fpr, side="right") - 1])


def summary(y, p):
    return {"roc_auc": round(float(roc_auc_score(y, p)), 4), "pr_auc": round(float(average_precision_score(y, p)), 4),
            **{f"recall_at_fpr_{int(f*100)}pct": round(rec_at(y, p, f), 3) for f in (0.01, 0.02, 0.03, 0.05)}}


def main():
    path = sys.argv[1]; lab = sys.argv[2] if len(sys.argv) > 2 else None
    rows, ndrop = load(path, lab)
    y = np.array([r["label"] for r in rows]); groups = np.array([ext(r["url"]).registered_domain or r["url"] for r in rows])
    grp = np.array([r["group"] for r in rows]); ver = np.array([r["_verified"] for r in rows])
    pu, pc, v2 = matrix(rows)
    print(f"pages {len(y)} (legit {(y==0).sum()}, phishing {(y==1).sum()}; {ndrop} reviewed-not-phishing removed), domains {len(set(groups))}")
    deployed = np.array([CM.fuse(float(a), float(b))["prob_phishing"] for a, b in zip(pu, pc)])
    X = design(pu, pc, v2)
    oof = oof_predict(X, y, groups)
    res = {"deployed_fusion": summary(y, deployed), "stacker_oof": summary(y, oof)}
    # verified-phishing-only view (phishing pages a human confirmed) vs all legit
    keep = (y == 0) | ver
    res["deployed_fusion_verified_only"] = summary(y[keep], deployed[keep]); res["stacker_oof_verified_only"] = summary(y[keep], oof[keep])
    # ablations (same protocol)
    res["ablation"] = {n: summary(y, oof_predict(design(pu, pc, v2, use), y, groups, 2))
                       for n, use in (("no_url_score", ("content", "v2")), ("no_content_v1_score", ("url", "v2")), ("only_page_features", ("v2",)), ("scores_only", ("url", "content")))}
    # sensitivity of the regularisation constant
    global C
    sens = {}
    for c in (0.01, 0.2):
        C = c; sens[str(c)] = summary(y, oof_predict(X, y, groups, 2))
    C = 0.05; res["C_sensitivity"] = sens
    # bootstrap (resampling DOMAINS) of the difference stacker - deployed
    rng = np.random.RandomState(0); ug = np.unique(groups); idx = {g: np.where(groups == g)[0] for g in ug}
    dA, dR = [], []
    for _ in range(400):
        pick = np.concatenate([idx[g] for g in rng.choice(ug, len(ug))])
        if y[pick].sum() < 10: continue
        dA.append(roc_auc_score(y[pick], oof[pick]) - roc_auc_score(y[pick], deployed[pick]))
        dR.append(rec_at(y[pick], oof[pick], .02) - rec_at(y[pick], deployed[pick], .02))
    res["bootstrap_diff_95ci"] = {"roc_auc": [round(float(np.percentile(dA, 2.5)), 3), round(float(np.percentile(dA, 97.5)), 3)],
                                  "recall_at_fpr_2pct": [round(float(np.percentile(dR, 2.5)), 3), round(float(np.percentile(dR, 97.5)), 3)]}
    # operating thresholds from the out-of-fold scores
    leg, ph = np.sort(oof[y == 0]), oof[y == 1]
    t_hi = float(np.quantile(leg, 0.98))                   # <=2% of legit pages are called phishing
    t_lo = float(np.quantile(ph, 0.05))                    # <=5% of phishing pages are called legit
    t_lo = min(t_lo, t_hi)
    dec = np.where(oof >= t_hi, "phishing", np.where(oof < t_lo, "legit", "unknown"))
    res["operating_point"] = {"phishing_if_p_at_least": round(t_hi, 4), "legit_if_p_below": round(t_lo, 4),
        "legit_called_phishing": round(float(((dec == "phishing") & (y == 0)).sum() / (y == 0).sum()), 4),
        "phishing_called_phishing": round(float(((dec == "phishing") & (y == 1)).sum() / (y == 1).sum()), 4),
        "phishing_called_legit": round(float(((dec == "legit") & (y == 1)).sum() / (y == 1).sum()), 4),
        "legit_called_legit": round(float(((dec == "legit") & (y == 0)).sum() / (y == 0).sum()), 4),
        "unknown_share": round(float((dec == "unknown").mean()), 4),
        "false_phishing_by_group": {g: int(((dec == "phishing") & (y == 0) & (grp == g)).sum()) for g in sorted(set(grp[y == 0]))},
        "legit_by_group": {g: int(((y == 0) & (grp == g)).sum()) for g in sorted(set(grp[y == 0]))}}
    dep_dec = np.array([CM.fuse(float(a), float(b))["decision"] for a, b in zip(pu, pc)])
    res["deployed_decisions"] = {"legit_called_phishing": round(float(((dep_dec == "phishing") & (y == 0)).sum() / (y == 0).sum()), 4),
                                 "phishing_called_phishing": round(float(((dep_dec == "phishing") & (y == 1)).sum() / (y == 1).sum()), 4),
                                 "phishing_called_legit": round(float(((dep_dec == "legit") & (y == 1)).sum() / (y == 1).sum()), 4),
                                 "unknown_share": round(float((dep_dec == "unknown").mean()), 4)}
    print(json.dumps(res, indent=1, ensure_ascii=False))

    # ---- quality gate: the stacker is exported only if it clearly beats the deployed fusion on the same pages
    g = res
    ok = (g["stacker_oof"]["roc_auc"] >= g["deployed_fusion"]["roc_auc"] + 0.02
          and g["stacker_oof"]["recall_at_fpr_2pct"] >= g["deployed_fusion"]["recall_at_fpr_2pct"] + 0.10
          and g["bootstrap_diff_95ci"]["roc_auc"][0] > 0
          and g["stacker_oof_verified_only"]["recall_at_fpr_2pct"] >= g["deployed_fusion_verified_only"]["recall_at_fpr_2pct"]
          and g["operating_point"]["legit_called_phishing"] <= 0.03)
    print("QUALITY GATE:", "PASS" if ok else "FAIL")
    if not ok:
        return
    sc, m = fit_lr(X, y)
    names = ["logit_url", "logit_content_v1", "logit_url_x_content"] + list(PF.FEATURES)
    os.makedirs(OUT, exist_ok=True)
    json.dump({"names": names, "mean": sc.m.tolist(), "scale": sc.s.tolist(), "coef": m.coef_[0].tolist(), "intercept": float(m.intercept_[0]),
               "phishing_if_p_at_least": t_hi, "legit_if_p_below": t_lo,
               "parity": [{"x": X[i].tolist(), "p": float(m.predict_proba(sc.tf(X[i:i + 1]))[0, 1])} for i in (0, 400, 900)]},
              open(os.path.join(OUT, "stacker.json"), "w"), indent=1)
    # ---- content-only variant: NO URL score at all, so the "page content" verdict is independent of URL analysis
    Xc = design(pu, pc, v2, ("content", "v2")); oofc = oof_predict(Xc, y, groups)
    res["content_only"] = summary(y, oofc)
    c_hi = float(np.quantile(leg_scores(oofc, y), 0.98)); c_lo = min(float(np.quantile(oofc[y == 1], 0.05)), c_hi)
    cdec = np.where(oofc >= c_hi, "phishing", np.where(oofc < c_lo, "legit", "unknown"))
    res["content_only"]["operating_point"] = {"phishing_if_p_at_least": round(c_hi, 4), "legit_if_p_below": round(c_lo, 4),
        "legit_called_phishing": round(float(((cdec == "phishing") & (y == 0)).sum() / (y == 0).sum()), 4),
        "phishing_called_phishing": round(float(((cdec == "phishing") & (y == 1)).sum() / (y == 1).sum()), 4),
        "phishing_called_legit": round(float(((cdec == "legit") & (y == 1)).sum() / (y == 1).sum()), 4),
        "unknown_share": round(float((cdec == "unknown").mean()), 4)}
    if res["content_only"]["roc_auc"] >= 0.95 and res["content_only"]["recall_at_fpr_2pct"] >= 0.55:
        scc, mc = fit_lr(Xc, y)
        json.dump({"names": ["logit_content_v1"] + list(PF.FEATURES), "mean": scc.m.tolist(), "scale": scc.s.tolist(), "coef": mc.coef_[0].tolist(),
                   "intercept": float(mc.intercept_[0]), "phishing_if_p_at_least": c_hi, "legit_if_p_below": c_lo,
                   "parity": [{"x": Xc[i].tolist(), "p": float(mc.predict_proba(scc.tf(Xc[i:i + 1]))[0, 1])} for i in (0, 400, 900)]},
                  open(os.path.join(OUT, "stacker_content_only.json"), "w"), indent=1)
        print("content-only variant: PASS", res["content_only"]["roc_auc"], res["content_only"]["recall_at_fpr_2pct"])
    else:
        print("content-only variant: FAIL (not exported)")
    json.dump({"model_version": "page-stacker-v1", "trained_utc": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()), "C": C,
               "data": {"pages": int(len(y)), "legit": int((y == 0).sum()), "phishing": int((y == 1).sum()), "domains": int(len(set(groups))),
                        "source": "pages fetched live Dec 2026 (legit: sitemaps/GitHub homepages/hosted/login pages; phishing: public feeds), not used by content-v1",
                        "reviewed_removed": ndrop},
               "evaluation": "5x repeated 5-fold cross-validation grouped by registered domain; thresholds from out-of-fold scores",
               "results": res,
               "limits": ["only ~98 phishing pages from public feeds; confidence intervals are wide",
                          "evaluation data are also the training data of the final model (cross-validation estimates generalisation)",
                          "legit pages come from a few collection sources; real traffic differs",
                          "the URL-model score may be optimistic on some of these domains (URL v3 was trained on other data that can overlap)"]},
              open(os.path.join(OUT, "metadata.json"), "w"), indent=1, ensure_ascii=False)
    print("written", OUT)


if __name__ == "__main__":
    main()
