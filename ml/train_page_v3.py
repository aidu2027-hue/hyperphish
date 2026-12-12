"""Page-content model v3 experiment: OLD pages (pages.jsonl, features only) + NEW pages (HF phishing snapshots, Common Crawl legit),
cleaned, de-duplicated, split by registered domain. Independent test = pages_round2.jsonl (fetched by us, never trained on).
Features = page_features.FEATURES minus time-dependent ones (copyright_year) -- phishing snapshots are from 2024, legit pages from 2026."""
import sys, json, glob, collections, random
import numpy as np
sys.path.insert(0, "/home/claude/hyperphish")
from hyper.analysis import page_features as P
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import roc_auc_score, average_precision_score
from sklearn.model_selection import StratifiedGroupKFold
import tldextract
ext = tldextract.TLDExtract(suffix_list_urls=())
D = "/home/claude/proj2/ml/data/raw"
DROP = {"copyright_year", "has_copyright"}
FEATS = [f for f in P.FEATURES if f not in DROP]
def reg(u): return ext(u).top_domain_under_public_suffix or u
def load_old(fn, with_label=True):
    out = []
    for l in open(fn):
        r = json.loads(l)
        if not r.get("ok") or not r.get("features") or r.get("label") not in (0, 1): continue
        out.append({"domain": reg(r["url"]), "label": r["label"], "group": r.get("group") or r.get("source") or "old", "f": r["features"], "url": r["url"]})
    return out
old = load_old(f"{D}/pages/pages.jsonl")
r2 = load_old(f"{D}/pages/pages_round2.jsonl")
r2_domains = {r["domain"] for r in r2}
hf, cc = [], []
for fn in sorted(glob.glob(f"{D}/hfpages/feat_*.jsonl")):
    for l in open(fn):
        r = json.loads(l); hf.append({"domain": r["domain"], "label": 1, "group": "hf_snapshots", "f": r["features"], "kit": r["kit"]})
for fn in sorted(glob.glob(f"{D}/hfpages/cc_*.jsonl")):
    for l in open(fn):
        r = json.loads(l); cc.append({"domain": r["domain"], "label": 0, "group": "cc_tranco200k", "f": r["features"], "kit": ""})
print("raw: old", len(old), "round2", len(r2), "hf", len(hf), "cc", len(cc))
# --- cleaning -----------------------------------------------------------------------------------------------
def evidence(f):   # phishing-label confidence proxy for HF snapshots: page must show credential/payment capture or kit signals
    return (f["n_password"] > 0 or f.get("n_login_forms", 0) > 0 or (f["n_forms"] > 0 and f["n_inputs"] >= 2) or f["form_external"] or f["brand_title_mismatch"]
            or f["brand_text_mismatch"] > 0 or f["js_eval_atob"] or f["js_long_blob"] or f["telegram_or_discord_api"] or f["iframe_hidden"] or f["meta_refresh_external"]
            or f["js_location_external"] or (f["cred_words"] >= 3 and f["text_words_log"] > 2))
n0 = len(hf); hf = [r for r in hf if evidence(r["f"])]; print("hf kept with phishing evidence:", len(hf), "of", n0)
kc = collections.Counter(); keep = []
for r in sorted(hf, key=lambda r: r["domain"]):
    kc[r["kit"]] += 1
    if kc[r["kit"]] <= 15: keep.append(r)          # near-duplicate kit pages capped
hf = keep; print("hf after kit cap:", len(hf))
# legit CC pages: must not be parked/blank; near-identical cap by html size bucket+title len
cc = [r for r in cc if r["f"]["text_words_log"] > 1.5]
allrows = old + hf + cc
# remove anything on a round2 domain (independent test) and exact duplicate feature vectors
seen = set(); rows = []
for r in allrows:
    if r["domain"] in r2_domains: continue
    key = (r["label"], tuple(round(r["f"].get(k, 0), 3) for k in FEATS))
    if key in seen: continue
    seen.add(key); rows.append(r)
# domain must have a single label
lab = collections.defaultdict(set)
for r in rows: lab[r["domain"]].add(r["label"])
rows = [r for r in rows if len(lab[r["domain"]]) == 1]
print("train pool", len(rows), "label", collections.Counter(r["label"] for r in rows), "groups", collections.Counter((r["group"], r["label"]) for r in rows).most_common())
X = np.array([[r["f"].get(k, 0) for k in FEATS] for r in rows], float); y = np.array([r["label"] for r in rows]); g = np.array([r["domain"] for r in rows])
Xr = np.array([[r["f"].get(k, 0) for k in FEATS] for r in r2], float); yr = np.array([r["label"] for r in r2])
def mk(): return HistGradientBoostingClassifier(max_iter=250, learning_rate=0.08, max_leaf_nodes=15, l2_regularization=1.0, class_weight="balanced", random_state=0)
# 1) domain-grouped CV on the pool
oof = np.zeros(len(y))
for tr, te in StratifiedGroupKFold(5, shuffle=True, random_state=1).split(X, y, g):
    m = mk().fit(X[tr], y[tr]); oof[te] = m.predict_proba(X[te])[:, 1]
print("pool domain-grouped CV: AUC %.4f PR-AUC %.4f" % (roc_auc_score(y, oof), average_precision_score(y, oof)))
for grp in sorted(set(r["group"] for r in rows)):
    ix = np.array([r["group"] == grp for r in rows]); print("  ", grp, ix.sum(), "mean oof", round(float(oof[ix].mean()), 3))
# 2) independent: train on whole pool, test on round2 (pages we fetched, never seen)
m = mk().fit(X, y); pr = m.predict_proba(Xr)[:, 1]
def rep(name, p, yy):
    t = np.quantile(p[yy == 0], 0.98)   # threshold at 2% FPR on legit (reported separately)
    print("%-34s AUC %.4f PR %.4f  recall@2%%FPR %.3f  (thr %.3f)" % (name, roc_auc_score(yy, p), average_precision_score(yy, p), (p[yy == 1] >= t).mean(), t))
rep("NEW pool-trained on round2 (indep)", pr, yr)
# no-source-artifact check: train WITHOUT hf/cc (old only) for reference
ix = np.array([r["group"] not in ("hf_snapshots", "cc_tranco200k") for r in rows]); mo = mk().fit(X[ix], y[ix]); rep("OLD-data-only same model on round2", mo.predict_proba(Xr)[:, 1], yr)
# baselines on round2: content v1 logit stored? (features_v1 present) -> use deployed content model
import importlib; sys.path.insert(0, "/home/claude/hyperphish")
from hyper.analysis import content_model as CM
try:
    pc = []
    for l in open(f"{D}/pages/pages_round2.jsonl"):
        r = json.loads(l)
        if not r.get("ok") or not r.get("features") or r.get("label") not in (0, 1): continue
        pc.append(CM.predict(r["features_v1"])["prob"] if hasattr(CM, "predict") else None)
    pc = np.array(pc, float); rep("deployed content v1 on round2", pc, yr)
except Exception as e: print("content v1 baseline unavailable:", e)
np.save("/tmp/pool_oof.npy", oof)
imp = None
from sklearn.inspection import permutation_importance
pi = permutation_importance(m, Xr, yr, n_repeats=3, random_state=0, scoring="roc_auc")
print("top features (round2 permutation):", [(FEATS[i], round(float(pi.importances_mean[i]), 3)) for i in np.argsort(-pi.importances_mean)[:12]])
import os
sys.path.insert(0, "/home/claude/proj2/ml")
from train_content import export_trees
od = "/home/claude/proj2/ml/models/content/v3_candidate"; os.makedirs(od, exist_ok=True)
json.dump(export_trees(m, FEATS), open(f"{od}/model.json", "w"))
json.dump({"model_version": "content-v3.0-candidate", "features": FEATS, "pool": {"rows": int(len(y)), "legit": int((y == 0).sum()), "phishing": int((y == 1).sum()),
   "groups": {f"{a}|{b}": c for (a, b), c in collections.Counter((r["group"], r["label"]) for r in rows).items()}}, "cv_auc_pool_domain_grouped": float(roc_auc_score(y, oof)),
   "round2_auc_independent": float(roc_auc_score(yr, pr)), "dropped_features": sorted(DROP), "background_mean": {k: float(X[y == 0][:, i].mean()) for i, k in enumerate(FEATS)}}, open(f"{od}/metadata.json", "w"), indent=1)
print("exported", od)
