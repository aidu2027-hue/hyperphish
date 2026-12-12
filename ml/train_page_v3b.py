"""Content model recipe comparison on INDEPENDENT, domain-disjoint tests.
Pool = old pages + HF phishing snapshots + Common Crawl legit + Common Crawl brand-owner pages. Tests: (T1) round2 955 pages fetched by us (never in pool),
(T2) 20% of pool DOMAINS held out (grouped split, never trained on). Threshold for each candidate is chosen on domain-grouped OOF of the TRAIN part only
(2% FPR on legit), then applied unchanged to T1 and T2."""
import sys, json, glob, collections, os
import numpy as np
sys.path.insert(0, "/home/claude/hyperphish"); sys.path.insert(0, "/home/claude/proj2/ml")
from hyper.analysis import page_features as P
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
from sklearn.metrics import roc_auc_score, average_precision_score, confusion_matrix
from sklearn.model_selection import StratifiedGroupKFold
import tldextract
ext = tldextract.TLDExtract(suffix_list_urls=())
reg = lambda u: ext(u).top_domain_under_public_suffix or u
D = "/home/claude/proj2/ml/data/raw"
BASE = [f for f in P.FEATURES if f not in ("copyright_year", "has_copyright")]
def load_old(fn):
    out = []
    for l in open(fn):
        r = json.loads(l)
        if r.get("ok") and r.get("features") and r.get("label") in (0, 1):
            out.append({"domain": reg(r["url"]), "label": r["label"], "group": r.get("group") or r.get("source") or "old", "f": r["features"]})
    return out
def load_new(pat, label, group):
    return [{"domain": r["domain"], "label": label, "group": group, "f": r["features"], "kit": r.get("kit", "")} for fn in sorted(glob.glob(pat)) for r in map(json.loads, open(fn))]
old = load_old(f"{D}/pages/pages.jsonl"); r2 = load_old(f"{D}/pages/pages_round2.jsonl"); r2d = {r["domain"] for r in r2}
hf = load_new(f"{D}/hfpages/feat_*.jsonl", 1, "hf_snapshots"); cc = load_new(f"{D}/hfpages/cc_[0-9]*.jsonl", 0, "cc_tranco200k")
bo = load_new(f"{D}/hfpages/cc_brand_owner.jsonl", 0, "cc_brand_owner") + load_new(f"{D}/hfpages/cc_brand_login.jsonl", 0, "cc_brand_owner")
def evidence(f):
    return (f["n_password"] > 0 or f.get("n_login_forms", 0) > 0 or (f["n_forms"] > 0 and f["n_inputs"] >= 2) or f["form_external"] or f["brand_title_mismatch"]
            or f["brand_text_mismatch"] > 0 or f["js_eval_atob"] or f["js_long_blob"] or f["telegram_or_discord_api"] or f["iframe_hidden"] or f["meta_refresh_external"]
            or f["js_location_external"] or (f["cred_words"] >= 3 and f["text_words_log"] > 2))
hf = [r for r in hf if evidence(r["f"])]; kc = collections.Counter(); keep = []
for r in sorted(hf, key=lambda r: r["domain"]):
    kc[r["kit"]] += 1
    if kc[r["kit"]] <= 15: keep.append(r)
hf = keep
cc = [r for r in cc if r["f"]["text_words_log"] > 1.5]; bo = [r for r in bo if r["f"]["text_words_log"] > 1.5]
rows, seen = [], set()
for r in old + hf + cc + bo:
    if r["domain"] in r2d: continue
    r["f"] = dict(r["f"]); r["f"].update(P.derive(r["f"]))
    k = (r["label"], tuple(round(r["f"].get(x, 0), 3) for x in BASE))
    if k in seen: continue
    seen.add(k); rows.append(r)
lab = collections.defaultdict(set)
for r in rows: lab[r["domain"]].add(r["label"])
rows = [r for r in rows if len(lab[r["domain"]]) == 1]
print("pool", len(rows), collections.Counter(r["label"] for r in rows), collections.Counter(r["group"] for r in rows).most_common(8))
FE = BASE + P.DERIVED
y = np.array([r["label"] for r in rows]); g = np.array([r["domain"] for r in rows]); grp = np.array([r["group"] for r in rows])
def M(rs, cols): return np.array([[r["f"].get(k, 0) for k in cols] for r in rs], float)
for r in r2: r["f"] = dict(r["f"]); r["f"].update(P.derive(r["f"]))
yr = np.array([r["label"] for r in r2])
# fixed split: 20% of domains held out (stratified by label, grouped)
sp = list(StratifiedGroupKFold(5, shuffle=True, random_state=42).split(np.zeros(len(y)), y, g))
tr, te = sp[0][0], sp[0][1]
print("train", len(tr), "T2 held-out domains rows", len(te), "legit", int((y[te] == 0).sum()), "phish", int((y[te] == 1).sum()))
def hgb(**kw):
    a = dict(max_iter=250, learning_rate=0.08, max_leaf_nodes=15, l2_regularization=1.0, class_weight="balanced", random_state=0); a.update(kw)
    return lambda: HistGradientBoostingClassifier(**a)
def lr(): return make_pipeline(StandardScaler(), LogisticRegression(C=0.3, max_iter=3000, class_weight="balanced"))
CANDS = {
  "A  v3 recipe (no brand data, base feats)": dict(mk=hgb(), cols=BASE, use=lambda rs: [i for i, r in enumerate(rs) if r["group"] != "cc_brand_owner"]),
  "B  + brand-owner data": dict(mk=hgb(), cols=BASE, use=None),
  "C  + derived features": dict(mk=hgb(), cols=FE, use=None),
  "D  C, legit-login/brand weight x3": dict(mk=hgb(), cols=FE, use=None, w=lambda rs: np.array([3.0 if (r["label"] == 0 and (r["f"]["n_password"] > 0 or r["f"].get("n_login_forms", 0) > 0 or r["group"] == "cc_brand_owner")) else 1.0 for r in rs])),
  "E  C, shallower trees (8 leaves, 400 it)": dict(mk=hgb(max_leaf_nodes=8, max_iter=400, learning_rate=0.05), cols=FE, use=None),
  "F  logistic regression on C features": dict(mk=lr, cols=FE, use=None),
}
def fit(c, idx):
    rs = [rows[i] for i in idx]
    if c["use"]: idx = [idx[i] for i in c["use"](rs)]; rs = [rows[i] for i in idx]
    X = M(rs, c["cols"]); yy = np.array([r["label"] for r in rs]); m = c["mk"]()
    w = c["w"](rs) if "w" in c else None
    if w is not None and not hasattr(m, "steps"): m.fit(X, yy, sample_weight=w)
    else: m.fit(X, yy)
    return m
def thr(c, idx):                      # threshold: 2% FPR on legit, from domain-grouped OOF inside the train part only
    idx = np.array(idx); oof = np.zeros(len(idx)); yy = y[idx]
    for a, b in StratifiedGroupKFold(4, shuffle=True, random_state=7).split(np.zeros(len(idx)), yy, g[idx]):
        m = fit(c, list(idx[a])); oof[b] = m.predict_proba(M([rows[i] for i in idx[b]], c["cols"]))[:, 1]
    return float(np.quantile(oof[yy == 0], 0.98))
def rep(tag, p, yy, t, extra=None):
    pred = p >= t; tn, fp, fn, tp = confusion_matrix(yy, pred).ravel()
    pr, rc = tp / max(tp + fp, 1), tp / max(tp + fn, 1)
    s = "%-9s n=%-5d AUC %.4f PR-AUC %.4f | TN %d FP %d FN %d TP %d | P %.3f R %.3f F1 %.3f FPR %.3f" % (tag, len(yy), roc_auc_score(yy, p), average_precision_score(yy, p), tn, fp, fn, tp, pr, rc, 2 * pr * rc / max(pr + rc, 1e-9), fp / max(fp + tn, 1))
    print("   " + s)
res = {}
for name, c in CANDS.items():
    print(name); t = thr(c, list(tr)); m = fit(c, list(tr))
    p2 = m.predict_proba(M([rows[i] for i in te], c["cols"]))[:, 1]; p1 = m.predict_proba(M(r2, c["cols"]))[:, 1]
    rep("T2 pool", p2, y[te], t); rep("T1 round2", p1, yr, t)
    for gname in ("cc_brand_owner", "legit_login", "legit_known_login"):
        ix = np.array([grp[i] == gname for i in te])
        if ix.sum(): print("      FPR on held-out %-18s n=%-4d flagged %.3f" % (gname, ix.sum(), (p2[ix] >= t).mean()))
    ixr = np.array([r["group"] in ("legit_login", "legit_known_login", "legit_brand_home") for r in r2])
    print("      round2 legit login/brand pages n=%d flagged %.3f" % (ixr.sum(), (p1[ixr] >= t).mean()))
    res[name] = (m, c, t, p1)
import pickle; pickle.dump({k: (v[2], v[1]["cols"]) for k, v in res.items()}, open("/tmp/v3b_thr.pkl", "wb"))
