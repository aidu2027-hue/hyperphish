"""Evaluate the page-content path (content model v1, URL model, deployed fusion) on pages that were fetched and measured
live (ml/data/raw/pages/pages_round2.jsonl) — data the content model was NOT trained on.
Usage: python ml/eval/score_pages.py <path-to-pages_round2.jsonl>"""
import json, os, sys, collections
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
import numpy as np
from sklearn.metrics import roc_auc_score
from hyper.analysis import content_model as CM
from ml.pipeline import predict_url

rows = []
for line in open(sys.argv[1], encoding="utf-8"):
    r = json.loads(line)
    if r.get("ok") and r.get("features_v1") and r.get("label") in (0, 1):
        rows.append(r)
names = CM._load()["model_robust"]["features"]
X = np.array([[r["features_v1"][n] for n in names] for r in rows], float)
y = np.array([r["label"] for r in rows])
pc = CM.proba(X)
pu = np.array([(predict_url(r["url"]).get("prob_phishing") or 0.0) for r in rows])
fu = [CM.fuse(float(a), float(b)) for a, b in zip(pu, pc)]
pf = np.array([f["prob_phishing"] for f in fu]); dec = np.array([f["decision"] for f in fu])
grp = np.array([r["group"] for r in rows]); login = np.array([("login" in r["group"]) for r in rows])


def rep(name, p, thr=0.5):
    pr = p >= thr
    fpr = pr[y == 0].mean(); rec = pr[y == 1].mean()
    print(f"{name:34s} AUC {roc_auc_score(y, p):.3f}  FPR@{thr} {fpr:.1%}  recall {rec:.1%}  FPR(login pages) {pr[(y==0)&login].mean():.1%}")


print(f"pages: {len(y)}  legit {int((y==0).sum())}  phishing {int((y==1).sum())}")
rep("content v1 alone", pc); rep("URL model alone", pu); rep("deployed fusion", pf)
for d in ("phishing", "legit", "unknown"):
    print(f"  fusion decision={d:8s} legit {int(((dec==d)&(y==0)).sum()):4d}  phishing {int(((dec==d)&(y==1)).sum()):4d}")
print("false 'phishing' decisions by group:", dict(collections.Counter(grp[(dec == 'phishing') & (y == 0)])))
print("legit groups:", dict(collections.Counter(grp[y == 0])))
