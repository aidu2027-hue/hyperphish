"""Score a list of URLs (one per line) with the deployed URL layer; print flagged ones."""
import sys, os, json
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT); sys.path.insert(0, os.path.join(ROOT, "ml"))
try:
    import _loss
except ImportError:
    import sklearn._loss._loss as _l; sys.modules["_loss"] = _l
from ml.pipeline import predict_url
urls = [u.strip() for u in open(sys.argv[1], encoding="utf-8") if u.strip()]
res = [(u, predict_url(u)) for u in urls]
from collections import Counter
print(Counter(r["decision"] for _, r in res))
for u, r in res:
    if r["decision"] != "legit":
        print(r["decision"], r["prob_phishing"], r.get("parts"), u)
