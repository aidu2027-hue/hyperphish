"""Score the transparent intent rules on hand-labelled phishing pages and count how often they label legit pages.
Usage: python ml/eval/score_intent.py <labels.jsonl> <pages_round2.jsonl>
Only 86 labelled pages exist (credential 50, crypto 23, scam 6, malware 4, banking 3): per-class numbers for the small classes are indicative only."""
import json, os, sys, collections
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from hyper.analysis import intent

PRI = ["malware_delivery", "crypto_theft", "banking_fraud", "payment_theft", "otp_theft", "credential_theft", "delivery_scam", "scam_other"]


def run(r):
    f = r.get("features", {}) or {}
    facts = {"title": r.get("info", {}).get("title", ""), "password_fields": f.get("n_password", 0), "inputs": f.get("n_inputs", 0),
             "email_fields": f.get("n_email_inputs", 0), "brands_on_page": []}
    out = intent.analyze(r["url"], {"evidence": []}, {"status": "ok", "facts": facts, "page_text": r.get("text", "")})
    out = intent.assess(out, "Dangerous")
    run.last_conf = {l["key"]: l["confidence"] for l in out["labels"]}
    keys = [l["key"] for l in out["labels"]]
    return [k for k in PRI if k in keys]


def main():
    rows = [json.loads(l) for l in open(sys.argv[1], encoding="utf-8")]
    rows = [r for r in rows if r.get("intent") not in (None, "unclear")]
    tier = collections.defaultdict(lambda: [0, 0])
    tp = collections.Counter(); n = collections.Counter(); fp = collections.Counter(); hit_any = collections.Counter()
    for r in rows:
        got = run(r); n[r["intent"]] += 1
        if got:
            t = tier[run.last_conf[got[0]]]; t[0] += 1; t[1] += got[0] == r["intent"]
        if got: tp[r["intent"]] += got[0] == r["intent"]; hit_any[r["intent"]] += r["intent"] in got
        for k in got[:1]: fp[k] += k != r["intent"]
    print("class, n, primary_correct, label_present, wrong_primary_calls")
    for c in n: print(c, n[c], tp[c], hit_any[c], fp[c])
    print("accuracy of primary:", round(sum(tp.values()) / len(rows), 3), "labelled any:", round(sum(hit_any.values()) / len(rows), 3))
    print("primary label accuracy by confidence tier [n, correct]:", dict(tier))
    if len(sys.argv) > 2:
        legit = [json.loads(l) for l in open(sys.argv[2], encoding="utf-8")]
        legit = [r for r in legit if r.get("ok") and r.get("label") == 0 and r.get("text") is not None]
        c = collections.Counter(); anyl = 0
        for r in legit:
            r["features"] = r.get("features_v1") and {"n_password": r.get("features", {}).get("n_password", 0)} or r.get("features", {})
            g = run(r); anyl += bool(g); c.update(g[:1])
        print("legit pages with any intent label:", anyl, "/", len(legit), dict(c))


main()
