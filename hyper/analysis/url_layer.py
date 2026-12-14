"""Layer 1: the team-trained URL model (ml/pipeline.py) + domain reputation."""

import os
import sys

from .. import config

sys.path.insert(0, config.ROOT)


def analyze(url):
    try:
        from ml.pipeline import predict_url
    except Exception as e:                                   # the site still works without the model
        return {"layer": "url", "status": "unavailable", "warnings": [f"URL model not loaded: {e}"],
                "decision": "unknown", "prob_phishing": None, "top_factors": [], "evidence": []}
    return predict_url(url)


def model_info():
    """Metadata of the URL model that is actually serving (newest version present), plus history from V2."""
    import json

    def load(v):
        path = os.path.join(config.ROOT, "ml", "models", "url", v, "metadata.json")
        if not os.path.exists(path):
            return None
        with open(path, encoding="utf-8") as f:
            return json.load(f)

    cur = None
    for v in ("v4", "v3", "v2", "v1"):
        cur = load(v)
        if cur:
            cur_v = v
            break
    if not cur:
        return None
    hist = load("v2") or {}
    rep = cur.get("reputation", {}) or {}
    ev = cur.get("evaluation", {}) or {}
    return {
        "version": cur.get("model_version"), "model": cur.get("model"), "trained": cur.get("trained_utc"),
        "test": cur.get("test_metrics", {}), "decision": cur.get("decision", {}),
        "coverage": ev.get("test_coverage"), "decided": ev.get("test_decided_metrics", {}),
        "reputation": rep.get("top_n") if rep.get("enabled") else None,
        "reputation_as_feature": cur_v != "v2" and not rep.get("enabled"),
        # V1 -> V2 comparison table (history); the serving model's own per-source results are in `per_source`
        "comparison": hist.get("comparison") if cur_v != "v2" else cur.get("comparison"),
        "per_source": cur.get("comparison") if cur_v != "v2" else None,
        "data": cur.get("data"), "root_cause": hist.get("root_cause_v1") or cur.get("root_cause_v1"),
    }
