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
    import json
    path = os.path.join(config.ROOT, "ml", "models", "url", "v2", "metadata.json")
    if not os.path.exists(path):
        path = os.path.join(config.ROOT, "ml", "models", "url", "v1", "metadata.json")
    if not os.path.exists(path):
        return None
    m = json.load(open(path, encoding="utf-8"))
    return {
        "version": m.get("model_version"), "model": m.get("model"), "trained": m.get("trained_utc"),
        "test": m.get("test_metrics", {}), "decision": m.get("decision", {}),
        "coverage": m.get("evaluation", {}).get("test_coverage"),
        "decided": m.get("evaluation", {}).get("test_decided_metrics", {}),
        "reputation": m.get("reputation", {}).get("top_n") if m.get("reputation", {}).get("enabled") else None,
        "comparison": m.get("comparison"), "data": m.get("data"), "root_cause": m.get("root_cause_v1"),
    }
