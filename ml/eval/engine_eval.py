"""Offline evaluation of the evidence engine (hyper/analysis/assess.py) on labelled pages.

Input: ml/reports/page_v2_predictions.csv written by the training scripts (columns: url, group, label, split, p_url_v2, p_content, p_fusion).
No domain-age / certificate data exists for these rows, so the engine runs with ONLY the learned families (link, content) — this measures how it
behaves when everything else is unavailable. Two scenarios: page readable (fusion of link+content) and page unreadable (link only).
Usage: python ml/eval/engine_eval.py path/to/page_v2_predictions.csv
"""
import json
import os
import sys

import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from hyper.analysis.assess import assess  # noqa: E402


def layers(row, readable):
    L = {"url": {"status": "ok", "prob_phishing": float(getattr(row, "p_url_v4", row.p_url_v2))}, "intel": {"hits": []}, "vt": {"status": "skipped"}, "lookalike": {"evidence": []},
         "visual": {"status": "skipped"}, "infra": {}, "fusion": None}
    if readable:
        L["content"] = {"status": "ok", "score": 0, "evidence": [], "facts": {"title": "x", "text_chars": 3000}, "page_only": {"prob_phishing": float(row.p_content)}}
        L["fusion"] = {"prob_phishing": float(row.p_fusion)}
    else:
        L["content"] = {"status": "blocked", "facts": {}}
    return L


def table(df, readable):
    out = {}
    for lab, name in ((1, "phishing"), (0, "legit")):
        sub = df[df.label == lab]
        lv = pd.Series([assess(layers(r, readable))["level"] for r in sub.itertuples()]) if len(sub) else pd.Series(dtype=str)
        out[name] = {"n": int(len(sub)), **{k: int((lv == k).sum()) for k in ("Safe", "Unknown", "Suspicious", "Dangerous")}}
    return out


if __name__ == "__main__":
    d = pd.read_csv(sys.argv[1])
    res = {}
    for split, df in (("test", d[d.split == "test"]), ("all", d)):
        res[split] = {"page_readable": table(df, True), "page_blocked_link_only": table(df, False)}
    groups = {}
    for g, df in d.groupby("group"):
        groups[g] = {"readable": table(df, True), "blocked": table(df, False)}
    print(json.dumps({"overall": res, "by_group": groups}, indent=1, ensure_ascii=False))
