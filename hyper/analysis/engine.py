"""Multi-layer evidence engine: one place that turns the opinions of independent layers into a verdict.

An *opinion* is {"layer", "group", "state": bad|warn|good|none, "points", "hard", "note"}.
  group  = which independent source it comes from (auth, sender, text, link, file, url, content, infra, intel ...).
  none   = the layer could not look (no DNS, nothing to scan): it is NOT evidence of safety.
Rules (written here, shown to the user, not learned):
  * score = sum of bad/warn points, each group capped at 60, then +10 when two or more groups independently raise >= 15 points;
  * Dangerous  : score >= danger_at;  Suspicious: score >= suspicious_at;
  * Safe       : below those AND at least one layer positively checked and found clean ("good");
  * Unknown    : below those AND no layer could confirm anything ("Not Enough Evidence" - never "Safe" by default);
  * confidence : high = 2+ independent groups agree, medium = one group, low = nothing conclusive.
"""

GROUP_CAP = 60


def fuse(opinions, danger_at=60, suspicious_at=30):
    by_group, good, none = {}, [], []
    for o in opinions:
        st = o.get("state")
        if st in ("bad", "warn"):
            by_group[o["group"]] = by_group.get(o["group"], 0) + int(o.get("points", 0))
        elif st == "good":
            good.append(o)
        else:
            none.append(o)
    capped = {g: min(p, GROUP_CAP) for g, p in by_group.items()}
    score = sum(capped.values())
    strong = [g for g, p in capped.items() if p >= 15]
    if len(strong) >= 2:
        score += 10
    score = min(100, score)
    if score >= danger_at:
        verdict = "Dangerous"
    elif score >= suspicious_at:
        verdict = "Suspicious"
    elif good:
        verdict = "Safe"
    else:
        verdict = "Unknown"
    agree = len(strong) if verdict in ("Dangerous", "Suspicious") else len({o["group"] for o in good})
    confidence = "high" if agree >= 2 else "medium" if agree == 1 else "low"
    layers = [{"layer": o["layer"], "group": o["group"], "state": o["state"], "points": o.get("points", 0), "note": o.get("note", "")}
              for o in opinions]
    return {"verdict": verdict, "score": score, "confidence": confidence, "groups": capped,
            "corroborated": len(strong) >= 2, "layers": layers}
