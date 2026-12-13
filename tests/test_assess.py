"""Evidence engine: general behaviour on synthetic cases (no site names, no lists)."""
import random
import unittest

from hyper.analysis.assess import assess

RANK = {"Safe": 0, "Unknown": 1, "Suspicious": 2, "Dangerous": 3}


def layers(p_url=0.02, content="ok", p_page=0.02, p_fusion=None, age=None, org=None, covers=True, tls=True, hits=None, vt_mal=0, lookalike=None,
           visual=None, evidence=None, thin=False, title="Shop"):
    c = {"status": "ok", "score": 0, "evidence": list(evidence or []), "facts": {"title": title, "text_chars": 40 if thin else 3000, "js_shell": thin},
         "page_only": {"prob_phishing": p_page, "decision": "legit" if p_page < 0.115 else "phishing" if p_page >= 0.394 else "unknown"}}
    if content == "blocked":
        c = {"status": "blocked", "facts": {"protection": "Cloudflare", "fetch_attempts": [{"via": "direct", "status": 403}] * 3}}
    elif content == "unavailable":
        c = {"status": "unavailable", "reason": "OSError", "facts": {}}
    elif content == "blockpage":
        c["facts"].update(title="Your request has been blocked.", text_chars=90)
    L = {"url": {"status": "ok", "prob_phishing": p_url}, "content": c, "intel": {"hits": hits or []}, "vt": {"status": "skipped"},
         "lookalike": {"evidence": lookalike or []}, "visual": {"status": "ok", "evidence": visual or []}, "fusion": None,
         "infra": {"status": "ok", "tls": {"status": "ok", "issuer": "CA", "org": org, "age_days": 100, "covers_host": covers, "expired": False} if tls else {"status": "error"},
                   "whois": {"status": "ok", "age_days": age} if age is not None else {"status": "error"}}}
    if p_fusion is not None:
        L["fusion"] = {"prob_phishing": p_fusion, "decision": "legit"}
    return L


class Engine(unittest.TestCase):
    def test_refusal_alone_is_not_danger_and_not_safety(self):
        a = assess(layers(p_url=0.3, content="blocked"))
        self.assertEqual(a["level"], "Unknown"); self.assertFalse(a["content_checked"]); self.assertTrue(any("لم يُفحص" in m or "منع الفحص" in m for m in a["missing"]))

    def test_independent_positive_signals_make_an_unread_site_safe_with_medium_confidence(self):
        a = assess(layers(p_url=0.02, content="blocked", age=6000, org="Some Org Ltd"))
        self.assertEqual(a["level"], "Safe"); self.assertEqual(a["confidence"], "medium"); self.assertGreaterEqual(len(a["positive_signals"]), 2)

    def test_link_alone_never_gives_safe(self):
        a = assess(layers(p_url=0.001, content="blocked", age=None, tls=False))
        self.assertNotEqual(a["level"], "Safe")                       # a clean-looking link (or fame inside the model) is one signal, not two

    def test_unread_site_with_old_domain_and_dv_certificate(self):
        a = assess(layers(p_url=0.02, content="blocked", age=3000))
        self.assertEqual(a["level"], "Safe")                          # link + mature domain are two independent signals
        self.assertEqual(assess(layers(p_url=0.02, content="blocked", age=300, tls=False))["level"], "Unknown")

    def test_young_domain_that_refuses_scanners_is_suspicious_but_young_alone_is_not_blocked_penalty(self):
        blocked = assess(layers(p_url=0.02, content="blocked", age=10))
        readable = assess(layers(p_url=0.02, content="ok", p_page=0.02, age=10))
        self.assertGreater(blocked["posterior"], readable["posterior"])               # cloaking suspicion needs the real red flag (young domain)
        self.assertEqual(blocked["level"], "Suspicious")
        old = assess(layers(p_url=0.02, content="blocked", age=4000))
        self.assertNotIn("cloaking", " ".join(f["detail"] for f in old["families"]))

    def test_hard_evidence_cannot_be_outvoted_by_good_reputation_signals(self):
        good = dict(age=9000, org="Big Corp")
        self.assertEqual(assess(layers(p_url=0.001, hits=[{"source": "feed-a"}], **good))["level"], "Dangerous")
        self.assertEqual(assess(layers(p_url=0.001, evidence=[{"severity": "critical", "description": "sends data to a bot"}], **good))["level"], "Dangerous")
        self.assertIn(assess(layers(p_url=0.001, evidence=[{"severity": "high", "description": "login posts elsewhere"}], **good))["level"], ("Suspicious", "Dangerous"))
        self.assertIn(assess(layers(p_url=0.001, lookalike=[{"severity": "high", "description": "typosquat"}], **good))["level"], ("Suspicious", "Dangerous"))
        self.assertIn(assess(layers(p_url=0.001, visual=[{"description": "brand favicon"}], **good))["level"], ("Suspicious", "Dangerous"))

    def test_blocking_does_not_hide_a_feed_hit(self):
        self.assertEqual(assess(layers(content="blocked", hits=[{"source": "x"}]))["level"], "Dangerous")

    def test_block_page_is_treated_as_unreadable(self):
        a = assess(layers(content="blockpage", p_page=0.001))
        self.assertEqual(a["content_state"], "blocked")

    def test_readable_benign_site_is_safe_without_infra(self):
        a = assess(layers(p_url=0.02, p_page=0.02, tls=False))
        self.assertEqual(a["level"], "Safe"); self.assertTrue(a["content_checked"])

    def test_strong_learned_phishing_signal(self):
        self.assertIn(assess(layers(p_url=0.99, p_page=0.9, p_fusion=0.99, age=5000, org="X"))["level"], ("Suspicious", "Dangerous"))   # old domain + OV cert: possibly compromised, never Safe
        self.assertEqual(assess(layers(p_url=0.99, p_page=0.9, p_fusion=0.99, age=20))["level"], "Dangerous")

    def test_unreachable_page_with_phishing_link_still_judged_from_the_link(self):
        a = assess(layers(p_url=0.97, content="unavailable", age=40))
        self.assertIn(a["level"], ("Suspicious", "Dangerous"))

    def test_thin_js_shell_is_less_reliable_than_full_page(self):
        thin, full = assess(layers(p_url=0.3, p_page=0.9, thin=True)), assess(layers(p_url=0.3, p_page=0.9))
        self.assertGreater(full["posterior"], thin["posterior"])

    def test_confidence_never_high_when_page_unread(self):
        for age in (None, 10, 5000):
            self.assertNotEqual(assess(layers(content="blocked", age=age, org="O"))["confidence"], "high")

    def test_every_family_is_explained(self):
        a = assess(layers(content="blocked", age=500))
        self.assertTrue(all(f["detail"] and f["title"] for f in a["families"]))
        self.assertTrue(0 <= a["score"] <= 100 and 0 <= a["posterior"] <= 1)

    def test_properties_over_random_cases(self):
        rnd = random.Random(7)
        for _ in range(600):
            kw = dict(p_url=rnd.choice([0.001, 0.02, 0.2, 0.5, 0.9, 0.99]), content=rnd.choice(["ok", "blocked", "unavailable", "blockpage"]),
                      p_page=rnd.choice([0.01, 0.3, 0.9]), age=rnd.choice([None, 5, 100, 400, 2000, 9000]), org=rnd.choice([None, "Org"]),
                      covers=rnd.choice([True, True, False]), tls=rnd.choice([True, False]), thin=rnd.random() < 0.2)
            a = assess(layers(**kw))
            if a["level"] == "Safe":
                self.assertGreaterEqual(len(a["positive_signals"]), 2, kw); self.assertNotEqual(a["confidence"], "low", kw); self.assertLess(a["posterior"], 0.16, kw)
            # hard evidence always wins, whatever else is true
            h = assess(layers(hits=[{"source": "f"}], **kw))
            self.assertEqual(h["level"], "Dangerous", kw)
            # more mature domain never increases risk
            if kw["age"] is not None:
                older = assess(layers(**{**kw, "age": kw["age"] + 3000}))
                self.assertLessEqual(older["posterior"], a["posterior"] + 1e-9, kw)


if __name__ == "__main__":
    unittest.main()
