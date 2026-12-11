import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from hyper.analysis import engine


def op(g, st, pts=0, layer=None):
    return {"layer": layer or g, "group": g, "state": st, "points": pts}


class Engine(unittest.TestCase):
    def test_nothing_confirmed_is_not_safe(self):
        r = engine.fuse([op("auth", "none"), op("link", "none")])
        self.assertEqual(r["verdict"], "Unknown")
        self.assertEqual(r["confidence"], "low")

    def test_clean_layer_makes_safe(self):
        r = engine.fuse([op("auth", "good"), op("text", "warn", 5)])
        self.assertEqual(r["verdict"], "Safe")

    def test_two_independent_groups_corroborate(self):
        r = engine.fuse([op("auth", "bad", 20), op("link", "bad", 20)])
        self.assertEqual(r["score"], 50)             # 20 + 20 + 10 corroboration
        self.assertTrue(r["corroborated"])
        self.assertEqual(r["verdict"], "Suspicious")
        self.assertEqual(r["confidence"], "high")

    def test_one_group_cannot_exceed_its_cap(self):
        r = engine.fuse([op("text", "bad", 50), op("text", "bad", 50)])
        self.assertEqual(r["groups"]["text"], 60)
        self.assertEqual(r["verdict"], "Dangerous")

    def test_bad_beats_good(self):
        r = engine.fuse([op("auth", "good"), op("link", "bad", 65)])
        self.assertEqual(r["verdict"], "Dangerous")


if __name__ == "__main__":
    unittest.main()
