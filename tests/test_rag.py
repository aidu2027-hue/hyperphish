import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from hyper.services import rag


class Rag(unittest.TestCase):
    def test_answers_are_grounded_and_cited(self):
        for q, key in [("ما معنى أدلة غير كافية؟", "معنى الأحكام"), ("كيف يعمل DMARC؟", "تحليل البريد"),
                       ("ماذا أفعل بعد الضغط على رابط تصيد؟", "ماذا أفعل"), ("what is HTML smuggling", "الملفات"),
                       ("ليه موقع معروف بيظهر مشبوه؟", "الإنذارات الكاذبة")]:
            r = rag.ask(q)
            self.assertTrue(r["found"], q)
            self.assertIn(key, r["sources"][0]["title"], q)

    def test_unrelated_question_is_declined_not_invented(self):
        r = rag.ask("ما سعر الدولار اليوم؟")
        self.assertFalse(r["found"])
        self.assertEqual(r["sources"], [])

    def test_scan_evidence_is_retrievable(self):
        scan = {"id": 7, "summary": [{"layer": "VirusTotal", "text": "5 ضار من 70 محرك"}], "evidence": []}
        r = rag.ask("ما نتيجة VirusTotal؟", scan)
        self.assertTrue(r["found"])
        self.assertTrue(any(s["src"] == "scan#7" for s in r["sources"]))


if __name__ == "__main__":
    unittest.main()
