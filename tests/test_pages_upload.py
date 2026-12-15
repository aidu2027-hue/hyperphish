"""Upload flows end to end for e-mail, files and QR pages (signed-in admin, temp DB, network calls mocked or disabled)."""
import io
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    import _loss  # noqa: F401
except ImportError:
    try:
        import sklearn._loss._loss as _l
        sys.modules["_loss"] = _l
    except ImportError:
        pass
os.environ.setdefault("HYPER_NO_DB", "1")
from hyper import config, db, create_app  # noqa: E402
from hyper.analysis import qr as qr_an  # noqa: E402
from werkzeug.security import generate_password_hash  # noqa: E402
from test_models_v2 import tiny_pe  # noqa: E402

EML = (b"From: PayPal Security <service@paypa1-secure-login.top>\r\nTo: user@example.org\r\nSubject: Your account has been suspended - verify now\r\n"
       b"Date: Mon, 14 Dec 2026 10:00:00 +0000\r\nMessage-ID: <1@paypa1-secure-login.top>\r\nContent-Type: text/plain\r\n\r\n"
       b"Dear customer, your account has been suspended. Verify your password immediately at http://paypa1-secure-login.top/login or it will be closed within 24 hours.\r\n")
BENIGN = (b"From: Ahmed <ahmed@company.example>\r\nTo: team@company.example\r\nSubject: Agenda for Thursday\r\nDate: Mon, 14 Dec 2026 10:00:00 +0000\r\n"
          b"Message-ID: <2@company.example>\r\nContent-Type: text/plain\r\n\r\nHi team, attaching the agenda for Thursday planning meeting. Please review the budget numbers before we meet.\r\n")


class Uploads(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._old = config.DB_PATH
        config.DB_PATH = os.path.join(tempfile.mkdtemp(), "up.db")
        db._READY.clear()
        cls.app = create_app(testing=False)
        db.execute("INSERT INTO users(username,full_name,pw_hash,role,created_at) VALUES(?,?,?,?,?)", ("admin", "Admin", generate_password_hash("AdminPass123"), "admin", db.now()))
        cls.c = cls.app.test_client()
        cls.c.post("/login", data={"username": "admin", "password": "AdminPass123"})

    @classmethod
    def tearDownClass(cls):
        config.DB_PATH = cls._old
        db._READY.clear()

    def test_email_phishing_and_benign(self):
        with mock.patch("hyper.analysis.infra.rdap_domain", return_value={}), mock.patch("hyper.analysis.infra.resolve", return_value=[], create=True):
            bad = self.c.post("/email", data={"eml": (io.BytesIO(EML), "a.eml")}, follow_redirects=True)
            good = self.c.post("/email", data={"eml": (io.BytesIO(BENIGN), "b.eml")}, follow_redirects=True)
        self.assertEqual((bad.status_code, good.status_code), (200, 200))
        rows = db.query("SELECT subject,verdict,score FROM emails ORDER BY id")
        self.assertEqual(len(rows), 2)
        self.assertIn(rows[0]["verdict"], ("Suspicious", "Dangerous"))
        self.assertGreater(rows[0]["score"], rows[1]["score"])
        self.assertNotEqual(rows[1]["verdict"], "Dangerous")

    def test_intent_card_on_every_result_page(self):
        card = "هدف الهجوم (Intent)"
        with mock.patch("hyper.analysis.infra.rdap_domain", return_value={}), mock.patch("hyper.analysis.infra.resolve", return_value=[], create=True):
            e = self.c.post("/email", data={"eml": (io.BytesIO(EML), "a.eml")}, follow_redirects=True).get_data(as_text=True)
            g = self.c.post("/email", data={"eml": (io.BytesIO(BENIGN), "b.eml")}, follow_redirects=True).get_data(as_text=True)
        self.assertIn(card, e)
        self.assertIn(card, g)
        self.assertIn("لا نية هجوم", g)                       # benign mail: no attack goal claimed
        f = self.c.post("/files", data={"file": (io.BytesIO(b"hello readme"), "r.txt")}, follow_redirects=True).get_data(as_text=True)
        self.assertIn(card, f)
        smug = (b"<html><script>var b=atob('TVqQ');var a=new Uint8Array(3);var x=new Blob([a]);"
                b"var l=document.createElement('a');l.href=URL.createObjectURL(x);l.download='i.exe';l.click();</script></html>")
        h = self.c.post("/files", data={"file": (io.BytesIO(smug), "inv.html")}, follow_redirects=True).get_data(as_text=True)
        self.assertIn(card, h)
        self.assertIn("نشر برمجيات خبيثة", h)

    def test_message_intent_needs_evidence(self):
        from hyper.analysis import intent
        weak = intent.assess(intent.analyze_message("please login", "hi"), "Suspicious")
        self.assertEqual(weak["assessment"], "insufficient")      # one weak word is not an attacker goal
        linked = {"http://x.example/": {"assessment": "confirmed", "labels": [{"key": "credential_theft", "name": "سرقة بيانات الدخول", "why": []}]}}
        strong = intent.assess(intent.analyze_message("hello", "", linked=linked), "Dangerous")
        self.assertIn(strong["assessment"], ("confirmed", "likely"))
        self.assertEqual(strong["labels"][0]["key"], "credential_theft")
        self.assertEqual(intent.assess(intent.analyze_message("password", ""), "Safe")["assessment"], "legitimate")

    def test_email_requires_input(self):
        r = self.c.post("/email", data={}, follow_redirects=True)
        self.assertEqual(r.status_code, 200)
        self.assertIn("ارفع ملف", r.get_data(as_text=True))

    def test_file_pe_shows_model_card_and_pdf_small_is_not_scored(self):
        r = self.c.post("/files", data={"file": (io.BytesIO(tiny_pe(2)), "setup.exe")}, follow_redirects=True)
        html = r.get_data(as_text=True)
        self.assertEqual(r.status_code, 200)
        self.assertIn("نموذج الخصائص الساكنة المدرَّب", html)
        r2 = self.c.post("/files", data={"file": (io.BytesIO(b"%PDF-1.4\n1 0 obj<<>>endobj\n%%EOF"), "tiny.pdf")}, follow_redirects=True)
        self.assertEqual(r2.status_code, 200)
        self.assertNotIn("نموذج الخصائص الساكنة المدرَّب", r2.get_data(as_text=True))

    def test_file_rejects_empty_and_never_executes(self):
        self.assertEqual(self.c.post("/files", data={}, follow_redirects=True).status_code, 200)
        r = self.c.post("/files", data={"file": (io.BytesIO(b"#!/bin/sh\ntouch /tmp/PWNED_BY_TEST\n"), "run.sh")}, follow_redirects=True)
        self.assertEqual(r.status_code, 200)
        self.assertFalse(os.path.exists("/tmp/PWNED_BY_TEST"))

    def test_dashboard_shows_serving_url_model_not_stale_v2(self):
        html = self.c.get("/dashboard").get_data(as_text=True)
        self.assertIn("url-v4", html)
        self.assertNotIn("url-v2.0", html)
        self.assertNotIn("Tranco أعلى", html)
        self.assertNotIn("داخل المتصفح ثم فحص الرابط", html)
        # the lab page keeps its V1-vs-V2 history table without breaking
        self.assertEqual(self.c.get("/lab").status_code, 200)
        self.assertEqual(self.c.get("/settings").status_code, 200)

    def test_visual_page_is_a_simple_placeholder(self):
        r = self.c.get("/visual")
        html = r.get_data(as_text=True)
        self.assertEqual(r.status_code, 200)
        self.assertIn("قيد التنفيذ — سيتم تطوير هذه الخاصية في المرحلة القادمة.", html)
        self.assertNotIn("Siamese", html)

    def test_favicon_and_static_icon_exist(self):
        from flask import Flask  # noqa: F401
        anon = self.app.test_client()
        r = anon.get("/favicon.ico")
        self.assertEqual(r.status_code, 302)
        self.assertEqual(anon.get("/static/favicon.svg").status_code, 200)

    def test_cron_feeds_is_throttled_globally_by_the_database(self):
        db.execute("INSERT INTO feed_runs(source,started_at,status) VALUES(?,?,?)", ("openphish", db.now(), "ok"))
        from hyper.web import pages
        pages._CRON["t"] = 0
        with mock.patch.object(pages.feeds, "refresh", side_effect=AssertionError("must not refresh")):
            r = self.c.get("/cron/feeds")
        self.assertEqual(r.get_json(), {"status": "skipped"})

    @unittest.skipUnless(qr_an.available(), "zxing-cpp not installed")
    def test_qr_image_decodes_and_link_is_scanned_automatically(self):
        fx = os.path.join(ROOT, "tests", "fixtures", "qr", "code0.png")
        from hyper.services import scanner
        fake = {"id": 99, "url": "https://example.com/login?id=12345", "verdict": "Suspicious", "score": 55}
        with mock.patch.object(scanner, "scan", return_value=fake) as m:
            r = self.c.post("/qr", data={"image": (open(fx, "rb"), "code.png")}, follow_redirects=True)
        html = r.get_data(as_text=True)
        self.assertEqual(r.status_code, 200)
        m.assert_called_once()
        self.assertEqual(m.call_args.kwargs.get("source"), "qr")
        self.assertIn("فُحص الرابط داخل الرمز بالمحرك الكامل", html)

    @unittest.skipUnless(qr_an.available(), "zxing-cpp not installed")
    def test_qr_scan_failure_does_not_hide_the_payload(self):
        fx = os.path.join(ROOT, "tests", "fixtures", "qr", "code0.png")
        from hyper.services import scanner
        with mock.patch.object(scanner, "scan", side_effect=RuntimeError("boom")):
            r = self.c.post("/qr", data={"image": (open(fx, "rb"), "code.png")}, follow_redirects=True)
        html = r.get_data(as_text=True)
        self.assertEqual(r.status_code, 200)
        self.assertIn("example.com/login", html)
        self.assertIn("تعذّر فحص الرابط تلقائيًا", html)


if __name__ == "__main__":
    unittest.main()
