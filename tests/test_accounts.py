"""Accounts: sign-up, login (any letter case), logout, admin list, safe guest clean-up, backup copy, read-only diagnosis."""
import os, sys, tempfile, unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
try:
    import _loss  # noqa: F401
except ImportError:
    try:
        import sklearn._loss._loss as _l
        sys.modules["_loss"] = _l
    except ImportError:
        pass
os.environ.setdefault("HYPER_NO_DB", "1")
from hyper import config, db  # noqa: E402

from hyper import create_app  # noqa: E402
from werkzeug.security import generate_password_hash  # noqa: E402


class Accounts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._old = config.DB_PATH
        config.DB_PATH = os.path.join(tempfile.mkdtemp(), "acc.db")      # own database; the other test modules keep theirs
        db._READY.clear()
        cls.app = create_app(testing=False)
        cls.app.config["TESTING"] = False
        db.execute("INSERT INTO users(username,full_name,pw_hash,role,created_at) VALUES(?,?,?,?,?)",
                   ("admin", "Admin", generate_password_hash("AdminPass123"), "admin", db.now()))

    @classmethod
    def tearDownClass(cls):
        config.DB_PATH = cls._old
        db._READY.clear()

    def client(self):
        return self.app.test_client()

    def signup(self, c, email, pw="Passw0rd123"):
        return c.post("/signup", data={"full_name": "Test User", "email": email, "password": pw, "confirm": pw})

    def test_signup_login_logout_and_admin_list(self):
        c = self.client()
        r = self.signup(c, "Student.One@Example.com")
        self.assertEqual(r.status_code, 302)
        c.post("/logout")
        for ident in ("student.one@example.com", "STUDENT.ONE@EXAMPLE.COM", "  Student.One@Example.com "):
            r = self.client().post("/login", data={"username": ident, "password": "Passw0rd123"})
            self.assertEqual(r.status_code, 302, ident)
            self.assertIn("/", r.headers["Location"])
        r = self.client().post("/login", data={"username": "student.one@example.com", "password": "bad"})
        self.assertEqual(r.status_code, 200)
        a = self.client()
        a.post("/login", data={"username": "admin", "password": "AdminPass123"})
        self.assertIn("student.one@example.com", a.get("/users").get_data(as_text=True))
        bad = db.one("SELECT target FROM audit WHERE action='محاولة دخول فاشلة' ORDER BY id DESC LIMIT 1")
        self.assertIn("wrong_password", bad["target"])

    def test_cleanup_never_touches_real_accounts(self):
        c = self.client()
        self.signup(c, "guest-abc@example.com")        # a real user whose name starts with "guest-"
        old = "2000-01-01 00:00:00"
        db.execute("INSERT INTO users(username,full_name,pw_hash,role,created_at) VALUES(?,?,?,?,?)",
                   ("guest-a1b2c3", "g", "x", "demo", old))
        db.execute("UPDATE users SET created_at=? WHERE username=?", (old, "guest-abc@example.com"))
        from hyper.web import auth
        auth._cleanup_guests()
        self.assertIsNone(db.one("SELECT 1 x FROM users WHERE username='guest-a1b2c3'"))
        self.assertIsNotNone(db.one("SELECT 1 x FROM users WHERE username='guest-abc@example.com'"))

    def test_backup_copy_and_diagnosis_is_read_only(self):
        self.signup(self.client(), "backup.me@example.com")
        self.assertIsNotNone(db.one("SELECT 1 x FROM users_backup WHERE email='backup.me@example.com'"))
        n = db.one("SELECT COUNT(*) n FROM users")["n"]
        a = self.client()
        a.post("/login", data={"username": "admin", "password": "AdminPass123"})
        r = a.get("/users/diagnose")
        self.assertEqual(r.status_code, 200)
        d = r.get_json()
        self.assertEqual(d["accounts"], n)
        self.assertEqual(db.one("SELECT COUNT(*) n FROM users")["n"], n)
        self.assertEqual(self.client().get("/users/diagnose").status_code, 302)   # not logged in -> login page
        u = self.client(); self.signup(u, "plain.user@example.com")
        self.assertEqual(u.get("/users/diagnose").status_code, 403)

    def test_assistant_page_answers_from_knowledge_base(self):
        a = self.client()
        a.post("/login", data={"username": "admin", "password": "AdminPass123"})
        r = a.get("/analyst?kb=ما معنى أدلة غير كافية")
        self.assertEqual(r.status_code, 200)
        self.assertIn("معنى الأحكام", r.get_data(as_text=True))

    def test_qr_upload_page(self):
        import io as _io
        a = self.client()
        a.post("/login", data={"username": "admin", "password": "AdminPass123"})
        fx = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "qr", "code0.png")
        r = a.post("/qr", data={"image": (open(fx, "rb"), "code0.png")}, content_type="multipart/form-data")
        self.assertEqual(r.status_code, 200)
        html = r.get_data(as_text=True)
        from hyper.analysis import qr as _qr
        self.assertTrue(("example.com/login?id=12345" in html) if _qr.available() else ("غير مفعّل" in html))
        r = a.post("/qr", data={"image": (_io.BytesIO(b"junk"), "x.png")}, content_type="multipart/form-data")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(a.post("/qr", data={}, content_type="multipart/form-data").status_code, 302)

    def test_assistant_page_for_email_and_file_items(self):
        eid = db.save_json_row("emails", {"user": "admin", "subject": "فاتورة", "sender": "x@evil.example", "from_domain": "evil.example",
                                          "verdict": "Suspicious", "score": 41,
                                          "result": {"verdict": "Suspicious", "score": 41, "confidence": "medium", "from_domain": "evil.example",
                                                     "auth": {"spf": {"result": "fail"}}, "evidence": [{"type": "reply_to", "description": "Reply-To بدومين مختلف."}]}})
        fid = db.save_json_row("files", {"user": "admin", "source": "upload", "filename": "a.html", "size": 5, "sha256": "0" * 64,
                                         "ftype": "html", "verdict": "Dangerous", "score": 70,
                                         "result": {"filename": "a.html", "type_ar": "HTML", "verdict": "Dangerous", "score": 70,
                                                    "evidence": [{"type": "html_smuggling", "description": "HTML smuggling: بناء ملف داخل المتصفح."}]}})
        a = self.client()
        a.post("/login", data={"username": "admin", "password": "AdminPass123"})
        for url, needle in ((f"/analyst?email={eid}&ask=ما نتيجة SPF", "fail"), (f"/analyst?file={fid}&ask=لماذا هذا الحكم", "HTML smuggling"),
                            (f"/analyst?email={eid}", "تحليل بريد"), ("/analyst?email=99999", None)):
            r = a.get(url)
            if needle is None:
                self.assertEqual(r.status_code, 404)
            else:
                self.assertEqual(r.status_code, 200, url)
                self.assertTrue(needle in r.get_data(as_text=True), url)


if __name__ == "__main__":
    unittest.main()
