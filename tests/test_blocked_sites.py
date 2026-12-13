"""Sites that refuse automated clients: other client profiles are tried, the verdict never rests on a block page, the headline shows the
COMBINED verdict (not the content-only number), and certificate / domain-age evidence is used when the page body can't be read."""
import datetime
import os
import socket
import ssl
import tempfile
import threading
import unittest
from unittest import mock

from hyper import config
from hyper.analysis import content, infra
from hyper.services.url_view import combined_assessment, content_gauge, infra_view

BLOCK = "<html><body>Access denied. Your request has been blocked.</body></html>"
SHELL = "<html><head><title>App</title></head><body><div id=root></div>" + "<script src=/a.js></script>" * 5 + "</body></html>"
REAL = "<html lang=en><head><title>Social</title></head><body><nav><a href='/'>Home</a></nav>" + "<p>Share photos and videos with your friends and family. </p>" * 40 + "</body></html>"
FIND = lambda h: ".".join(h.split(".")[-2:])


def serve(by_agent):
    """fetch() replacement: answers depend on which client profile asked. by_agent: marker in User-Agent -> (status, html); default key ''. """
    seen = []

    def fake(u, html_only=False, headers=None):
        ua = (headers or {}).get("User-Agent", "")
        seen.append(ua)
        for marker, (c, h) in by_agent.items():
            if marker and marker in ua:
                return u, c, h, [{"url": u, "status": c, **({"waf": "Cloudflare"} if c == 403 else {})}]
        c, h = by_agent[""]
        return u, c, h, [{"url": u, "status": c, **({"waf": "Cloudflare"} if c == 403 else {})}]
    return fake, seen


class ClientProfiles(unittest.TestCase):
    def run_analyze(self, by_agent, archive=None):
        fake, seen = serve(by_agent)
        with mock.patch.object(content, "fetch", fake), mock.patch.object(content, "_wayback", return_value=archive):
            return content.analyze("https://social.example/", FIND), seen

    def test_mobile_profile_used_when_desktop_profile_is_refused(self):
        r, seen = self.run_analyze({"": (403, BLOCK), "Mozilla/5.0 (Windows": (403, BLOCK), "iPhone": (200, REAL)})
        self.assertEqual(r["status"], "ok"); self.assertEqual(r["facts"]["fetched_via"], "mobile-browser")
        self.assertEqual([a["via"] for a in r["facts"]["fetch_attempts"]], ["direct", "browser-headers", "mobile-browser"])

    def test_text_profile_last(self):
        r, _ = self.run_analyze({"": (403, BLOCK), "Mozilla/5.0": (403, BLOCK), "Lynx": (200, REAL)})
        self.assertEqual(r["facts"]["fetched_via"], "text-browser")

    def test_empty_js_shell_retried_and_the_readable_version_wins(self):
        r, _ = self.run_analyze({"": (200, SHELL), "iPhone": (200, REAL)})
        self.assertEqual(r["facts"]["fetched_via"], "mobile-browser"); self.assertFalse(r["facts"]["js_shell"])

    def test_shell_stays_shell_when_no_profile_gives_more_text(self):
        r, _ = self.run_analyze({"": (200, SHELL)})
        self.assertEqual(r["facts"]["fetched_via"], "direct"); self.assertTrue(r["facts"]["js_shell"])

    def test_all_refused_reports_protection_and_attempts_and_no_content_verdict(self):
        r, _ = self.run_analyze({"": (403, BLOCK)})
        self.assertEqual(r["status"], "blocked"); self.assertEqual(r["facts"]["protection"], "Cloudflare")
        self.assertEqual([a["via"] for a in r["facts"]["fetch_attempts"]], ["direct", "browser-headers", "mobile-browser", "text-browser", "archive"])
        self.assertIn("Cloudflare", r["reason"]); self.assertIn("mobile-browser:403", r["reason"])

    def test_time_budget_stops_retries(self):
        fake, seen = serve({"": (403, BLOCK)})
        with mock.patch.object(content, "fetch", fake), mock.patch.object(content, "_wayback", return_value=None), mock.patch.object(content, "FETCH_BUDGET", 1):
            r = content.analyze("https://social.example/", FIND)
        self.assertEqual(r["status"], "blocked"); self.assertEqual(len(seen), 1)       # budget (1 s) < the 5 s needed to start another attempt

    def test_waf_header_detection(self):
        self.assertEqual(content._waf({"CF-RAY": "1"}), "Cloudflare"); self.assertEqual(content._waf({"Server": "AkamaiGHost"}), "Akamai")
        self.assertEqual(content._waf({"Server": "nginx"}), "")


def _infra(tls_age=400, org="Example Corp", covers=True, domain_age=4000, expired=False):
    return {"status": "ok", "tls": {"status": "ok", "issuer": "DigiCert", "org": org, "age_days": tls_age, "covers_host": covers, "expired": expired},
            "whois": {"status": "ok", "age_days": domain_age}}


class CombinedWithInfra(unittest.TestCase):
    BLOCKED = {"status": "blocked", "score": 0, "evidence": [], "facts": {"protection": "Cloudflare", "fetch_attempts": [{"via": "direct", "status": 403}, {"via": "mobile-browser", "status": 403}]}}
    V = {"level": "Safe", "score": 5}

    def A(self, reputable, infra_layer):
        G = content_gauge(self.BLOCKED)
        return combined_assessment(self.BLOCKED, G, self.V, reputable, infra_layer)

    def test_reputable_domain_with_valid_certificate_is_safe_and_says_what_was_checked(self):
        A = self.A(True, _infra())
        self.assertEqual(A["level"], "Safe"); self.assertTrue(any("شهادة TLS" in x and "Example Corp" in x for x in A["checked"]))
        self.assertTrue(any("Cloudflare" in x and "محاولات" in x for x in A["missing"]))

    def test_reputable_domain_with_bad_certificate_is_not_safe(self):
        self.assertNotEqual(self.A(True, _infra(covers=False))["level"], "Safe")

    def test_unknown_young_domain_that_blocks_scanners_is_suspicious(self):
        A = self.A(False, _infra(domain_age=12))
        self.assertEqual(A["level"], "Suspicious"); self.assertIn("حديث", A["why"]); self.assertGreaterEqual(A["score"], 50)

    def test_unknown_old_domain_with_good_certificate_stays_unknown_but_explains(self):
        A = self.A(False, _infra())
        self.assertEqual(A["level"], "Unknown"); self.assertIn("لا تُنذر بخطر", A["why"])

    def test_no_infra_data_is_handled(self):
        self.assertEqual(self.A(False, None)["level"], "Unknown")
        self.assertEqual(infra_view({"status": "error"}), ([], []))


class TlsOrganisation(unittest.TestCase):
    def test_org_field_read_from_a_real_handshake(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example Corp"), x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
                .not_valid_before(now - datetime.timedelta(days=10)).not_valid_after(now + datetime.timedelta(days=80))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False).sign(key, hashes.SHA256()))
        d = tempfile.mkdtemp()
        cp, kp = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
        open(cp, "wb").write(cert.public_bytes(serialization.Encoding.PEM))
        open(kp, "wb").write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(cp, kp)
        srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1); port = srv.getsockname()[1]

        def accept():
            try:
                c, _ = srv.accept(); s = ctx.wrap_socket(c, server_side=True); s.close()
            except Exception:
                pass
        threading.Thread(target=accept, daemon=True).start()
        t = infra.tls_certificate("localhost", port)
        srv.close()
        self.assertEqual(t["status"], "ok"); self.assertEqual(t["org"], "Example Corp"); self.assertTrue(t["covers_host"])
        self.assertTrue(8 <= t["age_days"] <= 11 and not t["expired"])


if __name__ == "__main__":
    unittest.main()
