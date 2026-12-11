import io, os, sys, unittest
from email.message import EmailMessage
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from hyper.analysis import qr, email_an, files

FX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "qr")
rd = lambda n: open(os.path.join(FX, n), "rb").read()


@unittest.skipUnless(qr.available(), "zxing-cpp not installed")
class Decode(unittest.TestCase):
    def test_fixtures(self):
        self.assertEqual([c["text"] for c in qr.decode_image(rd("code0.png"))["codes"]], ["https://example.com/login?id=12345"])
        self.assertEqual(qr.decode_image(rd("code0_rot.png"))["codes"][0]["text"], "https://example.com/login?id=12345")
        self.assertEqual(qr.decode_image(rd("code1.png"))["codes"][0]["text"], "WIFI:T:nopass;S:FreeAirportWifi;;")

    def test_no_code_and_garbage_are_safe(self):
        self.assertEqual(qr.decode_image(rd("nocode.png"))["codes"], [])
        r = qr.decode_image(b"not an image at all")
        self.assertEqual(r["codes"], [])
        self.assertIn("error", r)

    def test_decompression_bomb_is_refused(self):
        from PIL import Image
        b = io.BytesIO(); Image.new("1", (9000, 9000)).save(b, "PNG")
        with unittest.mock.patch.object(qr, "MAX_PIXELS", 10_000_000):
            self.assertIn("error", qr.decode_image(b.getvalue()))


class Classify(unittest.TestCase):
    def test_kinds_and_risk(self):
        c = qr.classify
        self.assertEqual(c("https://a.example/x")["urls"], ["https://a.example/x"])
        self.assertEqual(c("http://203.0.113.7/verify")["evidence"][-1]["type"], "qr_ip_url")
        self.assertEqual(c("paypa1-secure.example.xyz/login")["urls"], ["http://paypa1-secure.example.xyz/login"])
        self.assertEqual(c("upi://pay?pa=shop@bank&am=500")["kind"], "payment")
        self.assertEqual(c("upi://pay?pa=shop@bank&am=500")["details"]["amount"], "500")
        self.assertEqual(c("bitcoin:bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq")["kind"], "crypto")
        self.assertEqual(c("WIFI:T:nopass;S:Free;;")["evidence"][0]["severity"], "medium")
        self.assertEqual(c("WIFI:T:WPA;S:Home;P:secret;;")["evidence"][0]["severity"], "low")
        self.assertEqual(c("SMSTO:+15551234567:YES")["kind"], "phone")
        self.assertEqual(c("itms-services://?action=download-manifest&url=https://x.example/m.plist")["kind"], "app")
        self.assertEqual(c("hello world")["kind"], "text")
        self.assertEqual(c("see https://a.example/p now")["urls"], ["https://a.example/p"])
        self.assertEqual(c("")["kind"], "text")


@unittest.skipUnless(qr.available(), "zxing-cpp not installed")
class Integration(unittest.TestCase):
    def test_qr_image_file_exposes_its_url_as_ioc(self):
        r = files.analyze(rd("code0.png"), "scan.png", vt_lookup=False)
        self.assertEqual(r["iocs"]["urls"][0], "https://example.com/login?id=12345")
        self.assertEqual(r["verdict"], "Safe")                      # a code alone is not an attack

    def test_quishing_email_scans_the_hidden_link_first(self):
        m = EmailMessage()
        m["From"] = "IT Support <it@corp-helpdesk.example>"; m["To"] = "u@corp.example"; m["Subject"] = "Action required"
        m.set_content("Scan the code below to keep your mailbox active.")
        m.add_alternative('<p>Scan to verify</p><img src="cid:qr1">', subtype="html")
        m.get_payload()[1].add_related(rd("code0.png"), "image", "png", cid="<qr1>")
        seen = []
        res = email_an.analyze(m.as_bytes(), _finder(), scan_links=lambda u: (seen.append(u), {"id": 1, "verdict": "Dangerous", "score": 90})[1])
        self.assertEqual(seen[0], "https://example.com/login?id=12345")
        self.assertTrue(any(e["type"] == "qr_in_email" for e in res["evidence"]))
        self.assertTrue(any(e["type"] == "malicious_link" for e in res["evidence"]))


def _finder():
    from hyper.services import scanner
    return scanner._finder()


import unittest.mock  # noqa: E402

if __name__ == "__main__":
    unittest.main()
