"""Image / QR analysis (static, server side).

* decode_image(): finds and decodes every QR / barcode in an image (zxing-cpp; optional dependency — if it is not installed
  the functions return {"available": False} and nothing else in the platform changes).
* classify(): what the payload asks the person to do (open a link, pay, join a Wi-Fi network, call/SMS, install an app ...)
  and which of those are risky on their own. Links are NOT judged here: callers pass them to the URL engine.

Nothing is opened, rendered or executed. Images are size-limited before decoding (decompression-bomb guard).
"""
import io
import re
from urllib.parse import parse_qs, unquote, urlparse

MAX_PIXELS = 40_000_000
MAX_CODES = 10
URL_IN_TEXT = re.compile(r"https?://[^\s<>\"']+", re.I)
BARE_DOMAIN = re.compile(r"^(?:www\.)?(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/\S*)?$", re.I)

try:                                    # optional
    import zxingcpp
except Exception:                       # pragma: no cover
    zxingcpp = None


def available():
    return zxingcpp is not None


def _open(data):
    from PIL import Image
    Image.MAX_IMAGE_PIXELS = MAX_PIXELS
    im = Image.open(io.BytesIO(data))
    if im.width * im.height > MAX_PIXELS:
        raise ValueError("image too large")
    im.load()
    return im


def _variants(im):
    """Attempts in increasing cost: as is, grayscale, upscaled (tiny codes), downscaled (huge photos), sharpened."""
    from PIL import Image, ImageFilter, ImageOps
    rgb = im.convert("RGB")
    yield "original", rgb
    g = ImageOps.grayscale(rgb)
    yield "grayscale", g
    g2 = ImageOps.autocontrast(g)
    yield "contrast", g2
    w, h = rgb.size
    if max(w, h) < 500:
        s = 3 if max(w, h) < 250 else 2
        yield f"upscaled x{s}", g2.resize((w * s, h * s), Image.LANCZOS)
    if max(w, h) > 1600:
        k = 1600 / max(w, h)
        yield "downscaled", g2.resize((int(w * k), int(h * k)), Image.LANCZOS)
    yield "sharpened", g2.filter(ImageFilter.SHARPEN)
    # screenshots / stickers: the code sits inside a larger picture with a lot of border noise
    yield "thresholded", g2.point(lambda p: 255 if p > 128 else 0)


def decode_image(data):
    """-> {"available", "width","height","format","codes":[{"format","text","method"}], "error"}"""
    if zxingcpp is None:
        return {"available": False, "codes": []}
    try:
        import numpy as np
        im = _open(data)
    except Exception as e:
        return {"available": True, "codes": [], "error": f"{type(e).__name__}: {e}"[:120]}
    out = {"available": True, "width": im.width, "height": im.height, "format": im.format, "codes": []}
    seen = set()
    for method, v in _variants(im):
        try:
            res = zxingcpp.read_barcodes(np.asarray(v), try_rotate=True, try_downscale=True, try_invert=True)
        except Exception:
            continue
        for r in res:
            if r.text and r.text not in seen and len(out["codes"]) < MAX_CODES:
                seen.add(r.text)
                out["codes"].append({"format": str(r.format).split(".")[-1], "text": r.text[:2000], "method": method})
        if out["codes"]:
            break
    return out


# ------------------------------------------------------------------ payload meaning
def _ev(t, sev, desc, pts):
    return {"type": t, "severity": sev, "description": desc, "points": pts}


def classify(text):
    """-> {"kind", "kind_ar", "urls": [..], "details": {...}, "evidence": [...]}"""
    t = (text or "").strip()
    low = t.lower()
    r = {"kind": "text", "kind_ar": "نص", "urls": [], "details": {}, "evidence": []}
    if low.startswith(("http://", "https://")):
        r.update(kind="url", kind_ar="رابط ويب", urls=[t])
        if low.startswith("http://"):
            r["evidence"].append(_ev("qr_plain_http", "low", "الرابط داخل الرمز بدون تشفير (HTTP).", 5))
    elif BARE_DOMAIN.match(t) and " " not in t:
        r.update(kind="url", kind_ar="رابط ويب (بدون بروتوكول)", urls=["http://" + t])
    elif low.startswith("wifi:"):
        f = {k: v for k, v in re.findall(r"(?<![A-Za-z])([TSPH]):((?:\\.|[^;\\])*)", t[5:])}
        r.update(kind="wifi", kind_ar="إعداد شبكة Wi-Fi", details={"ssid": f.get("S", ""), "security": f.get("T", "") or "nopass"})
        r["evidence"].append(_ev("qr_wifi", "medium" if (f.get("T", "nopass") in ("nopass", "")) else "low",
                                 "الرمز يضيف شبكة Wi-Fi" + (" مفتوحة بلا كلمة سر (قد تكون شبكة خبيثة تراقب الاتصال)." if f.get("T", "nopass") in ("nopass", "") else "؛ تأكد أن الاسم يخص مكانًا تثق به."),
                                 10 if f.get("T", "nopass") in ("nopass", "") else 3))
    elif low.startswith(("upi:", "paytmmp:", "phonepe:", "tez:")):
        q = parse_qs(urlparse(t).query)
        r.update(kind="payment", kind_ar="طلب دفع (UPI)", details={"payee": (q.get("pa") or [""])[0], "amount": (q.get("am") or [""])[0]})
        r["evidence"].append(_ev("qr_payment", "medium", "الرمز يفتح طلب دفع؛ تحقق من اسم المستلم والمبلغ قبل التأكيد. رموز الدفع المزيفة تُلصق فوق الأصلية.", 20))
    elif re.match(r"(bitcoin|ethereum|litecoin|monero|tron|solana):", low):
        r.update(kind="crypto", kind_ar="عنوان دفع بعملة رقمية")
        r["evidence"].append(_ev("qr_crypto", "medium", "الرمز يحمل عنوان دفع بعملة رقمية؛ المدفوعات غير قابلة للاسترداد، ولا تدفع بناءً على رمز وصلك دون طلبه.", 20))
    elif low.startswith(("tel:", "sms:", "smsto:", "mms:")):
        num = re.sub(r"^[a-z]+:", "", t, flags=re.I).split("?")[0].split(":")[0]
        r.update(kind="phone", kind_ar="اتصال أو رسالة نصية", details={"number": num[:40]})
        r["evidence"].append(_ev("qr_phone", "low" if low.startswith("tel:") else "medium",
                                 "الرمز يجهّز " + ("مكالمة" if low.startswith("tel:") else "رسالة نصية") + f" إلى {num[:30]}؛ قد يكون رقمًا بتعرفة مرتفعة أو للتصيد النصي (smishing).",
                                 5 if low.startswith("tel:") else 12))
    elif low.startswith("mailto:") or low.startswith("matmsg:"):
        r.update(kind="email", kind_ar="رسالة بريد", details={"to": unquote(t[7:].split("?")[0])[:100]})
        r["evidence"].append(_ev("qr_mailto", "low", "الرمز يجهّز رسالة بريد جاهزة.", 3))
    elif low.startswith(("market:", "intent:", "itms-apps:", "itms-services:")):
        r.update(kind="app", kind_ar="تثبيت تطبيق / رابط تطبيق")
        r["evidence"].append(_ev("qr_app_install", "high" if low.startswith(("itms-services:", "intent:")) else "medium",
                                 "الرمز يدفع إلى تثبيت تطبيق أو فتح تطبيق؛ التطبيقات خارج المتاجر الرسمية قد تكون خبيثة.", 25 if low.startswith(("itms-services:", "intent:")) else 12))
    elif low.startswith("begin:vcard") or low.startswith("mecard:"):
        r.update(kind="contact", kind_ar="بطاقة اتصال")
    elif low.startswith("geo:"):
        r.update(kind="geo", kind_ar="موقع جغرافي")
    elif low.startswith("begin:vevent"):
        r.update(kind="calendar", kind_ar="حدث تقويم")
    else:
        found = URL_IN_TEXT.findall(t)
        if found:
            r.update(kind="text_with_url", kind_ar="نص يحتوي رابطًا", urls=found[:3])
    for u in r["urls"]:
        h = (urlparse(u).hostname or "")
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", h):
            r["evidence"].append(_ev("qr_ip_url", "high", "الرابط داخل الرمز يستخدم عنوان IP مباشرة بدل اسم دومين.", 25))
    return r


def analyze_image(data):
    """Decode + classify. -> {"available","width","height","format","codes":[{..., "analysis": classify(...)}], "urls": [...], "evidence": [...]}"""
    d = decode_image(data)
    urls, ev = [], []
    for c in d["codes"]:
        c["analysis"] = classify(c["text"])
        urls += [u for u in c["analysis"]["urls"] if u not in urls]
        ev += c["analysis"]["evidence"]
    d["urls"] = urls[:10]
    d["evidence"] = ev
    return d
