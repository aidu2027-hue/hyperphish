"""Decode robustness of hyper.analysis.qr on SYNTHETIC codes (generated with the `qrcode` package, then degraded).
Not a field measurement: real phone photos are harder. Usage: python ml/eval/qr_bench.py [--write-fixtures]"""
import io, os, random, sys
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
import numpy as np, qrcode
from PIL import Image, ImageFilter, ImageOps
from hyper.analysis import qr

PAYLOADS = ["https://example.com/login?id=12345", "http://203.0.113.7/verify", "https://accounts.google.com/signin",
            "WIFI:T:nopass;S:FreeAirportWifi;;", "upi://pay?pa=shop@bank&am=500&cu=INR", "bitcoin:bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
            "tel:+15551234567", "SMSTO:+15551234567:YES", "mailto:help@example.com?subject=Hi", "just some plain text 123",
            "https://bit.ly/3AbCdEf", "paypa1-secure.example.xyz/login"]
rnd = random.Random(7)


def make(text, box=8, border=4, level="M"):
    q = qrcode.QRCode(error_correction={"L": 1, "M": 0, "Q": 3, "H": 2}[level], box_size=box, border=border)
    q.add_data(text); q.make(fit=True)
    return q.make_image(fill_color="black", back_color="white").convert("RGB")


def variants(im):
    w, h = im.size
    yield "clean", im
    yield "small", im.resize((max(90, w // 3), max(90, h // 3)), Image.BILINEAR)
    yield "rotated30", im.rotate(30, expand=True, fillcolor="white")
    yield "rotated180", im.rotate(180)
    yield "inverted", ImageOps.invert(im)
    a = np.asarray(im).astype(float) + np.random.default_rng(1).normal(0, 28, (h, w, 3))
    yield "noise", Image.fromarray(np.clip(a, 0, 255).astype("uint8"))
    yield "blur", im.filter(ImageFilter.GaussianBlur(1.6))
    buf = io.BytesIO(); im.save(buf, "JPEG", quality=25); buf.seek(0)
    yield "jpeg_q25", Image.open(buf).convert("RGB")
    bg = Image.new("RGB", (900, 700), (200, 190, 170))
    px = bg.load()
    for _ in range(40000):
        px[rnd.randrange(900), rnd.randrange(700)] = (rnd.randrange(256),) * 3
    bg.paste(im.resize((220, 220)), (500, 380))
    yield "on_photo_bg", bg
    yield "low_contrast", Image.eval(im, lambda p: 110 + p // 4)
    pad = ImageOps.expand(im, border=w // 4, fill="white")          # keep the whole code inside the frame
    yield "perspective", pad.transform(pad.size, Image.PERSPECTIVE, (1, 0.12, -8, 0.08, 1, -4, 0.0005, 0.0002), Image.BICUBIC, fillcolor="white")


if __name__ == "__main__":
    stats = {}
    for p in PAYLOADS:
        for name, v in variants(make(p)):
            b = io.BytesIO(); v.save(b, "PNG")
            d = qr.decode_image(b.getvalue())
            ok = any(c["text"] == p for c in d["codes"])
            s = stats.setdefault(name, [0, 0]); s[0] += ok; s[1] += 1
    tot = sum(s[0] for s in stats.values()); n = sum(s[1] for s in stats.values())
    for k, (a, b) in stats.items(): print(f"{k:14s} {a}/{b}")
    print(f"TOTAL {tot}/{n} = {tot/n:.0%}")
    # a code-free picture must give zero codes (false-positive check)
    fp = 0
    for i in range(30):
        arr = np.random.default_rng(i).integers(0, 256, (300, 300, 3), dtype="uint8")
        b = io.BytesIO(); Image.fromarray(arr).save(b, "PNG")
        fp += bool(qr.decode_image(b.getvalue())["codes"])
    print(f"codes found in 30 random-noise images: {fp}")
    if "--write-fixtures" in sys.argv:
        out = os.path.join(ROOT, "tests", "fixtures", "qr")
        for i, p in enumerate([PAYLOADS[0], PAYLOADS[3], PAYLOADS[4], PAYLOADS[1]]):
            make(p).save(os.path.join(out, f"code{i}.png"), optimize=False)
        make(PAYLOADS[0]).rotate(30, expand=True, fillcolor="white").save(os.path.join(out, "code0_rot.png"))
        Image.fromarray(np.random.default_rng(3).integers(0, 256, (120, 120, 3), dtype="uint8")).save(os.path.join(out, "nocode.png"))
