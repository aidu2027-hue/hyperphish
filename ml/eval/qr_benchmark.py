"""QR pipeline benchmark: (1) decode robustness under image degradations, (2) end-to-end: URL -> QR image -> decode -> URL model verdict.
There is no separate trained QR model: the payload of a quishing code is a URL, judged by the URL model (url-v4) and the evidence engine, so what must be
measured for QR is (a) whether the image reaches the engine intact and (b) that nothing is lost on the way.
Usage: python ml/eval/qr_benchmark.py legit_urls.txt phish_urls.txt [out.json]"""
import io
import json
import os
import random
import sys

import numpy as np
import qrcode
from PIL import Image, ImageFilter

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
from hyper.analysis import qr  # noqa: E402
from ml.pipeline import predict_url  # noqa: E402


def make(text, box=6, border=4, fg="black", bg="white"):
    q = qrcode.QRCode(box_size=box, border=border, error_correction=qrcode.constants.ERROR_CORRECT_M)
    q.add_data(text); q.make(fit=True)
    return q.make_image(fill_color=fg, back_color=bg).convert("RGB")


def to_bytes(im, fmt="PNG", **kw):
    b = io.BytesIO(); im.save(b, fmt, **kw); return b.getvalue()


def photo_bg(im, rnd):
    """the code pasted onto a noisy 'poster / table' picture, slightly rotated"""
    W = 900
    bg = Image.fromarray((np.random.default_rng(rnd.randrange(10 ** 6)).normal(150, 40, (W, W, 3))).clip(0, 255).astype("uint8")).filter(ImageFilter.GaussianBlur(3))
    s = rnd.randint(220, 420)
    c = im.resize((s, s)).rotate(rnd.uniform(-25, 25), expand=True, fillcolor=(255, 255, 255))
    bg.paste(c, (rnd.randint(0, W - c.width), rnd.randint(0, W - c.height)))
    return bg


def noise(im, sigma, rnd):
    a = np.asarray(im).astype("float32") + np.random.default_rng(rnd.randrange(10 ** 6)).normal(0, sigma, np.asarray(im).shape)
    return Image.fromarray(a.clip(0, 255).astype("uint8"))


CONDS = {
    "clean_png": lambda im, r: to_bytes(im),
    "small_160px": lambda im, r: to_bytes(im.resize((160, 160), Image.BILINEAR)),
    "rotated_30": lambda im, r: to_bytes(im.rotate(30, expand=True, fillcolor=(255, 255, 255))),
    "rotated_90": lambda im, r: to_bytes(im.rotate(90, expand=True)),
    "blur_r1.5": lambda im, r: to_bytes(im.filter(ImageFilter.GaussianBlur(1.5))),
    "noise_s30": lambda im, r: to_bytes(noise(im, 30, random.Random(5))),
    "noise_s60": lambda im, r: to_bytes(noise(im, 60, random.Random(6))),
    "low_contrast": lambda im, r: to_bytes(Image.eval(im, lambda p: 110 + p // 4)),
    "jpeg_q25": lambda im, r: to_bytes(im, "JPEG", quality=25),
    "inverted_colors": lambda im, r: to_bytes(Image.eval(im, lambda p: 255 - p)),
    "colored_codes": lambda im, r: to_bytes(make(r.text, fg="#1b3a8a", bg="#f2e9c9")),
    "on_noisy_photo": lambda im, r: to_bytes(photo_bg(im, random.Random(1)), "JPEG", quality=70),
    "no_quiet_zone": lambda im, r: to_bytes(make(r.text, border=0)),
}


class Ctx:
    text = ""


def main(legit, phish, out):
    rnd = random.Random(7)
    items = [(u.strip(), 0) for u in open(legit) if u.strip()] + [(u.strip(), 1) for u in open(phish) if u.strip()]
    rnd.shuffle(items)
    items = [(u, y) for u, y in items if len(u) <= 180][:240]
    res = {k: [0, 0] for k in CONDS}
    e2e = {"n": 0, "decoded_same": 0, "tp": 0, "fp": 0, "fn": 0, "tn": 0, "unknown": 0}
    for u, y in items:
        ctx = Ctx(); ctx.text = u
        im = make(u)
        for name, fn in CONDS.items():
            try:
                data = fn(im, ctx)
                codes = qr.decode_image(data)["codes"]
                ok = bool(codes) and codes[0]["text"] == u
            except Exception:
                ok = False
            res[name][0] += ok; res[name][1] += 1
        d = qr.decode_image(CONDS["clean_png"](im, ctx))["codes"]
        if d:
            e2e["n"] += 1; e2e["decoded_same"] += d[0]["text"] == u
            dec = predict_url(d[0]["text"])["decision"]
            if dec == "unknown":
                e2e["unknown"] += 1
            elif dec == "phishing":
                e2e["tp" if y else "fp"] += 1
            else:
                e2e["tn" if not y else "fn"] += 1
    rep = {"urls": len(items), "phishing": sum(y for _, y in items), "decode_rate_by_condition": {k: round(a / b, 3) for k, (a, b) in res.items()}, "end_to_end_clean": e2e}
    json.dump(rep, open(out, "w"), indent=1)
    print(json.dumps(rep, indent=1))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else "/tmp/qr_bench.json")
