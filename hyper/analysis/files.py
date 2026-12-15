"""Static file analysis (the file is NEVER executed or opened by another program).

Covers: type by magic bytes, hashes, entropy, risky names (double extension, RTLO), Windows PE headers + imports,
Office macros / remote templates / DDE, PDF actions, scripts, HTML credential forms, ZIP contents (one level),
embedded URLs / IPs, YARA rules (yara-python when installed, otherwise a built-in engine for a YARA subset),
and an optional VirusTotal look-up by hash (the file itself is never uploaded).
"""

import glob
import hashlib
import io
import json
import math
import os
import re
import struct
import time
import zipfile
from datetime import datetime, timezone

import requests

from .. import config

MAX_BYTES = 25 * 1024 * 1024
RISKY_EXT = {".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta",
             ".ps1", ".msi", ".dll", ".lnk", ".jar", ".iso", ".img", ".vhd", ".cpl", ".reg", ".apk", ".xll", ".one"}
MACRO_EXT = {".docm", ".xlsm", ".pptm", ".dotm", ".xlam", ".xlsb"}
DOC_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".rtf", ".txt", ".jpg", ".png", ".csv"}
SUSPICIOUS_API = {
    "VirtualAlloc": "حجز ذاكرة قابلة للتنفيذ", "VirtualAllocEx": "حجز ذاكرة في عملية أخرى",
    "WriteProcessMemory": "الكتابة في ذاكرة عملية أخرى", "CreateRemoteThread": "حقن كود في عملية أخرى",
    "URLDownloadToFileA": "تحميل ملفات من الإنترنت", "URLDownloadToFileW": "تحميل ملفات من الإنترنت",
    "WinExec": "تشغيل برامج", "ShellExecuteA": "تشغيل برامج", "ShellExecuteW": "تشغيل برامج",
    "InternetOpenA": "اتصال بالإنترنت", "InternetOpenW": "اتصال بالإنترنت", "InternetReadFile": "قراءة من الإنترنت",
    "GetAsyncKeyState": "تسجيل ضغطات لوحة المفاتيح", "SetWindowsHookExA": "مراقبة لوحة المفاتيح/الفأرة",
    "SetWindowsHookExW": "مراقبة لوحة المفاتيح/الفأرة", "CryptEncrypt": "تشفير بيانات",
    "IsDebuggerPresent": "كشف أدوات التحليل", "RegSetValueExA": "تعديل الريجستري", "RegSetValueExW": "تعديل الريجستري",
    "AdjustTokenPrivileges": "رفع الصلاحيات", "NtUnmapViewOfSection": "تفريغ عملية (process hollowing)",
}
SCRIPT_TOKENS = {
    r"powershell": "استدعاء PowerShell", r"-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}": "أمر PowerShell مشفّر",
    r"frombase64string": "فك Base64", r"downloadstring|downloadfile|invoke-webrequest|net\.webclient": "تحميل من الإنترنت",
    r"invoke-expression|\biex\b": "تنفيذ نص كأمر (IEX)", r"wscript\.shell|shell\.application": "تشغيل أوامر النظام",
    r"activexobject": "ActiveX", r"eval\s*\(\s*(atob|unescape)": "كود مموّه", r"mshta|regsvr32|rundll32": "أدوات LOLBins",
    r"certutil\s+-(urlcache|decode)": "certutil لتحميل/فك ملفات", r"bitsadmin": "bitsadmin للتحميل",
    r"createobject\s*\(": "CreateObject", r"(auto_?open|document_open|workbook_open)": "ماكرو يعمل تلقائيًا عند الفتح",
}
URL_RE = re.compile(rb"https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{4,300}")
IP_RE = re.compile(rb"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
RULES_DIR = os.path.join(config.ROOT, "rules")


def entropy(b):
    if not b:
        return 0.0
    counts = [0] * 256
    for x in b:
        counts[x] += 1
    n = len(b)
    return -sum(c / n * math.log2(c / n) for c in counts if c)


def detect_type(b, name=""):
    ext = os.path.splitext(name.lower())[1]
    if b[:2] == b"MZ":
        return "pe"
    if b[:4] == b"%PDF":
        return "pdf"
    if b[:4] == b"PK\x03\x04":
        try:
            names = zipfile.ZipFile(io.BytesIO(b)).namelist()
        except zipfile.BadZipFile:
            return "zip"
        if "[Content_Types].xml" in names:
            return "ooxml"
        if "AndroidManifest.xml" in names:
            return "apk"
        if any(n.startswith("META-INF/") for n in names) and ext == ".jar":
            return "jar"
        return "zip"
    if b[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return "ole"
    if b[:4] == b"\x7fELF":
        return "elf"
    if b[:5] == b"{\\rtf":
        return "rtf"
    if b[:4] in (b"Rar!",) or b[:6] == b"7z\xbc\xaf\x27\x1c" or b[:4] == b"MSCF" or b[0x8001:0x8006] == b"CD001":
        return "archive"
    if b[:16] == b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d\xae\xb1\x53\x78\xd1\x29\x99\x63":
        return "onenote"
    if b"<svg" in b[:4096].lower() or ext == ".svg":
        return "svg"
    if b[:2] == b"\x1f\x8b":
        return "gzip"
    if b[:8] == b"\x89PNG\r\n\x1a\n" or b[:3] == b"\xff\xd8\xff" or b[:4] == b"GIF8":
        return "image"
    if b[:4] == b"L\x00\x00\x00":
        return "lnk"
    head = b[:2048].lower()
    if b"<html" in head or b"<!doctype html" in head or ext in (".html", ".htm", ".shtml"):
        return "html"
    if ext in (".js", ".vbs", ".vbe", ".ps1", ".bat", ".cmd", ".hta", ".wsf", ".sh", ".py") or b[:2] == b"#!":
        return "script"
    return "text" if all(32 <= x < 127 or x in (9, 10, 13) for x in b[:512]) else "binary"


TYPE_AR = {"pe": "برنامج Windows تنفيذي (PE)", "pdf": "مستند PDF", "ooxml": "مستند Office (OOXML)",
           "ole": "مستند Office قديم (OLE)", "zip": "أرشيف ZIP", "apk": "تطبيق Android (APK)", "jar": "Java (JAR)",
           "elf": "برنامج Linux (ELF)", "rtf": "مستند RTF", "archive": "أرشيف مضغوط", "gzip": "GZIP",
           "image": "صورة", "onenote": "مستند OneNote", "svg": "صورة SVG", "lnk": "اختصار Windows (LNK)", "html": "صفحة HTML", "script": "سكربت",
           "text": "نص", "binary": "بيانات ثنائية"}


# ---------------------------------------------------------------- PE
def _pe(b, ev):
    info = {}
    try:
        off = struct.unpack_from("<I", b, 0x3C)[0]
        if b[off:off + 4] != b"PE\x00\x00":
            return {"error": "no PE signature"}
        machine, nsec, ts, _, _, opt_size, chars = struct.unpack_from("<HHIIIHH", b, off + 4)
        opt = off + 24
        magic = struct.unpack_from("<H", b, opt)[0]
        pe64 = magic == 0x20B
        entry = struct.unpack_from("<I", b, opt + 16)[0]
        subsystem = struct.unpack_from("<H", b, opt + 68)[0]
        dd = opt + (112 if pe64 else 96)
        imp_rva = struct.unpack_from("<I", b, dd + 8)[0]
        info.update(machine={0x14c: "x86", 0x8664: "x64", 0xaa64: "ARM64"}.get(machine, hex(machine)),
                    is_dll=bool(chars & 0x2000), sections=[], subsystem={2: "GUI", 3: "Console"}.get(subsystem, subsystem),
                    compiled=datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d") if ts else None)
        sec_off = opt + opt_size
        secs = []
        for i in range(min(nsec, 40)):
            name, vsize, va, rsize, rptr = struct.unpack_from("<8sIIII", b, sec_off + i * 40)
            data = b[rptr:rptr + rsize]
            s = {"name": name.rstrip(b"\x00").decode("latin-1"), "va": va, "vsize": vsize, "raw": rsize, "ptr": rptr,
                 "entropy": round(entropy(data), 2)}
            secs.append(s)
        info["sections"] = [{k: s[k] for k in ("name", "raw", "entropy")} for s in secs]

        def rva2off(rva):
            for s in secs:
                if s["va"] <= rva < s["va"] + max(s["vsize"], s["raw"]):
                    return rva - s["va"] + s["ptr"]
            return None

        imports, sus = {}, set()
        o = rva2off(imp_rva) if imp_rva else None
        while o is not None and len(imports) < 60:
            oft, _, _, name_rva, ft = struct.unpack_from("<IIIII", b, o)
            if not name_rva:
                break
            no = rva2off(name_rva)
            dll = b[no:b.index(b"\x00", no)].decode("latin-1") if no is not None else "?"
            funcs, t = [], rva2off(oft or ft)
            while t is not None and len(funcs) < 300:
                v = struct.unpack_from("<Q" if pe64 else "<I", b, t)[0]
                if not v:
                    break
                if not v & (1 << 63 if pe64 else 1 << 31):
                    fo = rva2off(v & 0x7FFFFFFF)
                    if fo is not None:
                        fn = b[fo + 2:b.index(b"\x00", fo + 2)].decode("latin-1")
                        funcs.append(fn)
                        if fn in SUSPICIOUS_API:
                            sus.add(fn)
                t += 8 if pe64 else 4
            imports[dll] = len(funcs)
            o += 20
        info["imports"] = imports
        info["suspicious_api"] = sorted(sus)
        packed = [s["name"] for s in secs if s["entropy"] > 7.2 and s["raw"] > 1024]
        if any(s["name"].upper().startswith("UPX") for s in secs):
            ev.append(("packer_upx", "medium", "الملف مضغوط بـ UPX (packer) لإخفاء محتواه.", 15))
        elif packed:
            ev.append(("high_entropy_section", "medium", "أقسام بعشوائية عالية (" + "، ".join(packed)
                       + ") — غالبًا مشفّر أو مضغوط (packed).", 15))
        ep_sec = next((s["name"] for s in secs if s["va"] <= entry < s["va"] + max(s["vsize"], s["raw"])), None)
        if ep_sec and ep_sec not in (".text", "CODE", ".code"):
            ev.append(("odd_entry_point", "medium", f"نقطة بداية التنفيذ داخل قسم غير معتاد ({ep_sec}).", 10))
        if sus:
            ev.append(("suspicious_imports", "high" if len(sus) >= 3 else "medium",
                       "يستدعي دوال Windows حساسة: " + "، ".join(f"{s} ({SUSPICIOUS_API[s]})" for s in sorted(sus)[:6]) + ".",
                       25 if len(sus) >= 3 else 12))
        if ts and ts > time.time() + 86400:
            ev.append(("future_timestamp", "low", "تاريخ البناء في المستقبل (تم التلاعب به).", 5))
    except (struct.error, ValueError, IndexError) as e:
        info["error"] = f"تعذّر تحليل رأس PE بالكامل ({type(e).__name__})"
    return info


# ---------------------------------------------------------------- Office / PDF / scripts / HTML
def _ooxml(b, ev):
    z = zipfile.ZipFile(io.BytesIO(b))
    names = z.namelist()
    info = {"parts": len(names)}
    if any(n.lower().endswith("vbaproject.bin") for n in names):
        info["macros"] = True
        ev.append(("office_macro", "high", "المستند يحتوي على ماكرو VBA.", 30))
    ext_rel = []
    for n in names:
        if n.endswith(".rels"):
            x = z.read(n)[:200000].decode("utf-8", "ignore")
            for tgt in re.findall(r'Target="([^"]+)"[^>]*TargetMode="External"', x):
                if tgt.lower().startswith(("http", "\\\\", "file:")):
                    ext_rel.append(tgt)
    if ext_rel:
        info["external_refs"] = ext_rel[:10]
        ev.append(("remote_template", "high", "المستند يحمّل محتوى من الخارج عند فتحه (remote template): "
                   + ext_rel[0][:120], 30))
    if any("embeddings/" in n and "oleObject" in n for n in names):
        ev.append(("embedded_object", "medium", "المستند يحتوي على كائن OLE مضمّن.", 10))
    for n in names:
        if n.endswith("document.xml") and b"DDEAUTO" in z.read(n)[:2000000].upper():
            ev.append(("dde", "high", "المستند يستخدم حقل DDEAUTO لتشغيل أوامر.", 30))
    return info


def _ole(b, ev):
    low = b.lower()
    info = {}
    if b"_vba_project" in low or b"attribute vb_" in low or b"vba" in low[:200000]:
        info["macros"] = True
        ev.append(("office_macro", "high", "المستند القديم (OLE) يحتوي على ماكرو VBA.", 30))
    return info


def _pdf(b, ev):
    keys = {k: len(re.findall(rb"/" + k.encode() + rb"[\s/<(\[>]", b)) for k in
            ("JavaScript", "JS", "OpenAction", "AA", "Launch", "EmbeddedFile", "URI", "SubmitForm", "AcroForm", "ObjStm")}
    info = {"keys": {k: v for k, v in keys.items() if v}}
    if keys["JavaScript"] or keys["JS"]:
        ev.append(("pdf_javascript", "high", "ملف PDF يحتوي على JavaScript.", 25))
    if keys["OpenAction"] or keys["AA"]:
        ev.append(("pdf_auto_action", "medium", "ملف PDF ينفّذ إجراءً تلقائيًا عند الفتح (OpenAction/AA).", 10))
    if keys["Launch"]:
        ev.append(("pdf_launch", "high", "ملف PDF يحاول تشغيل برنامج (/Launch).", 30))
    if keys["EmbeddedFile"]:
        ev.append(("pdf_embedded_file", "medium", "ملف PDF يحتوي على ملف مضمّن.", 15))
    if keys["SubmitForm"]:
        ev.append(("pdf_submit_form", "medium", "ملف PDF يرسل بيانات نموذج إلى الإنترنت.", 15))
    return info


def _script_like(b, ev, kind):
    text = b[:3_000_000].decode("utf-8", "ignore").lower()
    hits = [desc for pat, desc in SCRIPT_TOKENS.items() if re.search(pat, text)]
    if hits:
        ev.append(("script_behaviour", "high" if len(hits) >= 2 else "medium",
                   "السكربت يحتوي على: " + "، ".join(sorted(set(hits))) + ".", 30 if len(hits) >= 2 else 15))
    info = {"script_hits": sorted(set(hits))}
    if kind in ("html", "svg", "script") and re.search(r"createobjecturl|mssaveblob|new\s+blob\s*\(", text) \
            and re.search(r"atob\s*\(|fromcharcode|uint8array", text) and re.search(r"\.download\s*=|\.click\s*\(|mssaveblob", text):
        ev.append(("html_smuggling", "high", "الملف يبني ملفًا ثنائيًا داخل المتصفح ثم ينزّله تلقائيًا (HTML smuggling) "
                   "لتجاوز فحص البريد.", 40))
    if kind in ("html", "svg", "script", "text"):
        b64 = re.findall(r"[a-z0-9+/]{400,}={0,2}", text)
        chars = len(re.findall(r"fromcharcode|\bchr\s*\(|\\x[0-9a-f]{2}|%u[0-9a-f]{4}", text))
        if b64 or chars >= 40:
            ev.append(("obfuscated_code", "medium", "الشيفرة مموّهة (نصوص Base64 طويلة أو تركيب حروف برمجي كثيف).", 15))
            info["obfuscated"] = True
    if kind == "svg" and re.search(r"<script|onload\s*=|<foreignobject|javascript:", text):
        ev.append(("svg_active_content", "high", "ملف SVG يحتوي على كود نشط (script / foreignObject).", 30))
    if kind == "html":
        if re.search(r"<input[^>]+type=[\"']?password", text):
            info["password_form"] = True
            ev.append(("html_credential_form", "high", "مرفق HTML يحتوي نموذج كلمة مرور — أسلوب تصيد شائع "
                       "(صفحة دخول تفتح من الجهاز مباشرة).", 35))
        if re.search(r"(window|document)\.location|location\.replace|http-equiv=[\"']?refresh", text):
            ev.append(("html_redirect", "medium", "ملف HTML يعيد توجيه المتصفح إلى موقع آخر.", 10))
    return info


def _zip(b, ev, depth):
    z = zipfile.ZipFile(io.BytesIO(b))
    entries, inner, total = [], [], 0
    for zi in z.infolist()[:200]:
        entries.append({"name": zi.filename, "size": zi.file_size, "encrypted": bool(zi.flag_bits & 0x1)})
        total += zi.file_size
    info = {"entries": entries[:50], "count": len(z.infolist())}
    if any(e["encrypted"] for e in entries):
        ev.append(("encrypted_archive", "medium", "أرشيف محمي بكلمة مرور — يُستخدم لتجاوز فحص البريد.", 15))
    risky = [e["name"] for e in entries if os.path.splitext(e["name"].lower())[1] in RISKY_EXT]
    if risky:
        ev.append(("archive_executable", "high", "الأرشيف يحتوي على ملفات تنفيذية/سكربتات: " + "، ".join(risky[:5]) + ".", 30))
    if depth == 0 and total < 30 * 1024 * 1024:           # zip-bomb guard
        for e in entries[:20]:
            if not e["encrypted"] and 0 < e["size"] < 5 * 1024 * 1024 and not e["name"].endswith("/"):
                r = analyze(z.read(e["name"]), e["name"], depth=1, vt_lookup=False)
                if r["evidence"]:
                    inner.append({"name": e["name"], "verdict": r["verdict"], "score": r["score"]})
                    for x in r["evidence"]:
                        ev.append((x["type"], x["severity"], f"[{e['name']}] {x['description']}", 0))
                    ev.append(("inner_file", "info", "", r["score"] // 2))
    info["inner"] = inner
    return info


# ---------------------------------------------------------------- YARA
def _load_rules_text():
    out = []
    for p in sorted(glob.glob(os.path.join(RULES_DIR, "*.yar"))):
        with open(p, encoding="utf-8") as f:
            out.append((os.path.basename(p), f.read()))
    return out


def _mini_yara(rules_text, data):
    """Built-in engine for a YARA subset: text strings (nocase/wide), hex strings with ?? wildcards,
    conditions with $ids, and/or/not, parentheses, 'any of them', 'all of them', 'N of them'."""
    hits = []
    low = data.lower()
    for _, txt in rules_text:
        for m in re.finditer(r"rule\s+(\w+)[^{]*\{(.*?)\n\}", txt, re.S):
            name, body = m.group(1), m.group(2)
            meta = dict(re.findall(r'(\w+)\s*=\s*"([^"]*)"', body.split("strings:")[0]))
            strings = {}
            for sid, val, mods in re.findall(r'(\$\w+)\s*=\s*("(?:[^"\\]|\\.)*"|\{[^}]*\})\s*([a-z ]*)', body):
                if val.startswith('"'):
                    s = val[1:-1].encode().decode("unicode_escape").encode("latin-1")
                    hay = low if "nocase" in mods else data
                    needle = s.lower() if "nocase" in mods else s
                    found = needle in hay or ("wide" in mods and b"\x00".join(bytes([c]) for c in needle) in hay)
                else:
                    hexs = val.strip("{} ").split()
                    pat = b"".join(b"." if h == "??" else re.escape(bytes([int(h, 16)])) for h in hexs)
                    found = re.search(pat, data, re.S) is not None
                strings[sid] = found
            cond = body.split("condition:")[-1].strip()
            n_true = sum(strings.values())
            cond = cond.replace("any of them", str(n_true >= 1)).replace("all of them", str(n_true == len(strings)))
            cond = re.sub(r"(\d+) of them", lambda mm: str(n_true >= int(mm.group(1))), cond)
            cond = re.sub(r"\$\w+", lambda mm: str(strings.get(mm.group(0), False)), cond)
            if re.fullmatch(r"[\sA-Za-z()]*", cond) and set(re.findall(r"[A-Za-z]+", cond)) <= {"True", "False", "and", "or", "not"}:
                try:
                    if eval(cond, {"__builtins__": {}}, {}):  # only True/False/and/or/not after validation above
                        hits.append({"rule": name, "description": meta.get("description", ""), "severity": meta.get("severity", "medium")})
                except SyntaxError:
                    pass
    return hits


def yara_scan(data):
    rules_text = _load_rules_text()
    if not rules_text:
        return {"engine": "none", "matches": []}
    try:
        import yara  # noqa
        rules = yara.compile(sources={n: t for n, t in rules_text})
        ms = rules.match(data=data)
        return {"engine": "yara-python " + getattr(yara, "__version__", ""),
                "matches": [{"rule": m.rule, "description": m.meta.get("description", ""),
                             "severity": m.meta.get("severity", "medium")} for m in ms]}
    except ImportError:
        return {"engine": "محرك YARA مدمج (مجموعة جزئية من لغة YARA)", "matches": _mini_yara(rules_text, data)}
    except Exception as e:   # bad rule file etc.
        return {"engine": "error", "error": str(e)[:200], "matches": []}


# ---------------------------------------------------------------- VirusTotal by hash (no upload)
def vt_hash(sha256):
    if not config.VT_API_KEY:
        return {"status": "unavailable", "note": "لا يوجد مفتاح VirusTotal."}
    try:
        r = requests.get(f"https://www.virustotal.com/api/v3/files/{sha256}", timeout=15,
                         headers={"x-apikey": config.VT_API_KEY})
        if r.status_code == 404:
            return {"status": "unknown", "note": "الملف غير معروف لدى VirusTotal (لم يُرفع الملف — بحث بالـ hash فقط)."}
        if r.status_code != 200:
            return {"status": "unavailable", "note": f"VirusTotal HTTP {r.status_code}"}
        st = r.json()["data"]["attributes"].get("last_analysis_stats", {})
        return {"status": "ok", "malicious": st.get("malicious", 0), "suspicious": st.get("suspicious", 0),
                "engines": sum(st.values())}
    except requests.RequestException as e:
        return {"status": "unavailable", "note": type(e).__name__}


# ---------------------------------------------------------------- main
_ML_TH = {}


def _ml_thresholds(kind):
    if kind not in _ML_TH:
        try:
            with open(os.path.join(config.ROOT, "ml", "models", "file", kind + "_v1", "metadata.json"), encoding="utf-8") as f:
                m = json.load(f)
            _ML_TH[kind] = {"suspicious": m["validation"]["suspicious"]["threshold"], "malicious": m["validation"]["malicious"]["threshold"],
                            "auc": m["test_later_week"]["roc_auc"], "fpr": m["test_later_week"]["malicious"]["fpr"], "recall": m["test_later_week"]["malicious"]["recall"]}
        except (OSError, KeyError, ValueError):
            _ML_TH[kind] = None
    return _ML_TH[kind]


def _ml(kind, data, ev, out):
    """Trained static-feature model (EMBER2024) for PE and PDF files: one piece of evidence, never a verdict by itself.
    Above the 'malicious' threshold (0.5% false positives on benign validation files) it counts as medium evidence; between the two thresholds it
    is only a weak hint, because benign unsigned launchers/stubs also score there (seen on local benign files)."""
    try:
        if kind == "pe":
            from . import pe_ml as mod
        elif kind == "pdf":
            from . import pdf_ml as mod
        else:
            return
        th = _ml_thresholds("pe" if kind == "pe" else "pdf")
        r = mod.predict(data) if th else None
    except Exception:       # a model problem must never break file analysis
        return
    if not r:
        return
    p = r["p"]
    out["details"]["ml"] = {"model": "pe-v1" if kind == "pe" else "pdf-v1", "probability": round(p, 4), "threshold_suspicious": th["suspicious"],
                            "threshold_malicious": th["malicious"], "test_auc": th["auc"], "test_recall_at_malicious": th["recall"], "test_fpr_at_malicious": th["fpr"]}
    if p >= th["malicious"]:
        ev.append(("ml_static", "medium", f"نموذج الخصائص الساكنة المدرَّب (EMBER2024) يضع الملف ضمن الضار باحتمال {p:.0%}.", 25))
    elif p >= th["suspicious"]:
        ev.append(("ml_static", "low", f"نموذج الخصائص الساكنة يرى الملف غير حاسم (احتمال {p:.0%}، أقل من حد الضار)؛ ملفات سليمة صغيرة قد تصل لهذه الدرجة.", 5))


def analyze(data, filename="file", depth=0, vt_lookup=True):
    data = data[:MAX_BYTES]
    name = os.path.basename(filename or "file")[:200]
    kind = detect_type(data, name)
    ext = os.path.splitext(name.lower())[1]
    ev = []
    out = {"layer": "file", "filename": name, "size": len(data), "type": kind, "type_ar": TYPE_AR.get(kind, kind),
           "md5": hashlib.md5(data).hexdigest(), "sha1": hashlib.sha1(data).hexdigest(),
           "sha256": hashlib.sha256(data).hexdigest(), "entropy": round(entropy(data[:4_000_000]), 2), "details": {}}

    # name tricks
    if "‮" in name:
        ev.append(("rtlo_name", "high", "اسم الملف يحتوي على حرف عكس الاتجاه (RTLO) لإخفاء الامتداد الحقيقي.", 30))
    parts = name.lower().split(".")
    if len(parts) >= 3 and "." + parts[-2] in DOC_EXT and "." + parts[-1] in RISKY_EXT:
        ev.append(("double_extension", "high", f"امتداد مزدوج مضلل: {name}", 30))
    if ext in RISKY_EXT:
        ev.append(("risky_extension", "medium", f"نوع ملف خطِر عند فتحه ({ext}).", 15))
    if ext in MACRO_EXT:
        ev.append(("macro_extension", "medium", f"امتداد يسمح بالماكرو ({ext}).", 10))
    if kind == "pe" and ext in DOC_EXT:
        ev.append(("type_mismatch", "high", f"الملف برنامج تنفيذي لكن امتداده {ext}.", 35))

    try:
        if kind == "pe":
            out["details"]["pe"] = _pe(data, ev)
        elif kind == "ooxml":
            out["details"]["office"] = _ooxml(data, ev)
        elif kind == "ole":
            out["details"]["office"] = _ole(data, ev)
        elif kind == "pdf":
            out["details"]["pdf"] = _pdf(data, ev)
        elif kind in ("script", "html", "text", "rtf", "svg"):
            out["details"]["script"] = _script_like(data, ev, kind)
        elif kind in ("zip", "jar", "apk"):
            out["details"]["archive"] = _zip(data, ev, depth)
        elif kind == "image" and depth == 0:
            from . import qr as _qr
            q = _qr.analyze_image(data)
            if q.get("codes"):
                out["details"]["qr"] = {k: q[k] for k in ("codes", "urls", "width", "height", "format")}
                for e in q["evidence"]:
                    ev.append((e["type"], e["severity"], e["description"], e["points"]))
        elif kind == "lnk":
            if re.search(rb"p\x00o\x00w\x00e\x00r\x00s\x00h\x00e\x00l\x00l|c\x00m\x00d\x00\.\x00e\x00x\x00e", data.lower()):
                ev.append(("lnk_command", "high", "اختصار LNK يشغّل PowerShell/CMD.", 30))
    except (zipfile.BadZipFile, ValueError) as e:
        out["details"]["error"] = f"{type(e).__name__}"
    _ml(kind, data, ev, out)

    urls = sorted({u.decode("latin-1").rstrip(".,);'\"") for u in URL_RE.findall(data[:5_000_000])})[:30]
    ips = sorted({i.decode() for i in IP_RE.findall(data[:5_000_000])} - {"0.0.0.0", "127.0.0.1"})[:20]
    qurls = (out["details"].get("qr") or {}).get("urls") or []
    urls = (qurls + [u for u in urls if u not in qurls])[:30]
    out["iocs"] = {"urls": urls, "ips": ips}

    y = yara_scan(data) if depth == 0 else {"engine": "-", "matches": []}
    out["yara"] = y
    for m in y["matches"]:
        sev = m["severity"] if m["severity"] in ("critical", "high", "medium", "low") else "medium"
        ev.append(("yara_match", sev, f"قاعدة YARA «{m['rule']}»: {m['description']}",
                   {"critical": 40, "high": 30, "medium": 15, "low": 5}[sev]))

    out["vt"] = vt_hash(out["sha256"]) if (vt_lookup and depth == 0) else {"status": "skipped"}
    if out["vt"].get("status") == "ok" and out["vt"]["malicious"]:
        m = out["vt"]["malicious"]
        ev.append(("virustotal", "critical" if m >= 5 else "high", f"{m} محرك في VirusTotal يصنّف الملف كضار.",
                   70 if m >= 5 else 40 if m >= 2 else 20))

    score = min(100, sum(p for *_, p in ev))
    out["evidence"] = [{"type": t, "severity": s, "description": d, "observed_in": "file"} for t, s, d, _ in ev if d]
    out["score"] = score
    out["verdict"] = "Dangerous" if score >= 60 else "Suspicious" if score >= 25 else "Safe"
    blind = kind in ("archive", "gzip", "binary", "onenote") or "error" in out["details"] or \
        (kind == "zip" and any(t == "encrypted_archive" for t, *_ in ev))
    if out["verdict"] == "Safe" and blind:
        out["verdict"] = "Unknown"         # we could not look inside: never "Safe" by default
        out["evidence"].append({"type": "not_inspectable", "severity": "info", "observed_in": "file",
                                "description": "لا يمكن فحص محتوى هذا النوع داخليًا (أرشيف مغلق/ثنائي غير معروف) — أدلة غير كافية."})
    vt = out.get("vt") or {}
    vt_clean = vt.get("status") == "ok" and vt.get("engines", 0) >= 20 and not vt.get("malicious") and not vt.get("suspicious")
    if out["verdict"] == "Safe" and kind in ("pe", "elf", "apk", "jar", "lnk") and not vt_clean:
        # Static analysis can find bad signs in an executable but cannot prove it is harmless: "no evidence" is not "safe".
        out["verdict"] = "Unknown"
        out["evidence"].append({"type": "executable_unverified", "severity": "info", "observed_in": "file",
                                "description": "ملف تنفيذي لم تُرصد فيه مؤشرات خطر، لكن التحليل الساكن وحده لا يكفي لتأكيد سلامته (ولا سمعة معروفة له) — أدلة غير كافية."})
    out["method"] = "تحليل ساكن (Static) — الملف لا يُشغَّل أبدًا"
    return out
