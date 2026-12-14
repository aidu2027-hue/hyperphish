"""Windows PE machine-learning layer: feature extraction (pure python, the file is only READ, never run) + portable tree-ensemble inference.

One featurizer serves two sources so training and serving cannot drift apart:
  summary_from_bytes(b)  - parses an uploaded PE with `struct` (no third-party parser)
  summary_from_ember(r)  - reads the same facts from an EMBER2024 record (ml/train_file_pe.py)
and `vectorize(summary)` turns either into the same sparse feature dict. The model (ml/models/file/pe_v1/model.json) is a gradient-boosted tree
ensemble exported from scikit-learn's HistGradientBoostingClassifier. See its metadata.json for the evaluation and its limits.
"""
import hashlib
import json
import math
import os
import struct

from .. import config

MODEL = os.path.join(config.ROOT, "ml", "models", "file", "pe_v1")
_M = {}
HB, SB, DB = 512, 64, 128      # hash buckets: imported functions, section names, imported DLLs
COFF = {0x2: "EXECUTABLE_IMAGE", 0x2000: "DLL", 0x20: "LARGE_ADDRESS_AWARE", 0x1: "RELOCS_STRIPPED", 0x100: "32BIT_MACHINE", 0x200: "DEBUG_STRIPPED"}
DLLC = {0x40: "DYNAMIC_BASE", 0x100: "NX_COMPAT", 0x400: "NO_SEH", 0x4000: "GUARD_CF", 0x20: "HIGH_ENTROPY_VA", 0x8000: "TERMINAL_SERVER_AWARE", 0x80: "FORCE_INTEGRITY"}
SECP = {0x20000000: "MEM_EXECUTE", 0x80000000: "MEM_WRITE", 0x40000000: "MEM_READ", 0x20: "CNT_CODE", 0x40: "CNT_INITIALIZED_DATA", 0x80: "CNT_UNINITIALIZED_DATA"}
DDN = ["EXPORT", "IMPORT", "RESOURCE", "EXCEPTION", "SECURITY", "BASERELOC", "DEBUG", "COPYRIGHT", "GLOBALPTR", "TLS", "LOAD_CONFIG",
       "BOUND_IMPORT", "IAT", "DELAY_IMPORT", "COM_DESCRIPTOR"]      # same order as the PE data directory; names as in EMBER2024
STD_SECTIONS = {".text", ".data", ".rdata", ".rsrc", ".reloc", ".idata", ".edata", ".pdata", ".bss", ".tls", ".crt", ".didat", "code", "data", "bss", ".code"}
SUBSYS = {"IMAGE_SUBSYSTEM_WINDOWS_GUI": 2, "IMAGE_SUBSYSTEM_WINDOWS_CUI": 3, "IMAGE_SUBSYSTEM_NATIVE": 1}
MACH = {"IMAGE_FILE_MACHINE_I386": 0x14c, "IMAGE_FILE_MACHINE_AMD64": 0x8664, "IMAGE_FILE_MACHINE_ARM64": 0xaa64}


def _h(s, n):
    return int.from_bytes(hashlib.md5(s.encode("utf-8", "replace")).digest()[:4], "little") % n


def _entropy(data):
    if not data:
        return 0.0
    c = [0] * 256
    for x in data:
        c[x] += 1
    n = len(data)
    return -sum(v / n * math.log2(v / n) for v in c if v)


def summary_from_bytes(b):
    """Facts about a PE in the shape the featurizer expects, or None when it is not a parsable PE."""
    try:
        if b[:2] != b"MZ":
            return None
        off = struct.unpack_from("<I", b, 0x3C)[0]
        if b[off:off + 4] != b"PE\x00\x00":
            return None
        machine, nsec, ts, _, _, opt_size, chars = struct.unpack_from("<HHIIIHH", b, off + 4)
        opt = off + 24
        magic = struct.unpack_from("<H", b, opt)[0]
        pe64 = magic == 0x20B
        lmaj = b[opt + 2]
        sizeof_code, sizeof_init, sizeof_uninit, entry = struct.unpack_from("<IIII", b, opt + 4)
        os_maj = struct.unpack_from("<H", b, opt + 40)[0]
        sizeof_image, sizeof_headers, checksum, subsystem, dllchars = struct.unpack_from("<IIIHH", b, opt + 56)
        dd_off = opt + (112 if pe64 else 96)
        nrva = struct.unpack_from("<I", b, dd_off - 4)[0]
        dds = {}
        for i in range(min(nrva, 15)):
            va, sz = struct.unpack_from("<II", b, dd_off + i * 8)
            dds[DDN[i]] = (va, sz)
        sec_off = opt + opt_size
        secs, end_raw = [], 0
        for i in range(min(nsec, 96)):
            name, vsize, va, rsize, rptr, _, _, _, _, ch = struct.unpack_from("<8sIIIIIIHHI", b, sec_off + i * 40)
            data = b[rptr:rptr + rsize]
            end_raw = max(end_raw, rptr + rsize)
            secs.append({"name": name.rstrip(b"\x00").decode("latin-1"), "size": rsize, "vsize": vsize, "va": va, "ptr": rptr, "entropy": _entropy(data),
                         "props": [n for bit, n in SECP.items() if ch & bit]})

        def rva2off(rva):
            for s in secs:
                if s["va"] <= rva < s["va"] + max(s["vsize"], s["size"]):
                    return rva - s["va"] + s["ptr"]
            return None
        imports = {}
        imp_rva = dds.get("IMPORT", (0, 0))[0]
        o = rva2off(imp_rva) if imp_rva else None
        while o is not None and len(imports) < 80:
            oft, _, _, name_rva, ft = struct.unpack_from("<IIIII", b, o)
            if not name_rva:
                break
            no = rva2off(name_rva)
            if no is None:
                break
            dll = b[no:b.index(b"\x00", no)].decode("latin-1")
            funcs, t = [], rva2off(oft or ft)
            while t is not None and len(funcs) < 400:
                v = struct.unpack_from("<Q" if pe64 else "<I", b, t)[0]
                if not v:
                    break
                if v & (1 << 63 if pe64 else 1 << 31):
                    funcs.append("%s:ordinal%d" % (dll, v & 0xFFFF))
                else:
                    fo = rva2off(v & 0x7FFFFFFF)
                    if fo is not None:
                        funcs.append("%s:%s" % (dll, b[fo + 2:b.index(b"\x00", fo + 2)].decode("latin-1")))
                t += 8 if pe64 else 4
            imports[dll] = funcs
            o += 20
        hist = [0] * 256
        for x in b:
            hist[x] += 1
        return {"size": len(b), "hist": hist, "machine": machine, "coff": [n for bit, n in COFF.items() if chars & bit], "subsystem": subsystem, "nsec": nsec, "ts": ts,
                "lmaj": lmaj, "os_maj": os_maj, "sizeof_code": sizeof_code, "sizeof_init": sizeof_init, "sizeof_uninit": sizeof_uninit, "sizeof_image": sizeof_image,
                "sizeof_headers": sizeof_headers, "entry": entry, "checksum": checksum, "dllchars": [n for bit, n in DLLC.items() if dllchars & bit],
                "sections": secs, "imports": imports, "overlay": max(0, len(b) - end_raw), "dd": {k: v[1] for k, v in dds.items()}, "magic": magic}
    except (struct.error, ValueError, IndexError, UnicodeDecodeError):
        return None


def summary_from_ember(r):
    h, opt, coff = r["header"], r["header"]["optional"], r["header"]["coff"]
    dd = {x["name"]: x.get("size", 0) for x in (r.get("datadirectories") or []) if isinstance(x, dict) and "name" in x}
    secs = [{"name": s["name"], "size": s["size"], "vsize": s["vsize"], "entropy": s["entropy"], "props": s.get("props", []), "va": 0, "ptr": 0} for s in r["section"]["sections"]]
    hist = r["histogram"]
    return {"size": r["general"]["size"], "hist": hist, "machine": MACH.get(coff.get("machine"), 0), "coff": coff.get("characteristics", []),
            "subsystem": SUBSYS.get(opt.get("subsystem"), 0), "nsec": coff["number_of_sections"], "ts": coff["timestamp"], "lmaj": opt["major_linker_version"],
            "os_maj": opt["major_operating_system_version"], "sizeof_code": opt["sizeof_code"], "sizeof_init": opt["sizeof_initialized_data"],
            "sizeof_uninit": opt["sizeof_uninitialized_data"], "sizeof_image": opt["sizeof_image"], "sizeof_headers": opt["sizeof_headers"],
            "entry": opt["address_of_entrypoint"], "checksum": opt["checksum"], "dllchars": opt.get("dll_characteristics", []), "sections": secs,
            "imports": {k: list(v) for k, v in (r.get("imports") or {}).items()}, "overlay": r["section"]["overlay"]["size"], "dd": dd, "magic": opt["magic"]}


def vectorize(s):
    """sparse feature dict {index: value}; names in feature_names()."""
    f = {}
    n = max(1, s["size"])
    ent_total = _entropy_from_hist(s["hist"])
    f["log_size"] = math.log1p(s["size"])
    f["entropy"] = ent_total
    f["machine_x86"] = int(s["machine"] == 0x14c)
    f["machine_x64"] = int(s["machine"] == 0x8664)
    f["machine_other"] = int(s["machine"] not in (0x14c, 0x8664))
    f["pe64"] = int(s["magic"] == 0x20B)
    for k in COFF.values():
        f["coff_" + k] = int(k in s["coff"])
    for k in DLLC.values():
        f["dllc_" + k] = int(k in s["dllchars"])
    f["subsys_gui"], f["subsys_cui"], f["subsys_other"] = int(s["subsystem"] == 2), int(s["subsystem"] == 3), int(s["subsystem"] not in (2, 3))
    f["nsec"] = min(s["nsec"], 40)
    ts = s["ts"]
    f["ts_zero"] = int(ts == 0)
    f["ts_year"] = (1970 + ts / 31557600) if 0 < ts < 2 ** 31 else 0
    f["ts_future"] = int(ts > 1767225600)           # later than 2026-01-01: not a build date
    f["lmaj"], f["os_maj"] = min(s["lmaj"], 40), min(s["os_maj"], 20)
    for k in ("sizeof_code", "sizeof_init", "sizeof_uninit", "sizeof_image", "sizeof_headers"):
        f["log_" + k] = math.log1p(s[k])
    f["entry_zero"], f["checksum_zero"] = int(s["entry"] == 0), int(s["checksum"] == 0)
    for k in DDN:
        f["dd_" + k] = math.log1p(s["dd"].get(k, 0))
    f["overlay_ratio"] = min(1.0, s["overlay"] / n)
    f["log_overlay"] = math.log1p(s["overlay"])
    secs = s["sections"]
    ents = [x["entropy"] for x in secs if x["size"] > 0]
    f["sec_ent_max"], f["sec_ent_mean"] = (max(ents), sum(ents) / len(ents)) if ents else (0, 0)
    f["sec_high_ent"] = sum(1 for x in secs if x["entropy"] > 7.0 and x["size"] > 1024)
    f["sec_nonstd"] = sum(1 for x in secs if x["name"].lower() not in STD_SECTIONS)
    f["sec_exec_write"] = sum(1 for x in secs if "MEM_EXECUTE" in x["props"] and "MEM_WRITE" in x["props"])
    f["sec_exec"] = sum(1 for x in secs if "MEM_EXECUTE" in x["props"])
    f["sec_empty_raw"] = sum(1 for x in secs if x["size"] == 0 and x["vsize"] > 0)
    f["sec_vratio_max"] = min(50.0, max([x["vsize"] / x["size"] for x in secs if x["size"] > 0] or [0]))
    f["sec_vsize_gt_raw"] = sum(1 for x in secs if x["size"] > 0 and x["vsize"] > 4 * x["size"])
    funcs = [fn for v in s["imports"].values() for fn in v]
    f["n_dll"], f["n_imports"] = len(s["imports"]), math.log1p(len(funcs))
    f["imports_ordinal_ratio"] = (sum(1 for fn in funcs if ":ordinal" in fn) / len(funcs)) if funcs else 0
    f["no_imports"] = int(not funcs)
    base = len(f)
    names = list(f)
    out = {i: float(v) for i, v in enumerate(f.values()) if v}
    off = base
    for i, c in enumerate(s["hist"]):
        if c:
            out[off + i] = c / n
    off += 256
    for fn in set(x.lower() for x in funcs):
        k = off + _h(fn, HB)
        out[k] = out.get(k, 0) + 1.0
    off += HB
    for d in s["imports"]:
        k = off + _h(d.lower(), DB)
        out[k] = 1.0
    off += DB
    for x in secs:
        k = off + _h(x["name"].lower(), SB)
        out[k] = 1.0
    return out


def _entropy_from_hist(hist):
    n = sum(hist)
    return -sum(c / n * math.log2(c / n) for c in hist if c) if n else 0.0


def load():
    if not _M:
        with open(os.path.join(MODEL, "model.json"), encoding="utf-8") as f:
            _M.update(json.load(f))
    return _M


def available():
    return os.path.exists(os.path.join(MODEL, "model.json"))


def predict_summary(s):
    m = load()
    x = vectorize(s)
    raw = m["baseline"]
    t_f, t_t, t_l, t_r, t_v, t_m = m["f"], m["t"], m["l"], m["r"], m["v"], m["m"]
    for root, end in zip(m["roots"], m["ends"]):
        i = root
        while t_f[i] >= 0:
            v = x.get(t_f[i], 0.0)
            i = t_l[i] if v <= t_t[i] else t_r[i]
        raw += t_v[i]
    p = 1 / (1 + math.exp(-raw))
    return p


def predict(b):
    """-> {"p": malware probability, "kind": 'pe'} or None (not a PE / no model)."""
    if not available():
        return None
    s = summary_from_bytes(b)
    if s is None:
        return None
    return {"p": predict_summary(s), "kind": "pe", "n_sections": s["nsec"], "imports": sum(len(v) for v in s["imports"].values())}
