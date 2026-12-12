"""
Hyper Phishing Detection - ML pipeline (URL layer, V1)

ONE file for data preparation and experiments. Run from the project root.

  .\\venv\\Scripts\\python.exe ml\\pipeline.py
        -> makes sure the raw data exists, builds the clean base table,
           runs the shortcut experiment (the default command)

  .\\venv\\Scripts\\python.exe ml\\pipeline.py inspect
        -> re-creates the Step 2 inspection report of the raw data

Folders (all inside ml/):
  data/raw/phiusiil/     raw download, NEVER modified by this file
  data/processed/        tables this file builds
  reports/               text + json reports
  docs/WORKLOG.md        project log (edited by hand, not by this file)
"""

import hashlib
import ipaddress
import json
import os
import sys
import urllib.request
import zipfile
from datetime import datetime, timezone
from urllib.parse import urlparse

import numpy as np
import pandas as pd

# =================================================================
# PATHS AND SETTINGS
# =================================================================

ML_DIR = os.path.dirname(os.path.abspath(__file__))
RAW_DIR = os.path.join(ML_DIR, "data", "raw", "phiusiil")
PROCESSED_DIR = os.path.join(ML_DIR, "data", "processed")
REPORT_DIR = os.path.join(ML_DIR, "reports")

ZIP_URL = ("https://archive.ics.uci.edu/static/public/967/"
           "phiusiil+phishing+url+dataset.zip")
ZIP_NAME = "phiusiil_phishing_url_dataset.zip"
CSV_NAME = "PhiUSIIL_Phishing_URL_Dataset.csv"
BASE_CSV = os.path.join(PROCESSED_DIR, "phiusiil_base.csv")

# Official numbers from the UCI page (sanity check on the raw file)
EXPECTED_ROWS, EXPECTED_LEGIT, EXPECTED_PHISH = 235795, 134850, 100945

SEED = 42
N_FOLDS = 5
SHAPE_FEATURES = ["is_https", "starts_www", "has_path", "has_query"]


# =================================================================
# SMALL HELPERS
# =================================================================

class Report:
    """Prints a line and keeps it, so the same text can be saved to a file."""

    def __init__(self):
        self.lines = []

    def __call__(self, text=""):
        print(text)
        self.lines.append(str(text))

    def save(self, name, keep_existing=False):
        os.makedirs(REPORT_DIR, exist_ok=True)
        path = os.path.join(REPORT_DIR, name)
        if keep_existing and os.path.exists(path):
            stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            root, ext = os.path.splitext(path)
            path = f"{root}_{stamp}{ext}"
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(self.lines))
        return path


def save_json(name, data):
    os.makedirs(REPORT_DIR, exist_ok=True)
    path = os.path.join(REPORT_DIR, name)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    return path


def now_utc():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def defang(text):
    """Make a URL / domain non-clickable: http -> hxxp, '.' -> '[.]'."""
    t = str(text).replace("http://", "hxxp://").replace("https://", "hxxps://")
    return t.replace(".", "[.]")


def pct(part, whole):
    return f"{100.0 * part / whole:.1f}%" if whole else "n/a"


def is_ip(host):
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


# =================================================================
# RAW DATA: find it, or extract it, or download it
# =================================================================

def get_raw_csv():
    """Return the path of the raw PhiUSIIL CSV, creating it only if missing."""
    os.makedirs(RAW_DIR, exist_ok=True)
    csv_path = os.path.join(RAW_DIR, CSV_NAME)
    zip_path = os.path.join(RAW_DIR, ZIP_NAME)

    if os.path.exists(csv_path):
        print("Raw CSV found:", csv_path)
        return csv_path

    if not os.path.exists(zip_path):
        print("Raw data not found. Downloading PhiUSIIL from UCI (about 15 MB)...")
        req = urllib.request.Request(
            ZIP_URL, headers={"User-Agent": "HyperPhishingDetection-GraduationProject/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=120) as resp, open(zip_path, "wb") as out:
                out.write(resp.read())
        except Exception as e:
            if os.path.exists(zip_path):
                os.remove(zip_path)
            print("\nDOWNLOAD FAILED:", e)
            print("Manual fix: open https://archive.ics.uci.edu/dataset/967 , press Download,")
            print("and save the zip here with this exact name:\n   ", zip_path)
            sys.exit(1)
        print("Downloaded:", zip_path)

    with zipfile.ZipFile(zip_path) as z:
        names = [n for n in z.namelist() if n.lower().endswith(".csv")]
        if not names:
            print("No CSV inside the zip:", z.namelist())
            sys.exit(1)
        with z.open(names[0]) as src, open(csv_path, "wb") as out:
            out.write(src.read())
    print("Extracted:", csv_path)
    return csv_path


def load_raw(report):
    """Load only URL + label and check the file is the one described on UCI."""
    csv_path = get_raw_csv()
    zip_path = os.path.join(RAW_DIR, ZIP_NAME)
    report(f"raw csv        : {csv_path}")
    report(f"csv sha256     : {sha256_of(csv_path)}")
    if os.path.exists(zip_path):
        report(f"zip sha256     : {sha256_of(zip_path)}")

    df = pd.read_csv(csv_path, usecols=["URL", "label"], low_memory=False)
    counts = df["label"].value_counts().to_dict()
    ok = (len(df) == EXPECTED_ROWS and counts.get(1) == EXPECTED_LEGIT
          and counts.get(0) == EXPECTED_PHISH)
    report(f"rows = {len(df)} | raw labels = {counts} | matches UCI page: {ok}")
    if not ok:
        report("STOP: the raw file is not the expected PhiUSIIL file.")
        sys.exit(1)
    return df


# =================================================================
# URL PARSING AND REGISTERED DOMAIN
# =================================================================

def url_facts(url):
    """Simple facts about one URL. Needs no internet."""
    u = str(url).strip()
    if "://" not in u[:10]:
        u = "http://" + u
    try:
        p = urlparse(u)
        host = (p.hostname or "").lower().strip(".")
    except ValueError:
        return None
    if not host:
        return None
    return {
        "host": host,
        "scheme": p.scheme.lower(),
        "is_https": int(p.scheme.lower() == "https"),
        "starts_www": int(host.startswith("www.")),
        "has_path": int((p.path or "") not in ("", "/")),
        "has_query": int(bool(p.query)),
        "is_ip": int(is_ip(host)),
        "length": len(str(url)),
    }


def make_domain_finder():
    """
    Uses tldextract with the Public Suffix List snapshot that ships inside
    the library (suffix_list_urls=() means: no internet call), so results are
    the same on every machine.

      reg_domain      the part the site owner controls. Hosting platforms that
                      are listed in the Public Suffix List (e.g. web.app,
                      repl.co) count as suffixes, so each site is its own owner.
                      Used to GROUP urls for the train/test split.
      platform_domain the normal (ICANN) registered domain, e.g. web.app.
    """
    import tldextract

    private = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)
    icann = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=False)

    def registered(result):
        # newer tldextract versions renamed this property
        value = getattr(result, "top_domain_under_public_suffix", None)
        return value if value is not None else result.registered_domain

    def find(host):
        if not host:
            return "", "", ""
        if is_ip(host):
            return host, host, "(ip)"
        r_priv = private(host)
        reg = registered(r_priv) or host      # empty when the host IS a suffix
        platform = registered(icann(host)) or reg
        return reg, platform, (r_priv.suffix or "(none)")

    version = getattr(tldextract, "__version__", "unknown")
    return find, version


# =================================================================
# COMMAND: inspect  (Step 2 report, kept for reference)
# =================================================================

def cmd_inspect():
    rep = Report()
    rep("=" * 70)
    rep(f"PhiUSIIL INSPECTION REPORT   run at (UTC): {now_utc()}")
    rep("=" * 70)
    df = load_raw(rep)
    df["cls"] = df["label"].map({1: "legit", 0: "phish"})

    rep(f"\n[1] missing URLs: {int(df['URL'].isna().sum())}")
    df = df[df["URL"].notna()].copy()
    key = df["URL"].astype(str).str.strip().str.lower().str.rstrip("/")
    rep(f"    exact duplicates: {int(df['URL'].duplicated().sum())} | "
        f"after lowercase/strip '/': {int(key.duplicated().sum())} | "
        f"same URL with BOTH labels: {int(df.assign(k=key).groupby('k')['cls'].nunique().gt(1).sum())}")

    facts = df["URL"].map(url_facts)
    rep(f"    URLs that could not be parsed: {int(facts.isna().sum())}")
    keep = facts.notna()
    df = pd.concat([df[keep].reset_index(drop=True),
                    pd.DataFrame(list(facts[keep])).reset_index(drop=True)], axis=1)

    rep("\n[2] fact                     |   legit    |   phish")
    for col, title in [("has_path", "has a real path"), ("has_query", "has query string"),
                       ("starts_www", "host starts with www."), ("is_https", "uses https"),
                       ("is_ip", "host is an IP")]:
        vals = [pct(int(df[df.cls == c][col].sum()), int((df.cls == c).sum())) for c in ("legit", "phish")]
        rep(f"    {title:25}|  {vals[0]:>8}  |  {vals[1]:>8}")
    for c in ("legit", "phish"):
        d = df[df.cls == c]["length"].describe(percentiles=[0.5, 0.9, 0.99])
        rep(f"    length {c}: mean={d['mean']:.0f} median={d['50%']:.0f} p90={d['90%']:.0f} "
            f"p99={d['99%']:.0f} max={d['max']:.0f}")

    rep("\n[3] 15 random URLs per class (DEFANGED - do NOT open phishing links)")
    for c in ("legit", "phish"):
        rep(f"    --- {c} ---")
        for u in df[df.cls == c].sample(15, random_state=SEED)["URL"]:
            rep("    " + defang(u))

    # never overwrite an earlier inspection report: a new one gets a timestamp
    rep(f"\nSaved: {rep.save('phiusiil_inspection.txt', keep_existing=True)}")


# =================================================================
# COMMAND: build  (Step 3 = clean base table + shortcut experiment)
# =================================================================

def build_base_table(rep):
    find_domain, tldx_version = make_domain_finder()
    rep(f"tldextract     : {tldx_version} (bundled suffix list, offline)")

    raw = load_raw(rep)
    df = raw.rename(columns={"URL": "url"})
    df["sample_id"] = ["phiusiil_" + str(i) for i in df.index]
    df["label"] = 1 - df["label"].astype(int)            # FLIP: phishing = 1
    df = df[df["url"].notna()].copy()
    df["url"] = df["url"].astype(str).str.strip()
    df["url_key"] = df["url"].str.lower().str.rstrip("/")

    rep("\n[A] CLEANING")
    n_labels = df.groupby("url_key")["label"].nunique()
    conflict = set(n_labels[n_labels > 1].index)
    df = df[~df["url_key"].isin(conflict)]
    before = len(df)
    df = df.drop_duplicates("url_key", keep="first")
    rep(f"    dropped {len(conflict)} URL(s) that have BOTH labels")
    rep(f"    dropped {before - len(df)} duplicate rows")

    facts = df["url"].map(url_facts)
    rep(f"    dropped {int(facts.isna().sum())} URL(s) that could not be parsed")
    keep = facts.notna()
    df = pd.concat([df[keep].reset_index(drop=True),
                    pd.DataFrame(list(facts[keep])).reset_index(drop=True)], axis=1)

    doms = df["host"].map(find_domain)
    df["reg_domain"] = [d[0] for d in doms]
    df["platform_domain"] = [d[1] for d in doms]
    df["suffix"] = [d[2] for d in doms]

    counts = df["label"].value_counts().to_dict()
    rep(f"    clean rows = {len(df)} | phishing(1) = {counts.get(1, 0)} | legitimate(0) = {counts.get(0, 0)}")

    rep("\n[B] REGISTERED DOMAINS (tldextract)")
    for lab, name in ((0, "legit"), (1, "phish")):
        sub = df[df.label == lab]
        per = sub["reg_domain"].value_counts()
        show = (lambda d: d) if lab == 0 else defang
        rep(f"    {name}: {per.size} distinct | max URLs on one = {per.max()} | domains with >5 URLs = {(per > 5).sum()}")
        rep(f"    top 8 {name}: " + ", ".join(f"{show(d)}({n})" for d, n in per.head(8).items()))
    both = set(df.loc[df.label == 0, "reg_domain"]) & set(df.loc[df.label == 1, "reg_domain"])
    rep(f"    reg_domains in BOTH classes: {len(both)}")
    if both:
        rep("    examples: " + ", ".join(defang(d) for d in sorted(both)[:12]))

    legit_shape = (df.is_https == 1) & (df.starts_www == 1) & (df.has_path == 0) & (df.has_query == 0)
    rep("\n[C] 'LEGIT SHAPE' = https + www + no path + no query")
    rep(f"    legitimate URLs with this shape: {100 * legit_shape[df.label == 0].mean():.1f}%")
    rep(f"    phishing URLs with this shape  : {100 * legit_shape[df.label == 1].mean():.1f}% "
        f"({int(legit_shape[df.label == 1].sum())} URLs)")

    os.makedirs(PROCESSED_DIR, exist_ok=True)
    base = pd.DataFrame({
        "sample_id": df["sample_id"], "url": df["url"],
        "reg_domain": df["reg_domain"], "platform_domain": df["platform_domain"],
        "suffix": df["suffix"], "label": df["label"],
        "label_source": "phiusiil_original", "source": "phiusiil", "date": "",
        "target_brand": "", "split": "",
        "content_path": "", "intent_labels": "", "evidence_spans": "",
    })
    base.to_csv(BASE_CSV, index=False, encoding="utf-8")
    rep(f"\n    saved base table: {BASE_CSV}")

    meta = {"tldextract_version": tldx_version, "clean_rows": int(len(df)),
            "label_counts": {str(k): int(v) for k, v in counts.items()},
            "reg_domains_in_both_classes": len(both)}
    return df, meta


def metrics(y_true, y_pred):
    """Phishing (1) is the positive class."""
    from sklearn.metrics import confusion_matrix
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    return {
        "accuracy": (tp + tn) / (tp + tn + fp + fn),
        "precision": prec, "recall": rec,
        "f1": 2 * prec * rec / (prec + rec) if prec + rec else 0.0,
        "fpr": fp / (fp + tn) if fp + tn else 0.0,
        "tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn),
    }


def shortcut_experiment(df, rep):
    import sklearn
    from sklearn.dummy import DummyClassifier
    from sklearn.model_selection import StratifiedGroupKFold
    from sklearn.tree import DecisionTreeClassifier, export_text

    rep("\n" + "=" * 70)
    rep("[D] SHORTCUT EXPERIMENT - only 4 shape facts: " + ", ".join(SHAPE_FEATURES))
    rep(f"    {N_FOLDS}-fold split GROUPED by reg_domain (scikit-learn {sklearn.__version__})")
    rep("=" * 70)

    X = df[SHAPE_FEATURES].values
    y = df["label"].values
    groups = df["reg_domain"].values
    cv = StratifiedGroupKFold(n_splits=N_FOLDS, shuffle=True, random_state=SEED)

    models = {
        "dummy_majority": lambda: DummyClassifier(strategy="most_frequent"),
        "tree_depth3": lambda: DecisionTreeClassifier(max_depth=3, random_state=SEED),
    }
    per_fold = {m: [] for m in models}
    leaks = []
    for tr, te in cv.split(X, y, groups):
        leaks.append(len(set(groups[tr]) & set(groups[te])))
        for name, make in models.items():
            pred = make().fit(X[tr], y[tr]).predict(X[te])
            per_fold[name].append(metrics(y[te], pred))

    rep(f"    domains shared by train and test, per fold: {leaks}   (must be all 0)")

    keys = ["accuracy", "precision", "recall", "f1", "fpr"]
    results = {}
    for name, folds in per_fold.items():
        mean = {k: round(float(np.mean([f[k] for f in folds])), 4) for k in keys}
        std = {k: round(float(np.std([f[k] for f in folds])), 4) for k in keys}
        conf = {k: int(sum(f[k] for f in folds)) for k in ("tp", "fp", "tn", "fn")}
        results[name] = {"mean": mean, "std": std, "confusion_all_folds": conf}
        rep(f"\n    {name}   (mean +/- std over {N_FOLDS} folds)")
        for k in keys:
            rep(f"      {k:9}: {mean[k]:.4f} +/- {std[k]:.4f}")
        rep(f"      confusion: TP={conf['tp']} FP={conf['fp']} TN={conf['tn']} FN={conf['fn']}")

    tree = DecisionTreeClassifier(max_depth=3, random_state=SEED).fit(X, y)
    rep("\n    rules the tree learned (class 1 = phishing):")
    for row in export_text(tree, feature_names=SHAPE_FEATURES).splitlines():
        rep("      " + row)

    return {"features": SHAPE_FEATURES, "folds": N_FOLDS, "seed": SEED,
            "sklearn_version": sklearn.__version__, "domain_leak_per_fold": leaks,
            "results": results}


def cmd_build():
    rep = Report()
    rep("=" * 70)
    rep(f"STEP 3 - base table + shortcut experiment   run at (UTC): {now_utc()}")
    rep("=" * 70)
    df, meta = build_base_table(rep)
    meta["shortcut_experiment"] = shortcut_experiment(df, rep)
    txt = rep.save("step3_base_and_shortcut.txt")
    js = save_json("step3_base_and_shortcut.json", meta)
    rep(f"\nSaved: {txt}\nSaved: {js}")


# =================================================================
# COMMAND: collect-legit  (Step 4 = real legitimate URLs with paths)
# =================================================================
#
# Why: every legitimate PhiUSIIL URL is a bare homepage. We take a random
# sample of PhiUSIIL's LEGITIMATE domains and read each site's own sitemap
# (robots.txt -> Sitemap: lines, or /sitemap.xml). A sitemap is published by
# the site owner and lists the site's real pages, with real paths.
#
# (First attempt used the Common Crawl URL index; on 2026-11-02 it answered
#  almost every request with HTTP 504, so it was replaced by this method.)
#
# Safety / quality rules built in:
#   * domains that also appear in PhiUSIIL's PHISHING class are skipped
#   * a site that redirects to ANOTHER owner (parked / sold domain) is skipped
#   * only urls of the same owner (reg_domain) are kept, no images/pdf/xml
#   * at most LEGIT_URLS_PER_DOMAIN urls per domain, chosen with a fixed seed
#   * XML is read with a simple regex on a size-capped download (no XML parser,
#     so a malicious sitemap cannot exploit the parser)
#   * each site gets at most a few small requests; many sites run in parallel
#   * resumable: progress is saved after every domain
#
# Output (raw, append-only):
#   ml/data/raw/sitemaps/legit_urls.jsonl
#   ml/data/raw/sitemaps/progress.jsonl
#   ml/data/raw/sitemaps/meta.json

import re
import gzip

LEGIT_DIR = os.path.join(ML_DIR, "data", "raw", "sitemaps")
LEGIT_URLS_FILE = os.path.join(LEGIT_DIR, "legit_urls.jsonl")
LEGIT_PROGRESS_FILE = os.path.join(LEGIT_DIR, "progress.jsonl")
LEGIT_META_FILE = os.path.join(LEGIT_DIR, "meta.json")
LEGIT_DEFAULT_DOMAINS = 2000
LEGIT_URLS_PER_DOMAIN = 10
LEGIT_WORKERS = 16                 # sites fetched in parallel (each site gets few requests)
LEGIT_TIMEOUT = 15                 # seconds per request
LEGIT_MAX_BYTES = 5 * 1024 * 1024  # never download more than 5 MB per file
LEGIT_MAX_URL_LENGTH = 2000
LEGIT_SKIP_EXT = (".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".pdf",
                  ".xml", ".gz", ".zip", ".mp4", ".mp3", ".css", ".js", ".txt")
LEGIT_USER_AGENT = ("Mozilla/5.0 (compatible; HyperPhishingDetection-GraduationProject/1.0; "
                    "academic research)")

_LOC_RE = re.compile(r"<loc>\s*(?:<!\[CDATA\[)?\s*(.*?)\s*(?:\]\]>)?\s*</loc>", re.I | re.S)


def _fetch(url):
    """GET -> (status, final_url, text). Size-capped, never raises."""
    import urllib.error
    try:
        # FIX 2026-11-26: building the request is inside the try, because a bad
        # url (e.g. "www.site.com/sitemap.xml" with no scheme) raised ValueError here
        req = urllib.request.Request(url, headers={"User-Agent": LEGIT_USER_AGENT})
        with urllib.request.urlopen(req, timeout=LEGIT_TIMEOUT) as resp:
            data = resp.read(LEGIT_MAX_BYTES)
            final = resp.geturl()
            status = resp.status
    except urllib.error.HTTPError as e:
        return e.code, url, ""
    except Exception:
        return 0, url, ""
    if data[:2] == b"\x1f\x8b":                      # gzip-compressed sitemap
        try:
            data = gzip.decompress(data)[:LEGIT_MAX_BYTES]
        except Exception:
            return status, final, ""
    return status, final, data.decode("utf-8", errors="replace")


def _same_owner(url, domain, find_domain):
    facts = url_facts(url)
    return facts is not None and find_domain(facts["host"])[0] == domain


def _with_scheme(url):
    """'www.x.com/s.xml' -> 'https://www.x.com/s.xml'; '//x.com/s.xml' -> 'https://x.com/s.xml';
    any other scheme (ftp:, javascript:) -> '' (skipped)."""
    u = str(url).strip()
    if u.startswith("//"):
        return "https:" + u
    if re.match(r"^https?://", u, re.I):
        return u
    if re.match(r"^[a-z][a-z0-9+.-]*:", u, re.I):
        return ""
    return "https://" + u


def _sitemap_candidates(domain, find_domain):
    """Sitemap urls to try, from robots.txt first. -> (list, note)"""
    for base in (f"https://www.{domain}", f"https://{domain}"):
        status, final, text = _fetch(f"{base}/robots.txt")
        if status == 0:
            continue                                  # host not reachable, try the other form
        if status == 200 and not _same_owner(final, domain, find_domain):
            return [], "redirects to another owner"
        found = re.findall(r"(?im)^\s*sitemap\s*:\s*(\S+)", text) if status == 200 else []
        found = [_with_scheme(u) for u in found]
        found = [u for u in found if u and _same_owner(u, domain, find_domain)]
        return (found or [f"{base}/sitemap.xml"]), "ok"
    return [], "unreachable"


def _collect_one_domain(domain, find_domain):
    """-> dict with status and kept urls. Never raises."""
    import random
    rng = random.Random(f"{SEED}-{domain}")
    candidates, note = _sitemap_candidates(domain, find_domain)
    if not candidates:
        return {"domain": domain, "status": note, "urls": []}

    pages, files_read = [], 0
    queue = candidates[:3]
    while queue and files_read < 4:
        sm_url = queue.pop(0)
        status, final, text = _fetch(sm_url)
        files_read += 1
        if status != 200 or "<loc" not in text.lower():
            continue
        if not _same_owner(final, domain, find_domain):
            continue
        locs = [u.strip() for u in _LOC_RE.findall(text)]
        if "<sitemapindex" in text.lower():
            children = [_with_scheme(u) for u in locs]
            children = [u for u in children if u and _same_owner(u, domain, find_domain)]
            rng.shuffle(children)
            queue.extend(children[:2])               # read at most 2 child sitemaps
            continue
        pages.extend(locs)

    seen, good = set(), []
    for u in pages:
        u = u.replace("&amp;", "&")
        low = u.lower().split("?")[0].split("#")[0]
        if not u.lower().startswith(("http://", "https://")) or len(u) > LEGIT_MAX_URL_LENGTH:
            continue
        if low.endswith(LEGIT_SKIP_EXT) or not _same_owner(u, domain, find_domain):
            continue
        key = u.lower().rstrip("/")
        if key not in seen:
            seen.add(key)
            good.append(u)
    rng.shuffle(good)
    kept = good[:LEGIT_URLS_PER_DOMAIN]
    status = "ok" if kept else ("no sitemap urls" if files_read else "no sitemap")
    return {"domain": domain, "status": status, "usable": len(good), "urls": kept}


def _choose_legit_domains(n_domains):
    if not os.path.exists(BASE_CSV):
        print("Base table not found. Run first:  .\\venv\\Scripts\\python.exe ml\\pipeline.py")
        sys.exit(1)
    base = pd.read_csv(BASE_CSV, usecols=["reg_domain", "label"], low_memory=False)
    phish = set(base.loc[base.label == 1, "reg_domain"])
    legit = sorted(set(base.loc[base.label == 0, "reg_domain"]) - phish)
    legit = [d for d in legit if isinstance(d, str) and "." in d and not is_ip(d)]
    rng = np.random.default_rng(SEED)
    picked = rng.choice(legit, size=min(n_domains, len(legit)), replace=False)
    return [str(d) for d in picked], len(phish)


def _read_jsonl(path):
    rows = []
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        rows.append(json.loads(line))
                    except ValueError:
                        pass
    return rows


def _run_sitemap_collection(todo, urls_file, progress_file, find_domain):
    """Collect sitemap urls for every domain in `todo`, in parallel, saving after each domain.
    Shared by collect-legit (training data) and collect-external (external test data)."""
    import time
    from concurrent.futures import ThreadPoolExecutor, as_completed

    print(f"working with {LEGIT_WORKERS} sites in parallel. Ctrl+C stops safely; run again to continue.")

    started, finished, kept_total, errors = time.time(), 0, 0, 0
    saved_keys = {str(r.get("url", "")).lower().rstrip("/") for r in _read_jsonl(urls_file)}
    pool = ThreadPoolExecutor(max_workers=LEGIT_WORKERS)
    try:
        futures = {pool.submit(_collect_one_domain, d, find_domain): d for d in todo}
        for fut in as_completed(futures):
            try:
                res = fut.result()
            except Exception as e:                   # FIX 2026-11-26: never stop the whole run
                res = {"domain": futures[fut], "status": "error",
                       "reason": f"{type(e).__name__}: {e}"[:200], "urls": []}
                errors += 1
            with open(urls_file, "a", encoding="utf-8") as f:
                for u in [u for u in res["urls"] if u.lower().rstrip("/") not in saved_keys]:
                    saved_keys.add(u.lower().rstrip("/"))
                    f.write(json.dumps({"domain": res["domain"], "url": u, "collected_utc": now_utc()}) + "\n")
            with open(progress_file, "a", encoding="utf-8") as f:
                f.write(json.dumps({"domain": res["domain"], "status": res["status"],
                                    "usable": res.get("usable", 0), "kept": len(res["urls"]),
                                    "reason": res.get("reason", ""), "at": now_utc()}) + "\n")
            finished += 1
            kept_total += len(res["urls"])
            if finished % 50 == 0 or finished == len(todo):
                mins = (time.time() - started) / 60
                print(f"   {finished}/{len(todo)} domains | urls kept so far: {kept_total} | "
                      f"errors: {errors} | {mins:.1f} min")
    except KeyboardInterrupt:
        print("\nStopped by you. Finished domains are saved; run the same command to continue.")
        pool.shutdown(wait=False, cancel_futures=True)
        os._exit(0)
    pool.shutdown(wait=True)


def cmd_collect_legit():
    import time
    from concurrent.futures import ThreadPoolExecutor, as_completed

    n_domains = int(sys.argv[2]) if len(sys.argv) > 2 else LEGIT_DEFAULT_DOMAINS
    os.makedirs(LEGIT_DIR, exist_ok=True)
    find_domain, tldx_version = make_domain_finder()

    if not os.path.exists(LEGIT_META_FILE):
        with open(LEGIT_META_FILE, "w", encoding="utf-8") as f:
            json.dump({"method": "site sitemaps (robots.txt Sitemap: lines, else /sitemap.xml)",
                       "started_utc": now_utc(), "seed": SEED,
                       "urls_per_domain": LEGIT_URLS_PER_DOMAIN, "tldextract": tldx_version,
                       "source_domains": "PhiUSIIL legit reg_domains minus any reg_domain also seen as phishing"},
                      f, indent=2)

    domains, n_phish = _choose_legit_domains(n_domains)
    done = {p["domain"] for p in _read_jsonl(LEGIT_PROGRESS_FILE) if p.get("status") != "error"}
    todo = [d for d in domains if d not in done]
    print(f"domains requested : {len(domains)} | already done: {len(domains) - len(todo)} | to do now: {len(todo)}")
    print(f"(legit domains that also appear among the {n_phish} phishing domains are excluded)")
    if not todo:
        legit_summary()
        return
    _run_sitemap_collection(todo, LEGIT_URLS_FILE, LEGIT_PROGRESS_FILE, find_domain)
    legit_summary()


def legit_summary():
    rep = Report()
    rows = _read_jsonl(LEGIT_URLS_FILE)
    prog = _read_jsonl(LEGIT_PROGRESS_FILE)
    last = {}
    for p in prog:                                   # one result per domain; a later success wins
        if p["domain"] not in last or last[p["domain"]] == "error":
            last[p["domain"]] = p["status"]
    statuses = pd.Series(list(last.values())).value_counts().to_dict() if last else {}

    rep("\n" + "=" * 70)
    rep(f"STEP 4 - legit URLs from site sitemaps   summary at (UTC): {now_utc()}")
    rep("=" * 70)
    rep(f"domains tried  : {len(last)} | by result: {statuses}")
    rep(f"urls collected : {len(rows)}")
    if not rows:
        rep(f"\nSaved: {rep.save('step4_legit_summary.txt')}")
        return
    df = pd.DataFrame(rows)
    facts = pd.DataFrame(list(df["url"].map(url_facts).dropna()))
    rep(f"domains with urls: {df['domain'].nunique()}")
    rep(f"has a real path  : {pct(int(facts.has_path.sum()), len(facts))}")
    rep(f"has query string : {pct(int(facts.has_query.sum()), len(facts))}")
    rep(f"starts with www. : {pct(int(facts.starts_www.sum()), len(facts))}")
    rep(f"uses https       : {pct(int(facts.is_https.sum()), len(facts))}")
    d = facts["length"].describe(percentiles=[0.5, 0.9])
    rep(f"length           : median={d['50%']:.0f} p90={d['90%']:.0f} max={d['max']:.0f}")
    rep("15 random examples:")
    for u in df.sample(min(15, len(df)), random_state=SEED)["url"]:
        rep("   " + u)
    rep(f"\nSaved: {rep.save('step4_legit_summary.txt')}")


# =================================================================
# COMMAND: train  (Step 5 = first real URL model, V1)
# =================================================================
#
# 1. DATASET   phishing  = PhiUSIIL phishing, max PHISH_CAP_PER_DOMAIN per domain
#              legitimate = real deep pages (sitemaps + Common Crawl) + PhiUSIIL homepages
#              equal classes; saved to data/processed/url_dataset_v1.csv
# 2. SPLIT     by registered domain: 20% of DOMAINS = locked TEST set (a domain's
#              hash decides, so it never changes); the rest = TRAIN
# 3. FEATURES  a) ~30 lexical/statistical features of host, path, query
#              b) character n-grams (TF-IDF) of the URL text
#              "https" and "www." are LEFT OUT on purpose: in this data they are
#              collection artifacts (every legit homepage is https://www.). An
#              ablation measures what they would add.
# 4. MODELS    5-fold domain-grouped CV on TRAIN: Logistic Regression on char
#              n-grams, Random Forest and Gradient Boosting on lexical features,
#              and a Hybrid (stacking of char model + boosting)
# 5. TEST      the model with the best CV PR-AUC is trained on all TRAIN and
#              measured ONCE on TEST. Saved to models/url/v1/.

import math

URL_DATASET_CSV = os.path.join(PROCESSED_DIR, "url_dataset_v1.csv")
CC_URLS_FILE = os.path.join(ML_DIR, "data", "raw", "commoncrawl", "cc_legit_urls.jsonl")
MODEL_DIR = os.path.join(ML_DIR, "models", "url", "v1")
N_PER_CLASS = 30000            # target size of each class
PHISH_CAP_PER_DOMAIN = 20      # no single domain/platform dominates
MIN_DEEP_LEGIT = 2000          # below this the dataset still has the PhiUSIIL shortcut
TEST_DOMAIN_SHARE = 5          # 1 of every 5 domains -> test (20%)
REALISTIC_PRIOR = 1 / 21       # 1 phishing URL for every 20 legit ones

SUSPICIOUS_WORDS = ["login", "signin", "sign-in", "logon", "verify", "verification",
                    "secure", "security", "update", "account", "banking", "password",
                    "confirm", "wallet", "webscr", "billing", "unlock", "suspend",
                    "authenticate", "recover", "support", "invoice"]
BRANDS = ["paypal", "apple", "icloud", "microsoft", "office365", "outlook", "onedrive",
          "google", "gmail", "facebook", "instagram", "whatsapp", "netflix", "amazon",
          "ebay", "chase", "wellsfargo", "citibank", "hsbc", "dhl", "fedex", "usps",
          "adobe", "dropbox", "docusign", "linkedin", "yahoo", "binance", "coinbase",
          "metamask", "steam", "roblox", "telegram"]
COMMON_SUFFIXES = {"com", "org", "net", "edu", "gov", "co.uk", "de", "fr", "it", "nl",
                   "ca", "com.au", "jp", "es", "ch", "se", "us", "io"}
FILE_EXTS = (".php", ".html", ".htm", ".asp", ".aspx", ".jsp", ".cgi", ".exe", ".zip")
SPECIAL_CHARS = "@~%=&_!*,;$+"
ARTIFACT_FEATURES = ["is_https", "starts_www"]


def normalize_for_text(url):
    """URL text the char model sees: lowercase, no scheme, no leading www."""
    u = str(url).strip().lower()
    u = re.sub(r"^[a-z][a-z0-9+.-]*://", "", u)
    if u.startswith("www."):
        u = u[4:]
    return u[:300]


def _entropy(text):
    if not text:
        return 0.0
    counts = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def lexical_features(url, find_domain):
    """~30 numeric features. Needs no internet. Same function for training and later the website."""
    u = str(url).strip()
    full = u if "://" in u[:10] else "http://" + u
    try:
        p = urlparse(full)
        host = (p.hostname or "").lower().strip(".")
        port = p.port
    except ValueError:
        p, host, port = None, "", None
    path = (p.path if p else "") or ""
    query = (p.query if p else "") or ""
    reg, platform, suffix = find_domain(host) if host else ("", "", "")

    sub = host[: -len(reg)].rstrip(".") if reg and host.endswith(reg) else ""
    sub_labels = [s for s in sub.split(".") if s and s != "www"]
    reg_label = reg.split(".")[0] if reg else ""
    rest = (sub + "/" + path + "?" + query).lower()
    text = normalize_for_text(u)
    tokens = [t for t in re.split(r"[^a-z0-9]+", text) if t]
    path_low = path.lower()

    return {
        "url_len": len(text),
        "host_len": len(host),
        "path_len": len(path),
        "query_len": len(query),
        "n_subdomains": len(sub_labels),
        "host_dots": host.count("."),
        "host_hyphens": host.count("-"),
        "host_digits": sum(c.isdigit() for c in host),
        "host_digit_ratio": sum(c.isdigit() for c in host) / max(len(host), 1),
        "host_entropy": _entropy(host),
        "reg_label_len": len(reg_label),
        "suffix_len": len(suffix),
        "suffix_common": int(suffix in COMMON_SUFFIXES),
        "is_ip": int(is_ip(host)) if host else 0,
        "has_port": int(port is not None),
        "has_punycode": int("xn--" in host),
        "is_hosting_platform": int(bool(reg) and reg != platform),
        "path_depth": len([s for s in path.split("/") if s]),
        "path_digits": sum(c.isdigit() for c in path),
        "path_digit_ratio": sum(c.isdigit() for c in path) / max(len(path), 1),
        "path_has_file_ext": int(path_low.endswith(FILE_EXTS)),
        "path_double_slash": int("//" in path),
        "n_query_params": len([q for q in query.split("&") if q]),
        "n_special": sum(text.count(c) for c in SPECIAL_CHARS),
        "has_at": int("@" in (p.netloc if p else "")),
        "pct_encoded": text.count("%"),
        "host_kw_hits": sum(w in host for w in SUSPICIOUS_WORDS),
        "path_kw_hits": sum(w in (path + "?" + query).lower() for w in SUSPICIOUS_WORDS),
        "brand_not_owner": int(any(b in rest for b in BRANDS) and not any(b in reg_label for b in BRANDS)),
        "n_tokens": len(tokens),
        "longest_token": max((len(t) for t in tokens), default=0),
        "rep_log_rank": reputation_features(host, reg)[0],
        "is_multi_tenant": reputation_features(host, reg)[1],
        # artifact features (used only in the ablation)
        "is_https": int(full.lower().startswith("https://")),
        "starts_www": int(host.startswith("www.")),
    }


def _domain_is_test(reg_domain):
    h = int(hashlib.sha256(str(reg_domain).encode("utf-8")).hexdigest(), 16)
    return h % TEST_DOMAIN_SHARE == 0


def build_url_dataset(rep, find_domain):
    if not os.path.exists(BASE_CSV):
        print("Base table not found. Run first:  .\\venv\\Scripts\\python.exe ml\\pipeline.py")
        sys.exit(1)
    rng = np.random.default_rng(SEED)
    base = pd.read_csv(BASE_CSV, usecols=["url", "reg_domain", "label"], low_memory=False)
    phish_domains = set(base.loc[base.label == 1, "reg_domain"])

    # ---- legitimate deep pages (collected in step 4)
    deep_rows = []
    for path, src in ((LEGIT_URLS_FILE, "legit_sitemap"), (CC_URLS_FILE, "legit_commoncrawl")):
        for r in _read_jsonl(path):
            if r.get("url"):
                deep_rows.append({"url": str(r["url"]).strip(), "source": src})
    deep = pd.DataFrame(deep_rows, columns=["url", "source"])
    if len(deep):
        facts = deep["url"].map(url_facts)
        deep = deep[facts.notna()].copy()
        deep["reg_domain"] = [find_domain(f["host"])[0] for f in facts.dropna()]
        deep["key"] = deep["url"].str.lower().str.rstrip("/")
        deep = deep.drop_duplicates("key")
        deep = deep[~deep["reg_domain"].isin(phish_domains)]
        deep["label"] = 0
    n_deep = len(deep)

    # ---- legitimate homepages from PhiUSIIL
    home = base[base.label == 0].copy()
    home["source"] = "legit_phiusiil_home"
    n_home = max(N_PER_CLASS - n_deep, N_PER_CLASS // 4)
    home = home.sample(min(n_home, len(home)), random_state=SEED)

    # ---- phishing, capped per domain
    ph = base[base.label == 1].copy()
    ph["source"] = "phish_phiusiil"
    ph = ph.sample(frac=1.0, random_state=SEED)
    ph = ph.groupby("reg_domain", group_keys=False).head(PHISH_CAP_PER_DOMAIN)
    n_legit = n_deep + len(home)
    ph = ph.sample(min(n_legit, len(ph)), random_state=SEED)

    cols = ["url", "reg_domain", "label", "source"]
    data = pd.concat([ph[cols], home[cols], deep[cols] if n_deep else None], ignore_index=True)
    # same page with http/https or with/without www = ONE url (the model never sees scheme or www)
    data["key"] = data["url"].map(normalize_for_text).str.rstrip("/")
    data = data.drop_duplicates("key").drop(columns="key")
    data = data.sample(frac=1.0, random_state=SEED).reset_index(drop=True)
    data["sample_id"] = ["urlv1_" + str(i) for i in range(len(data))]
    data["split"] = np.where(data["reg_domain"].map(_domain_is_test), "test", "train")
    os.makedirs(PROCESSED_DIR, exist_ok=True)
    data.to_csv(URL_DATASET_CSV, index=False, encoding="utf-8")

    rep("\n[A] DATASET  (saved: data/processed/url_dataset_v1.csv)")
    rep(f"    legit deep pages collected (sitemaps + Common Crawl): {n_deep}")
    if n_deep < MIN_DEEP_LEGIT:
        rep(f"    WARNING: fewer than {MIN_DEEP_LEGIT} deep legit URLs. Run collect-legit first,")
        rep("    otherwise the model can still learn the PhiUSIIL shortcut.")
    for src, n in data["source"].value_counts().items():
        rep(f"    {src:22}: {n}")
    for sp in ("train", "test"):
        sub = data[data.split == sp]
        rep(f"    {sp:5}: {len(sub)} rows | phishing {int(sub.label.sum())} | legit {int((sub.label == 0).sum())} "
            f"| domains {sub.reg_domain.nunique()}")
    shared = set(data.loc[data.split == "train", "reg_domain"]) & set(data.loc[data.split == "test", "reg_domain"])
    rep(f"    domains in BOTH train and test: {len(shared)}   (must be 0)")
    return data


def _full_metrics(y, prob, threshold=0.5):
    from sklearn.metrics import average_precision_score, roc_auc_score
    m = metrics(y, (prob >= threshold).astype(int))
    m["roc_auc"] = float(roc_auc_score(y, prob)) if len(set(y)) > 1 else float("nan")
    m["pr_auc"] = float(average_precision_score(y, prob)) if len(set(y)) > 1 else float("nan")
    tpr, fpr = m["recall"], m["fpr"]
    pi = REALISTIC_PRIOR
    m["precision_at_1_in_21"] = (tpr * pi / (tpr * pi + fpr * (1 - pi))) if (tpr or fpr) else 0.0
    return m


def _make_models(lex_cols):
    from sklearn.compose import ColumnTransformer
    from sklearn.ensemble import (HistGradientBoostingClassifier, RandomForestClassifier,
                                  StackingClassifier)
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import Pipeline

    def char_lr():
        return Pipeline([
            ("cols", ColumnTransformer([("t", TfidfVectorizer(analyzer="char", ngram_range=(3, 5),
                                                              min_df=3, max_features=150000,
                                                              sublinear_tf=True, dtype=np.float32),
                                         "text")])),
            ("clf", LogisticRegression(C=4.0, max_iter=3000, solver="liblinear"))])

    def rf():
        return Pipeline([
            ("cols", ColumnTransformer([("l", "passthrough", lex_cols)])),
            ("clf", RandomForestClassifier(n_estimators=300, min_samples_leaf=2, n_jobs=-1,
                                           random_state=SEED))])

    def hgb():
        return Pipeline([
            ("cols", ColumnTransformer([("l", "passthrough", lex_cols)])),
            ("clf", HistGradientBoostingClassifier(max_iter=300, learning_rate=0.1,
                                                   random_state=SEED))])

    def hybrid():
        return StackingClassifier(estimators=[("char", char_lr()), ("lex", hgb())],
                                  final_estimator=LogisticRegression(max_iter=1000),
                                  cv=3, stack_method="predict_proba", n_jobs=1)

    return {"char_ngram_logreg": char_lr, "lexical_random_forest": rf,
            "lexical_gradient_boosting": hgb, "hybrid_stacking": hybrid}


def _subgroups(rep, frame, prob, threshold=0.5):
    pred = prob >= threshold
    legit = frame.label == 0
    phish = frame.label == 1
    deep = frame.source.isin(["legit_sitemap", "legit_commoncrawl"])
    home = frame.source == "legit_phiusiil_home"
    has_path = frame.url.map(lambda u: (url_facts(u) or {}).get("has_path", 0) == 1)
    out = {}
    for name, mask, kind in (("legit deep pages", legit & deep, "fpr"),
                             ("legit homepages", legit & home, "fpr"),
                             ("phishing WITH a path", phish & has_path, "recall"),
                             ("phishing WITHOUT a path", phish & ~has_path, "recall")):
        n = int(mask.sum())
        if n == 0:
            continue
        val = float(pred[mask.values].mean())
        out[name] = {"n": n, kind: round(val, 4)}
        rep(f"      {name:26} n={n:6} | {'false-positive rate' if kind == 'fpr' else 'recall'} = {val:.4f}")
    return out


def cmd_train():
    import time
    import joblib
    import sklearn
    from sklearn.model_selection import StratifiedGroupKFold
    from sklearn.tree import DecisionTreeClassifier

    started = time.time()
    rep = Report()
    rep("=" * 70)
    rep(f"STEP 5 - URL model V1   run at (UTC): {now_utc()}")
    rep(f"scikit-learn {sklearn.__version__}")
    rep("=" * 70)
    find_domain, tldx_version = make_domain_finder()
    data = build_url_dataset(rep, find_domain)

    print("\nComputing features...")
    lex = pd.DataFrame([lexical_features(u, find_domain) for u in data["url"]])
    lex_cols = [c for c in lex.columns if c not in ARTIFACT_FEATURES]
    X = lex.copy()
    X["text"] = data["url"].map(normalize_for_text)
    y = data["label"].values
    groups = data["reg_domain"].values
    tr = (data["split"] == "train").values
    te = ~tr
    Xtr, ytr, gtr, dtr = X[tr].reset_index(drop=True), y[tr], groups[tr], data[tr].reset_index(drop=True)
    Xte, yte, dte = X[te].reset_index(drop=True), y[te], data[te].reset_index(drop=True)
    cv = list(StratifiedGroupKFold(n_splits=N_FOLDS, shuffle=True, random_state=SEED).split(Xtr, ytr, gtr))
    keys = ["accuracy", "precision", "recall", "f1", "fpr", "roc_auc", "pr_auc"]

    # ---------- B. shortcut check on the NEW dataset
    rep("\n[B] SHORTCUT CHECK - the old 4 shape facts on the NEW dataset (train part, grouped CV)")
    shape = pd.DataFrame(list(dtr["url"].map(url_facts)))[SHAPE_FEATURES].values
    accs = []
    for a, b in cv:
        tree = DecisionTreeClassifier(max_depth=3, random_state=SEED).fit(shape[a], ytr[a])
        accs.append(float((tree.predict(shape[b]) == ytr[b]).mean()))
    rep(f"    depth-3 tree accuracy: {np.mean(accs):.4f} +/- {np.std(accs):.4f}   (was 0.9955 on PhiUSIIL alone)")

    # ---------- C. model comparison
    rep(f"\n[C] MODEL COMPARISON - {N_FOLDS}-fold CV grouped by domain, TRAIN part only, threshold 0.5")
    makers = _make_models(lex_cols)
    cv_results, oof = {}, {}
    for name, make in makers.items():
        t0 = time.time()
        print(f"   training {name} ({N_FOLDS} folds)...")
        fold_m, prob_all = [], np.zeros(len(ytr))
        for a, b in cv:
            model = make().fit(Xtr.iloc[a], ytr[a]) if name != "hybrid_stacking" else \
                make().set_params(cv=list(StratifiedGroupKFold(n_splits=3, shuffle=True, random_state=SEED)
                                          .split(Xtr.iloc[a], ytr[a], gtr[a]))).fit(Xtr.iloc[a], ytr[a])
            p = model.predict_proba(Xtr.iloc[b])[:, 1]
            prob_all[b] = p
            fold_m.append(_full_metrics(ytr[b], p))
        oof[name] = prob_all
        mean = {k: round(float(np.mean([f[k] for f in fold_m])), 4) for k in keys}
        std = {k: round(float(np.std([f[k] for f in fold_m])), 4) for k in keys}
        cv_results[name] = {"mean": mean, "std": std, "seconds": round(time.time() - t0, 1)}

    rep("\n    model                      | PR-AUC | ROC-AUC |   F1   | Precision | Recall |  FPR")
    for name, r in cv_results.items():
        m, s = r["mean"], r["std"]
        rep(f"    {name:26} | {m['pr_auc']:.4f} | {m['roc_auc']:.4f}  | {m['f1']:.4f} |  {m['precision']:.4f}   "
            f"| {m['recall']:.4f} | {m['fpr']:.4f}   (F1 +/- {s['f1']:.4f}, {r['seconds']}s)")

    best = max(cv_results, key=lambda n: (cv_results[n]["mean"]["pr_auc"], cv_results[n]["mean"]["f1"]))
    rep(f"\n    chosen by CV PR-AUC: {best}")
    rep("    where the chosen model makes mistakes (CV, train part):")
    cv_sub = _subgroups(rep, dtr, oof[best])

    # ---------- D. ablation: what the artifact features would add
    rep("\n[D] ABLATION - gradient boosting WITH 'https' and 'www' (artifact features)")
    abl = _make_models(lex_cols + ARTIFACT_FEATURES)["lexical_gradient_boosting"]
    ab = [_full_metrics(ytr[b], abl().fit(Xtr.iloc[a], ytr[a]).predict_proba(Xtr.iloc[b])[:, 1])["pr_auc"]
          for a, b in cv]
    rep(f"    PR-AUC with them: {np.mean(ab):.4f}  vs without: {cv_results['lexical_gradient_boosting']['mean']['pr_auc']:.4f}")
    rep("    a big jump here = those two features mostly describe how the data was collected")

    # ---------- E. locked test
    rep(f"\n[E] LOCKED TEST - {best} trained on ALL train, measured ONCE on {len(yte)} test URLs "
        f"from domains never seen in training")
    final = makers[best]()
    if best == "hybrid_stacking":
        final.set_params(cv=list(StratifiedGroupKFold(n_splits=3, shuffle=True, random_state=SEED)
                                 .split(Xtr, ytr, gtr)))
    final.fit(Xtr, ytr)
    pte = final.predict_proba(Xte)[:, 1]
    tm = _full_metrics(yte, pte)
    for k in keys:
        rep(f"    {k:9}: {tm[k]:.4f}")
    rep(f"    confusion: TP={tm['tp']} FP={tm['fp']} TN={tm['tn']} FN={tm['fn']}")
    rep(f"    precision if only 1 in 21 URLs were phishing: {tm['precision_at_1_in_21']:.4f}")
    te_sub = _subgroups(rep, dte, pte)

    # ---------- F. error examples
    rep("\n[F] TEST ERRORS - examples (phishing defanged, do NOT open)")
    dte = dte.assign(prob=pte)
    fps = dte[(dte.label == 0) & (dte.prob >= 0.5)].sort_values("prob", ascending=False).head(12)
    fns = dte[(dte.label == 1) & (dte.prob < 0.5)].sort_values("prob").head(12)
    rep(f"    false positives (legit flagged as phishing): {int(((dte.label == 0) & (dte.prob >= 0.5)).sum())}")
    for _, r in fps.iterrows():
        rep(f"      {r.prob:.2f}  [{r.source}]  {r.url[:110]}")
    rep(f"    false negatives (phishing that passed): {int(((dte.label == 1) & (dte.prob < 0.5)).sum())}")
    for _, r in fns.iterrows():
        rep(f"      {r.prob:.2f}  {defang(r.url)[:110]}")

    # ---------- save
    os.makedirs(MODEL_DIR, exist_ok=True)
    joblib.dump(final, os.path.join(MODEL_DIR, "model.joblib"))
    meta = {
        "model_version": "url-v1.0", "model": best, "trained_utc": now_utc(),
        "sklearn_version": sklearn.__version__, "tldextract_version": tldx_version,
        "dataset_csv": "data/processed/url_dataset_v1.csv",
        "dataset_sha256": sha256_of(URL_DATASET_CSV),
        "lexical_features": lex_cols, "text_input": "normalize_for_text(url)",
        "label": "phishing = 1", "threshold": 0.5, "calibrated": False,
        "cv": f"StratifiedGroupKFold({N_FOLDS}, groups=reg_domain, seed={SEED}) on train",
        "cv_results": cv_results, "cv_subgroups": cv_sub,
        "test_metrics": {k: (round(v, 4) if isinstance(v, float) else v) for k, v in tm.items()},
        "test_subgroups": te_sub,
    }
    with open(os.path.join(MODEL_DIR, "metadata.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)
    pd.DataFrame({"sample_id": dtr["sample_id"], **{f"oof_{n}": p for n, p in oof.items()}}) \
        .to_csv(os.path.join(MODEL_DIR, "oof_train_probs.csv"), index=False)

    rep(f"\nSaved model: {os.path.join(MODEL_DIR, 'model.joblib')}")
    rep(f"total time: {(time.time() - started) / 60:.1f} min")
    rep(f"Saved: {rep.save('step5_train_v1.txt')}")
    save_json("step5_train_v1.json", meta)


# =================================================================
# COMMAND: evaluate  (Step 6 = calibration, thresholds, Unknown, baseline, error audit)
# =================================================================
#
# Everything that is CHOSEN (calibration, thresholds) is learned on the TRAIN
# part's out-of-fold probabilities saved by `train`. The locked TEST set is
# only measured, never used to choose anything.

TARGET_FPR = 0.02        # "phishing" decision: at most ~2% of legit URLs flagged
TARGET_MISS = 0.05       # "legit" decision: at most ~5% of phishing URLs let through
AUDIT_SIZE = 100


def _threshold_for_fpr(y, prob, fpr):
    """Smallest threshold whose false-positive rate on (y, prob) is <= fpr."""
    legit = np.sort(prob[y == 0])
    k = int(np.floor(len(legit) * (1 - fpr)))
    return float(legit[min(k, len(legit) - 1)]) + 1e-9


def _threshold_for_miss(y, prob, miss):
    """Largest threshold that lets through at most `miss` of the phishing URLs."""
    ph = np.sort(prob[y == 1])
    k = int(np.floor(len(ph) * miss))
    return float(ph[max(k, 0)])


def _ece(y, prob, bins=10):
    """Expected calibration error: average gap between predicted and real phishing rate."""
    edges = np.linspace(0, 1, bins + 1)
    total, err = len(y), 0.0
    for lo, hi in zip(edges[:-1], edges[1:]):
        m = (prob >= lo) & (prob < hi) if hi < 1 else (prob >= lo)
        if m.any():
            err += m.sum() / total * abs(prob[m].mean() - y[m].mean())
    return float(err)


def cmd_evaluate():
    import joblib
    from sklearn.isotonic import IsotonicRegression
    from sklearn.metrics import average_precision_score, brier_score_loss, roc_auc_score

    model_path = os.path.join(MODEL_DIR, "model.joblib")
    meta_path = os.path.join(MODEL_DIR, "metadata.json")
    oof_path = os.path.join(MODEL_DIR, "oof_train_probs.csv")
    for p in (model_path, meta_path, oof_path, URL_DATASET_CSV):
        if not os.path.exists(p):
            print("Missing:", p, "\nRun first:  .\\venv\\Scripts\\python.exe ml\\pipeline.py train")
            sys.exit(1)
    with open(meta_path, encoding="utf-8") as f:
        meta = json.load(f)
    best = meta["model"]
    if sha256_of(URL_DATASET_CSV) != meta.get("dataset_sha256"):
        print("STOP: url_dataset_v1.csv changed after the model was trained.")
        print("Run train again first:  .\\venv\\Scripts\\python.exe ml\\pipeline.py train")
        sys.exit(1)

    rep = Report()
    rep("=" * 70)
    rep(f"STEP 6 - evaluation of {best}   run at (UTC): {now_utc()}")
    rep("=" * 70)

    data = pd.read_csv(URL_DATASET_CSV, low_memory=False)
    oof = pd.read_csv(oof_path)
    tr = data[data.split == "train"].reset_index(drop=True)
    te = data[data.split == "test"].reset_index(drop=True)
    tr = tr.merge(oof[["sample_id", f"oof_{best}"]], on="sample_id", how="inner")
    y_tr, p_tr = tr["label"].values, tr[f"oof_{best}"].values
    y_te = te["label"].values

    find_domain, _ = make_domain_finder()
    X_te = pd.DataFrame([lexical_features(u, find_domain) for u in te["url"]])
    X_te["text"] = te["url"].map(normalize_for_text)
    model = joblib.load(model_path)
    p_te = model.predict_proba(X_te)[:, 1]

    # ---------- A. calibration (fitted on train OOF only)
    cal = IsotonicRegression(out_of_bounds="clip", y_min=0.0, y_max=1.0).fit(p_tr, y_tr)
    c_tr, c_te = cal.predict(p_tr), cal.predict(p_te)
    rep("\n[A] CALIBRATION - isotonic regression fitted on TRAIN out-of-fold probabilities")
    rep("    (lower = better; ECE = average gap between the model's % and the real % of phishing)")
    rep(f"    test Brier score : raw {brier_score_loss(y_te, p_te):.4f}  ->  calibrated {brier_score_loss(y_te, c_te):.4f}")
    rep(f"    test ECE         : raw {_ece(y_te, p_te):.4f}  ->  calibrated {_ece(y_te, c_te):.4f}")

    # ---------- B. operating points (thresholds chosen on train, measured on test)
    rep("\n[B] OPERATING POINTS - threshold chosen on TRAIN for a target false-positive rate, measured on TEST")
    rep("    target FPR | threshold | test FPR | test recall | precision at 1-in-21")
    points = []
    for fpr in (0.01, 0.02, 0.05, 0.10):
        t = _threshold_for_fpr(y_tr, c_tr, fpr)
        m = _full_metrics(y_te, c_te, threshold=t)
        points.append({"target_fpr": fpr, "threshold": round(t, 4), "test_fpr": round(m["fpr"], 4),
                       "test_recall": round(m["recall"], 4),
                       "precision_1_in_21": round(m["precision_at_1_in_21"], 4)})
        rep(f"       {fpr:5.0%}   |  {t:.4f}   |  {m['fpr']:.4f}  |   {m['recall']:.4f}    |   {m['precision_at_1_in_21']:.4f}")

    # ---------- C. three-way decision: legit / unknown / phishing
    t_hi = _threshold_for_fpr(y_tr, c_tr, TARGET_FPR)
    t_lo = min(_threshold_for_miss(y_tr, c_tr, TARGET_MISS), t_hi)
    dec = np.where(c_te >= t_hi, "phishing", np.where(c_te < t_lo, "legit", "unknown"))
    rep(f"\n[C] THREE-WAY DECISION on TEST   (phishing if p >= {t_hi:.3f}, legit if p < {t_lo:.3f}, else Unknown)")
    rep(f"    thresholds chosen on TRAIN: <= {TARGET_FPR:.0%} legit flagged, <= {TARGET_MISS:.0%} phishing let through")
    tab = pd.crosstab(pd.Series(np.where(y_te == 1, "phishing", "legit"), name="true"),
                      pd.Series(dec, name="decision"))
    for line in tab.to_string().splitlines():
        rep("    " + line)
    decided = dec != "unknown"
    cov = decided.mean()
    yd, dd = y_te[decided], (dec[decided] == "phishing").astype(int)
    md = metrics(yd, dd) if decided.any() else {k: 0.0 for k in ("accuracy", "precision", "recall", "fpr")}
    rep(f"    coverage (decided, not Unknown): {cov:.1%}")
    rep(f"    on decided URLs: accuracy {md['accuracy']:.4f} | precision {md['precision']:.4f} | "
        f"recall {md['recall']:.4f} | FPR {md['fpr']:.4f}")
    unk = {}
    for src in te["source"].unique():
        msk = (te["source"] == src).values
        unk[src] = round(float((dec[msk] == "unknown").mean()), 4)
        rep(f"    Unknown share in {src:22}: {unk[src]:.1%}")

    # ---------- D. baseline: the website's current hand-written rules
    rep("\n[D] BASELINE - the website's current rules (feature_extraction.py risk_score) on the SAME test URLs")
    sys.path.insert(0, os.path.dirname(ML_DIR))
    from feature_extraction import extract_features
    rule = np.array([extract_features(u)["risk_score"] / 100.0 for u in te["url"]])
    rm = metrics(y_te, (rule >= 0.40).astype(int))
    base = {"roc_auc": float(roc_auc_score(y_te, rule)), "pr_auc": float(average_precision_score(y_te, rule)),
            "precision": rm["precision"], "recall": rm["recall"], "fpr": rm["fpr"]}
    ours = _full_metrics(y_te, c_te)
    rep("    system                      | ROC-AUC | PR-AUC | precision | recall |  FPR")
    rep(f"    old rules (score >= 40)     | {base['roc_auc']:.4f}  | {base['pr_auc']:.4f} |  {base['precision']:.4f}   "
        f"| {base['recall']:.4f} | {base['fpr']:.4f}")
    rep(f"    our model (p >= 0.5)        | {ours['roc_auc']:.4f}  | {ours['pr_auc']:.4f} |  {ours['precision']:.4f}   "
        f"| {ours['recall']:.4f} | {ours['fpr']:.4f}")

    # ---------- E. error audit sheet for the team
    errs = te.assign(prob=np.round(c_te, 4), raw_prob=np.round(p_te, 4))
    errs = errs[((errs.label == 0) & (errs.prob >= 0.5)) | ((errs.label == 1) & (errs.prob < 0.5))]
    errs = errs.assign(error=np.where(errs.label == 0, "false_positive", "false_negative"))
    half = AUDIT_SIZE // 2
    audit = pd.concat([g.sample(min(half, len(g)), random_state=SEED) for _, g in errs.groupby("error")])
    audit = audit.assign(url_safe=audit["url"].map(defang), team_verdict="", team_notes="")
    audit_path = os.path.join(REPORT_DIR, "step6_error_audit.csv")
    os.makedirs(REPORT_DIR, exist_ok=True)
    audit[["sample_id", "error", "prob", "source", "reg_domain", "url_safe", "team_verdict", "team_notes"]] \
        .to_csv(audit_path, index=False, encoding="utf-8-sig")
    rep(f"\n[E] ERROR AUDIT - {len(audit)} test errors saved for manual review: {audit_path}")

    # ---------- save
    joblib.dump(cal, os.path.join(MODEL_DIR, "calibrator.joblib"))
    meta["calibrated"] = True
    meta["calibration"] = "isotonic on train OOF of the CV models"
    meta["decision"] = {"phishing_if_p_at_least": round(t_hi, 4), "legit_if_p_below": round(t_lo, 4),
                        "else": "unknown", "target_fpr": TARGET_FPR, "target_miss": TARGET_MISS}
    meta["evaluation"] = {"operating_points": points, "test_coverage": round(float(cov), 4),
                          "test_decided_metrics": {k: (round(v, 4) if isinstance(v, float) else v)
                                                   for k, v in md.items()},
                          "unknown_share_by_source": unk,
                          "baseline_old_rules": {k: round(v, 4) for k, v in base.items()}}
    with open(meta_path, "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)
    rep(f"\nSaved: {os.path.join(MODEL_DIR, 'calibrator.joblib')} (+ thresholds in metadata.json)")
    rep(f"Saved: {rep.save('step6_evaluate_v1.txt')}")
    save_json("step6_evaluate_v1.json", meta["evaluation"])


# =================================================================
# PREDICTION API  (used by the `predict` command now, and by the website later)
# =================================================================
#
# predict_url(url) -> the fixed output format agreed for every layer:
#   {"layer","status","prob_phishing","decision","model_version","feature_version",
#    "top_factors","evidence","warnings"}
#   evidence    = facts OBSERVED in the URL (true no matter what the model says)
#   top_factors = what pushed THE MODEL's score (model inference)

FEATURE_VERSION = "f1"
_URL_MODEL = {}

FEATURE_NAMES = {
    "rep_log_rank": "domain popularity (log10 Tranco rank; 6 = unknown)",
    "is_multi_tenant": "platform where anyone can publish pages",
    "url_len": "URL length", "host_len": "host name length", "path_len": "path length",
    "query_len": "query length", "n_subdomains": "number of subdomains",
    "host_dots": "dots in host", "host_hyphens": "hyphens in host", "host_digits": "digits in host",
    "host_digit_ratio": "share of digits in host", "host_entropy": "randomness of host name",
    "reg_label_len": "length of the site name", "suffix_len": "length of the domain ending",
    "suffix_common": "common domain ending (.com/.org/...)", "is_ip": "host is an IP address",
    "has_port": "explicit port", "has_punycode": "punycode (look-alike letters)",
    "is_hosting_platform": "site on a shared hosting platform", "path_depth": "path depth",
    "path_digits": "digits in path", "path_digit_ratio": "share of digits in path",
    "path_has_file_ext": "path ends in a script/file (.php, .html...)",
    "path_double_slash": "'//' inside the path", "n_query_params": "number of query parameters",
    "n_special": "special characters", "has_at": "'@' before the host",
    "pct_encoded": "%-encoded characters", "host_kw_hits": "credential words in the host",
    "path_kw_hits": "credential words in the path", "brand_not_owner": "brand name used by a non-owner",
    "n_tokens": "number of words in the URL", "longest_token": "longest word in the URL",
}


def _load_url_model():
    if _URL_MODEL:
        return _URL_MODEL
    v3_dir = os.path.join(ML_DIR, "models", "url", "v4")
    if not os.path.exists(os.path.join(v3_dir, "model_portable.json")):
        v3_dir = os.path.join(ML_DIR, "models", "url", "v3")
    v2_dir = v3_dir if os.path.exists(os.path.join(v3_dir, "model_portable.json")) else os.path.join(ML_DIR, "models", "url", "v2")
    if os.path.exists(os.path.join(v2_dir, "model_portable.json")):      # v2/v3: portable, no pickle
        if ML_DIR not in sys.path:
            sys.path.insert(0, ML_DIR)
        import url_v2
        url_v2.DIR = v2_dir
        url_v2._M.clear()
        load_reputation(v2_dir)                                           # v3 only: rank list + multi-tenant hosts
        url_v2.load()
        with open(os.path.join(v2_dir, "metadata.json"), encoding="utf-8") as f:
            meta = json.load(f)
        with open(os.path.join(v2_dir, "legit_median.json"), encoding="utf-8") as f:
            legit_median = json.load(f)
        trusted = set()
        tp = os.path.join(v2_dir, "trusted_domains.txt")
        if os.path.exists(tp) and meta.get("reputation", {}).get("enabled"):
            trusted = {l.strip() for l in open(tp, encoding="utf-8") if l.strip()}
        _URL_MODEL.update({"v2": True, "meta": meta, "find_domain": make_domain_finder()[0],
                           "legit_median": legit_median, "trusted": trusted})
        return _URL_MODEL
    import joblib
    with open(os.path.join(MODEL_DIR, "metadata.json"), encoding="utf-8") as f:
        meta = json.load(f)
    cal_path = os.path.join(MODEL_DIR, "calibrator.joblib")
    find_domain, _ = make_domain_finder()
    med_path = os.path.join(MODEL_DIR, "legit_median.json")
    if os.path.exists(med_path):                      # cached: the website does not need the dataset
        with open(med_path, encoding="utf-8") as f:
            legit_median = json.load(f)
    else:
        data = pd.read_csv(URL_DATASET_CSV, low_memory=False)
        legit_train = data[(data.split == "train") & (data.label == 0)]["url"].sample(
            min(3000, int(((data.split == "train") & (data.label == 0)).sum())), random_state=SEED)
        lex_legit = pd.DataFrame([lexical_features(u, find_domain) for u in legit_train])
        legit_median = {k: float(v) for k, v in lex_legit.median(numeric_only=True).to_dict().items()}
        with open(med_path, "w", encoding="utf-8") as f:
            json.dump(legit_median, f, indent=2)
    trusted_path = os.path.join(MODEL_DIR, "trusted_domains.txt")
    trusted = set()
    if os.path.exists(trusted_path) and meta.get("reputation", {}).get("enabled"):
        trusted = {l.strip() for l in open(trusted_path, encoding="utf-8") if l.strip()}
    _URL_MODEL.update({
        "model": joblib.load(os.path.join(MODEL_DIR, "model.joblib")),
        "calibrator": joblib.load(cal_path) if os.path.exists(cal_path) else None,
        "meta": meta, "find_domain": find_domain, "legit_median": legit_median, "trusted": trusted,
    })
    return _URL_MODEL


def _parts(model):
    """-> (char pipeline or None, lexical pipeline or None) inside whatever model was chosen."""
    if hasattr(model, "named_estimators_"):
        return model.named_estimators_.get("char"), model.named_estimators_.get("lex")
    steps = dict(model.named_steps)
    tf = steps["cols"].transformers_[0][0]
    return (model, None) if tf == "t" else (None, model)


def _explain(X, m):
    """Top reasons, in plain words, for this one URL (model inference, not proof)."""
    model, meta, med = m["model"], m["meta"], m["legit_median"]
    char, lex = _parts(model)
    factors = []
    if lex is not None:
        logit = lambda q: math.log(min(max(q, 1e-4), 1 - 1e-4) / (1 - min(max(q, 1e-4), 1 - 1e-4)))
        base = logit(float(lex.predict_proba(X)[0, 1]))
        for col in meta["lexical_features"]:
            if col not in med or X[col].iloc[0] == med[col]:
                continue
            X2 = X.copy()
            X2[col] = med[col]                              # "what if this looked like a normal legit URL?"
            delta = base - logit(float(lex.predict_proba(X2)[0, 1]))
            if abs(delta) >= 0.1:
                factors.append({"factor": FEATURE_NAMES.get(col, col), "feature": col,
                                "value": float(X[col].iloc[0]), "typical_legit": float(med[col]),
                                "effect": round(delta, 3), "source": "lexical model (log-odds)"})
    if char is not None:
        tfidf = char.named_steps["cols"].transformers_[0][1]
        coef = char.named_steps["clf"].coef_[0]
        vec = tfidf.transform(X["text"])
        names = tfidf.get_feature_names_out()
        contrib = vec.multiply(coef).tocsr()
        idx, vals = contrib.indices, contrib.data
        kept = []
        for j in np.argsort(-np.abs(vals))[:20]:
            gram = names[idx[j]]
            if any(gram in k or k in gram for k in kept):     # 'ogin' adds nothing next to 'login'
                continue
            if len(kept) >= 3:
                break
            kept.append(gram)
            if abs(vals[j]) >= 0.15:
                factors.append({"factor": f"character pattern '{names[idx[j]]}'", "feature": "char_ngram",
                                "value": names[idx[j]], "effect": round(float(vals[j]), 3),
                                "source": "character model (log-odds)"})
    # each part keeps its own top 3, so one part never hides the other
    lexf = sorted([f for f in factors if f["feature"] != "char_ngram"], key=lambda f: -abs(f["effect"]))[:3]
    charf = sorted([f for f in factors if f["feature"] == "char_ngram"], key=lambda f: -abs(f["effect"]))[:3]
    return lexf + charf


def _evidence(url, feats, find_domain):
    """Facts that are TRUE about the URL itself, independent of the model."""
    ev = []
    checks = [("is_ip", "The host is an IP address, not a domain name."),
              ("has_at", "The URL contains '@' before the host, which can hide the real destination."),
              ("has_punycode", "The host uses punycode (xn--), which can imitate other letters."),
              ("brand_not_owner", "A well-known brand name appears, but the site is not owned by that brand."),
              ("is_hosting_platform", "The site is a sub-site of a shared hosting platform."),
              ("has_port", "The URL uses an explicit port.")]
    for key, text in checks:
        if feats.get(key):
            ev.append({"type": key, "description": text, "observed_in": "url"})
    if feats.get("host_kw_hits"):
        ev.append({"type": "credential_words_in_host",
                   "description": "The host name contains credential words (login, verify, account...).",
                   "observed_in": "url"})
    return ev


def predict_url(url):
    """Score ONE url. Never raises: problems come back as status 'error'."""
    out = {"layer": "url", "status": "ok", "prob_phishing": None, "decision": "unknown",
           "model_version": "url-v2.0", "feature_version": FEATURE_VERSION,
           "top_factors": [], "evidence": [], "warnings": []}
    try:
        m = _load_url_model()
    except Exception as e:
        out.update(status="unavailable", warnings=[f"URL model not available: {type(e).__name__}: {e}"])
        return out
    try:
        facts = url_facts(url)
        if facts is None or ("." not in facts["host"] and not is_ip(facts["host"])):
            out.update(status="error", warnings=["The URL has no valid host name."])
            return out
        feats = lexical_features(url, m["find_domain"])
        if m.get("v2"):
            import url_v2
            r2 = url_v2.predict(feats, normalize_for_text(url))
            prob, dec = r2["prob"], m["meta"]["decision"]
            out["parts"] = {"char_model": round(r2["p_char"], 4), "lexical_model": round(r2["p_lex"], 4)}
        else:
            X = pd.DataFrame([feats])
            X["text"] = normalize_for_text(url)
            raw = float(m["model"].predict_proba(X)[0, 1])
            prob = float(m["calibrator"].predict([raw])[0]) if m["calibrator"] is not None else raw
            dec = m["meta"].get("decision")
        capped = False
        if m.get("v2") and feats.get("is_multi_tenant") and _RANKS.get(reg_of_host(facts["host"], m["find_domain"])) \
                and not feats.get("brand_not_owner") and not feats.get("host_kw_hits") and not feats.get("path_kw_hits") and dec \
                and prob >= dec["phishing_if_p_at_least"]:
            # a page on a platform where anyone can publish (Google Docs/Forms, SharePoint, Dropbox...): the URL alone cannot
            # tell the owner's page from a stranger's, so it must not be called phishing without brand/keyword evidence
            capped = True
        if capped:
            decision = "unknown"
            out["warnings"].append("Multi-tenant platform (anyone can publish here): the URL alone is not enough; "
                                   "page content and other layers decide.")
        elif dec:
            decision = ("phishing" if prob >= dec["phishing_if_p_at_least"]
                        else "legit" if prob < dec["legit_if_p_below"] else "unknown")
        else:
            decision = "phishing" if prob >= 0.5 else "legit"
            out["warnings"].append("Model is not calibrated yet; threshold 0.5 used.")
        out.update(prob_phishing=round(prob, 4), decision=decision,
                   model_version=m["meta"].get("model_version", "url-v1.0"),
                   top_factors=(__import__("url_v2").explain(feats, normalize_for_text(url), m["legit_median"],
                                                              FEATURE_NAMES) if m.get("v2") else _explain(X, m)),
                   evidence=_evidence(url, feats, m["find_domain"]))
        reg = m["find_domain"](facts["host"])[0]
        if m["trusted"] and _is_trusted(facts["host"], reg, feats, m["trusted"]):
            n = m["meta"]["reputation"]["top_n"]
            out["evidence"].append({"type": "domain_reputation", "observed_in": "threat_intel",
                                    "description": f"The registered domain ({reg}) is among the {n:,} most "
                                                   "popular domains (Tranco list) and is not a site where "
                                                   "anyone can publish pages."})
            if decision != "legit":
                out["warnings"].append(f"The model said '{decision}', but domain reputation overrides it.")
            out["decision"] = "legit"
        elif m.get("v2") and _RANKS and decision != "phishing":
            # v3: reputation is a model feature; the explicit "trusted domain" evidence is kept only for the very top of
            # the list, never for multi-tenant hosts, never with hard evidence, never when the model says phishing
            rk = _RANKS.get(reg)
            if rk and rk <= 3000 and not _is_user_content(facts["host"], reg) and not (
                    feats.get("is_ip") or feats.get("has_at") or feats.get("has_punycode")):
                out["evidence"].append({"type": "domain_reputation", "observed_in": "threat_intel",
                                        "description": f"The registered domain ({reg}) is ranked #{rk:,} in the Tranco "
                                                       "popularity list and is not a site where anyone can publish pages."})
                if decision != "legit":
                    out["warnings"].append(f"The model said '{decision}', but the domain is a top-3,000 site.")
                out["decision"] = decision = "legit"
        if decision == "unknown":
            out["warnings"].append("The URL alone is not enough to decide; other layers (page content, "
                                   "VirusTotal) should decide.")
    except Exception as e:
        out.update(status="error", warnings=[f"{type(e).__name__}: {e}"])
    return out


def cmd_predict():
    urls = sys.argv[2:]
    if not urls:
        print('Usage: .\\venv\\Scripts\\python.exe ml\\pipeline.py predict "https://example.com/login"')
        sys.exit(1)
    for u in urls:
        print(json.dumps({"url": u, **predict_url(u)}, indent=2, ensure_ascii=False))


# =================================================================
# CHALLENGE SET  (C: hard cases chosen by hand, evaluation only)
# =================================================================
#
# legit  = real, well-known pages (several of them were mis-flagged by the old
#          website or by the first model)
# phishing patterns = INVENTED hosts that copy known phishing URL tricks. They do
#          not point to real phishing pages; they test URL patterns only.

CHALLENGE = [
    # ---- legit, look "risky" (login words, long paths, hosting platforms, http, ...)
    ("https://accounts.google.com/signin/v2/identifier", 0, "legit_login_page"),
    ("https://login.microsoftonline.com/common/oauth2/v2.0/authorize", 0, "legit_login_page"),
    ("https://www.paypal.com/signin", 0, "legit_login_page"),
    ("https://github.com/login", 0, "legit_login_page"),
    ("https://www.facebook.com/login/", 0, "legit_login_page"),
    ("https://appleid.apple.com/account/manage", 0, "legit_login_page"),
    ("https://online.citi.com/US/login.do", 0, "legit_login_page"),
    ("https://secure.chase.com/web/auth/dashboard", 0, "legit_login_page"),
    ("https://www.amazon.com/ap/signin?openid.return_to=https%3A%2F%2Fwww.amazon.com%2F", 0, "legit_long_query"),
    ("https://www.google.com/search?q=phishing+detection+machine+learning&oq=phishing", 0, "legit_long_query"),
    ("https://www.youtube.com/watch?v=dQw4w9WgXcQ&list=PL1234567890", 0, "legit_long_query"),
    ("https://mail.google.com/mail/u/0/#inbox", 0, "legit_deep_page"),
    ("https://www.bbc.com/news/world-middle-east-12345678", 0, "legit_deep_page"),
    ("https://en.wikipedia.org/wiki/Phishing", 0, "legit_deep_page"),
    ("https://docs.python.org/3/library/urllib.parse.html", 0, "legit_deep_page"),
    ("https://www.bbc.co.uk/news", 0, "legit_deep_page"),
    ("https://github.com/scikit-learn/scikit-learn/blob/main/sklearn/ensemble/update.py", 0, "legit_deep_page"),
    ("https://pmgokul7.github.io/react_clone2/", 0, "legit_hosting_platform"),
    ("https://easybank-landing-page-git-master-agataliberska.vercel.app/", 0, "legit_hosting_platform"),
    ("https://my-portfolio-site.netlify.app/projects", 0, "legit_hosting_platform"),
    ("https://reactflow.dev/learn", 0, "legit_deep_page"),
    ("http://httpbin.org/get", 0, "legit_http"),
    ("https://www.google.com", 0, "legit_homepage"),
    ("https://www.bbc.com", 0, "legit_homepage"),
    ("https://www.wikipedia.org", 0, "legit_homepage"),
    ("https://www.delta.edu.eg", 0, "legit_homepage"),
    ("https://www.cib.eg", 0, "legit_homepage"),
    # ---- phishing PATTERNS on invented hosts
    ("https://google.com@account-check.example-verify.top/login", 1, "pattern_at_sign"),
    ("https://a.b.c.paypal.com.secure-check-center.xyz/signin/verify", 1, "pattern_brand_in_subdomain"),
    ("http://paypal-login-verify-account.online/webscr/cmd=login", 1, "pattern_brand_in_domain"),
    ("http://192.168.10.25/banking/login.php", 1, "pattern_ip_host"),
    ("http://3232235777/secure/update", 1, "pattern_ip_host"),
    ("https://xn--pypal-4ve.com/signin", 1, "pattern_punycode"),
    ("https://microsoft-office365-login.weeblysite.com/", 1, "pattern_hosting_platform"),
    ("https://netflix-billing-update.vercel.app/payment", 1, "pattern_hosting_platform"),
    ("https://secure-appleid-verify.firebaseapp.com/index.html", 1, "pattern_hosting_platform"),
    ("http://update-your-account-now.tk/chase/online/login.html?session=8f2a9c71b0d", 1, "pattern_credential_words"),
    ("https://wallet-metamask-restore.site/connect?wallet=recover", 1, "pattern_crypto"),
    ("https://dhl-parcel-redelivery-fee.top/track/pay", 1, "pattern_delivery_scam"),
    ("https://normal-looking-bakery.com/wp-content/plugins/aa/office365/index.php", 1, "pattern_compromised_site"),
    ("https://some-local-shop.co.uk/images/.well/microsoft/login.php?email=", 1, "pattern_compromised_site"),
]


def _challenge_frame():
    return pd.DataFrame(CHALLENGE, columns=["url", "label", "category"])


# =================================================================
# COMMAND: collect-external  (S2 = external test set from DIFFERENT, NEWER sources)
# =================================================================
#
# phishing : OpenPhish community feed (current snapshot, research use only, the raw
#            file must NOT be shared or pushed) + a sample of Phishing.Database
#            "ACTIVE" links (MIT). Lists are only DOWNLOADED; no phishing page is opened.
# legit    : real deep pages (sitemaps) of Tranco top-ranked domains that do NOT
#            appear anywhere in PhiUSIIL.
# Nothing from here is ever used for training.

EXT_DIR = os.path.join(ML_DIR, "data", "raw", "external")
OPENPHISH_DIR = os.path.join(ML_DIR, "data", "raw", "openphish")
OPENPHISH_URL = "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"
PHISHDB_URL = ("https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/"
               "phishing-links-ACTIVE/phishing-links-ACTIVE1.txt")
TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"
EXT_LEGIT_URLS = os.path.join(EXT_DIR, "tranco_legit_urls.jsonl")
EXT_LEGIT_PROGRESS = os.path.join(EXT_DIR, "tranco_progress.jsonl")
EXTERNAL_CSV = os.path.join(PROCESSED_DIR, "external_test_s2.csv")
EXT_TRANCO_DOMAINS = 1500      # Tranco domains whose sitemaps are read
EXT_TRANCO_TOP = 100000        # sampled from the top 100k
EXT_PHISHDB_SAMPLE = 3000
EXT_CAP_PER_DOMAIN = 5


def _download(url, path, binary=False):
    req = urllib.request.Request(url, headers={"User-Agent": LEGIT_USER_AGENT})
    with urllib.request.urlopen(req, timeout=120) as resp:
        data = resp.read()
    with open(path, "wb") as f:
        f.write(data)
    return len(data)


def cmd_collect_external():
    os.makedirs(EXT_DIR, exist_ok=True)
    os.makedirs(OPENPHISH_DIR, exist_ok=True)
    find_domain, _ = make_domain_finder()
    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    # keep the OpenPhish raw files out of GitHub (their terms forbid sharing)
    gi = os.path.join(ML_DIR, ".gitignore")
    lines = open(gi, encoding="utf-8").read().splitlines() if os.path.exists(gi) else []
    if "data/raw/openphish/" not in lines:
        with open(gi, "a", encoding="utf-8") as f:
            f.write("data/raw/openphish/\n")
        print("Added data/raw/openphish/ to ml/.gitignore (OpenPhish data must not be shared).")

    print("[1/3] downloading phishing lists (lists only; no phishing page is opened)")
    op_path = os.path.join(OPENPHISH_DIR, f"openphish_feed_{day}.txt")
    if not os.path.exists(op_path):
        try:
            print(f"   OpenPhish feed: {_download(OPENPHISH_URL, op_path)} bytes")
        except Exception as e:
            print("   OpenPhish download failed:", e)
    pdb_path = os.path.join(EXT_DIR, "phishing_database_active1.txt")
    if not os.path.exists(pdb_path):
        try:
            print(f"   Phishing.Database: {_download(PHISHDB_URL, pdb_path)} bytes")
        except Exception as e:
            print("   Phishing.Database download failed:", e)

    print("[2/3] Tranco list")
    tranco_zip = os.path.join(EXT_DIR, "tranco_top-1m.csv.zip")
    if not os.path.exists(tranco_zip):
        try:
            print(f"   Tranco: {_download(TRANCO_URL, tranco_zip)} bytes")
        except Exception as e:
            print("   Tranco download failed:", e, "\n   Manual fix: download", TRANCO_URL, "to", tranco_zip)
            sys.exit(1)
    with zipfile.ZipFile(tranco_zip) as z:
        name = [n for n in z.namelist() if n.endswith(".csv")][0]
        tranco = pd.read_csv(z.open(name), header=None, names=["rank", "domain"])
    base = pd.read_csv(BASE_CSV, usecols=["reg_domain"], low_memory=False)
    known = set(base["reg_domain"])
    top = tranco[tranco["rank"] <= EXT_TRANCO_TOP].copy()
    top["reg"] = top["domain"].map(lambda d: find_domain(str(d).lower())[0])
    top = top[(top["reg"] == top["domain"].str.lower()) & ~top["reg"].isin(known)]
    picked = top.sample(min(EXT_TRANCO_DOMAINS, len(top)), random_state=SEED)["reg"].tolist()
    meta_path = os.path.join(EXT_DIR, "meta.json")
    if not os.path.exists(meta_path):
        with open(meta_path, "w", encoding="utf-8") as f:
            json.dump({"started_utc": now_utc(), "tranco_file": os.path.basename(tranco_zip),
                       "tranco_rows": int(len(tranco)), "tranco_top": EXT_TRANCO_TOP,
                       "domains_sampled": len(picked), "seed": SEED,
                       "note": "Tranco ID of this download: see tranco-list.eu (the list changes daily)"},
                      f, indent=2)

    print(f"[3/3] legit pages from sitemaps of {len(picked)} Tranco domains not seen in PhiUSIIL")
    done = {p["domain"] for p in _read_jsonl(EXT_LEGIT_PROGRESS) if p.get("status") != "error"}
    todo = [d for d in picked if d not in done]
    print(f"   already done: {len(picked) - len(todo)} | to do now: {len(todo)}")
    if todo:
        _run_sitemap_collection(todo, EXT_LEGIT_URLS, EXT_LEGIT_PROGRESS, find_domain)
    build_external_set(find_domain, verbose=True)


def build_external_set(find_domain, verbose=False):
    rng_seed = SEED
    known = set(pd.read_csv(URL_DATASET_CSV, usecols=["reg_domain"])["reg_domain"]) \
        if os.path.exists(URL_DATASET_CSV) else set()
    rows = []
    for path in sorted(os.listdir(OPENPHISH_DIR)) if os.path.isdir(OPENPHISH_DIR) else []:
        if path.startswith("openphish_feed_"):
            day = path[len("openphish_feed_"):-4]
            for line in open(os.path.join(OPENPHISH_DIR, path), encoding="utf-8", errors="replace"):
                if line.strip().startswith("http"):
                    rows.append({"url": line.strip(), "label": 1, "source": "openphish", "date": day})
    pdb_path = os.path.join(EXT_DIR, "phishing_database_active1.txt")
    if os.path.exists(pdb_path):
        pdb = [l.strip() for l in open(pdb_path, encoding="utf-8", errors="replace") if l.strip().startswith("http")]
        rng = np.random.default_rng(rng_seed)
        for u in rng.choice(pdb, size=min(EXT_PHISHDB_SAMPLE * 3, len(pdb)), replace=False):
            rows.append({"url": str(u), "label": 1, "source": "phishing_database", "date": ""})
    for r in _read_jsonl(EXT_LEGIT_URLS):
        rows.append({"url": r["url"], "label": 0, "source": "tranco_sitemap", "date": r.get("collected_utc", "")[:10]})
    df = pd.DataFrame(rows, columns=["url", "label", "source", "date"])
    if df.empty:
        print("No external data yet.")
        return df
    facts = df["url"].map(url_facts)
    df = df[facts.notna()].copy()
    df["reg_domain"] = [find_domain(f["host"])[0] for f in facts.dropna()]
    df["key"] = df["url"].map(normalize_for_text).str.rstrip("/")
    df = df.drop_duplicates("key")
    before = len(df)
    df = df[~df["reg_domain"].isin(known)]                 # never a domain seen in training/testing
    removed = before - len(df)
    df = df.sample(frac=1.0, random_state=rng_seed)
    df = df.groupby("reg_domain", group_keys=False).head(EXT_CAP_PER_DOMAIN)
    pdbm = df["source"] == "phishing_database"
    keep_pdb = df[pdbm].head(EXT_PHISHDB_SAMPLE)
    df = pd.concat([df[~pdbm], keep_pdb]).drop(columns="key").reset_index(drop=True)
    os.makedirs(PROCESSED_DIR, exist_ok=True)
    df.to_csv(EXTERNAL_CSV, index=False, encoding="utf-8")
    if verbose:
        print("\nExternal test set S2 (saved: data/processed/external_test_s2.csv)")
        print(f"   removed {removed} URLs whose domain is already in url_dataset_v1")
        for src, n in df["source"].value_counts().items():
            print(f"   {src:18}: {n}")
    return df


# =================================================================
# COMMAND: external-test  (S2 + challenge set C, measured ONCE, nothing is tuned here)
# =================================================================

def _score_frame(frame, m):
    X = pd.DataFrame([lexical_features(u, m["find_domain"]) for u in frame["url"]])
    X["text"] = frame["url"].map(normalize_for_text).values
    raw = m["model"].predict_proba(X)[:, 1]
    return m["calibrator"].predict(raw) if m["calibrator"] is not None else raw


def _report_block(rep, name, y, prob, dec_t, rule):
    from sklearn.metrics import average_precision_score, roc_auc_score
    res = {"n": int(len(y)), "phishing": int(y.sum()), "legit": int((y == 0).sum())}
    if len(set(y)) > 1:
        res["roc_auc"] = float(roc_auc_score(y, prob))
        res["pr_auc"] = float(average_precision_score(y, prob))
        res["old_rules_roc_auc"] = float(roc_auc_score(y, rule))
    m05 = metrics(y, (prob >= 0.5).astype(int))
    hi, lo = dec_t["phishing_if_p_at_least"], dec_t["legit_if_p_below"]
    dec = np.where(prob >= hi, "phishing", np.where(prob < lo, "legit", "unknown"))
    res.update({"at_0.5": {k: round(v, 4) if isinstance(v, float) else v for k, v in m05.items()}})
    rep(f"\n    {name}: {res['n']} URLs ({res['phishing']} phishing, {res['legit']} legit)")
    if "roc_auc" in res:
        rep(f"      ROC-AUC {res['roc_auc']:.4f} | PR-AUC {res['pr_auc']:.4f} | old rules ROC-AUC {res['old_rules_roc_auc']:.4f}")
    rep(f"      at p >= 0.5 : precision {m05['precision']:.4f} | recall {m05['recall']:.4f} | FPR {m05['fpr']:.4f}")
    three = {}
    for lab, lname in ((1, "phishing"), (0, "legit")):
        msk = y == lab
        if msk.any():
            three[lname] = {d: round(float((dec[msk] == d).mean()), 4) for d in ("phishing", "unknown", "legit")}
            t = three[lname]
            rep(f"      true {lname:8} -> decided phishing {t['phishing']:.1%} | unknown {t['unknown']:.1%} | legit {t['legit']:.1%}")
    res["three_way"] = three
    return res


def cmd_external_test():
    sys.path.insert(0, os.path.dirname(ML_DIR))
    from feature_extraction import extract_features
    m = _load_url_model()
    if "decision" not in m["meta"]:
        print("Run evaluate first:  .\\venv\\Scripts\\python.exe ml\\pipeline.py evaluate")
        sys.exit(1)
    dec_t = m["meta"]["decision"]
    rep = Report()
    rep("=" * 70)
    rep(f"STEP 7 - external test (S2) + challenge set (C)   run at (UTC): {now_utc()}")
    rep(f"model: {m['meta']['model']} | calibrated | phishing if p >= {dec_t['phishing_if_p_at_least']:.3f}, "
        f"legit if p < {dec_t['legit_if_p_below']:.3f}")
    rep("=" * 70)
    results = {}

    s2 = pd.read_csv(EXTERNAL_CSV) if os.path.exists(EXTERNAL_CSV) else pd.DataFrame()
    if s2.empty:
        rep("\n[A] S2 not found. Run first:  .\\venv\\Scripts\\python.exe ml\\pipeline.py collect-external")
    else:
        rep("\n[A] EXTERNAL TEST S2 - newer sources, domains never seen in training or testing")
        p = _score_frame(s2, m)
        rule = np.array([extract_features(u)["risk_score"] / 100 for u in s2["url"]])
        y = s2["label"].values
        results["s2_all"] = _report_block(rep, "S2 all", y, p, dec_t, rule)
        legit = s2["label"] == 0
        for src in [s for s in s2["source"].unique() if s != "tranco_sitemap"]:
            msk = ((s2["source"] == src) | legit).values
            results[f"s2_{src}"] = _report_block(rep, f"S2 {src} + Tranco legit", y[msk], p[msk], dec_t, rule[msk])
        s2 = s2.assign(prob=np.round(p, 4))
        errs = pd.concat([s2[(s2.label == 0) & (s2.prob >= 0.5)].sort_values("prob", ascending=False).head(10),
                          s2[(s2.label == 1) & (s2.prob < 0.5)].sort_values("prob").head(10)])
        rep("\n    worst errors (phishing defanged):")
        for _, r in errs.iterrows():
            u = r.url if r.label == 0 else defang(r.url)
            rep(f"      {r.prob:.2f}  [{r.source}]  {u[:110]}")

    rep("\n[B] CHALLENGE SET C - hand-picked hard cases (phishing ones are invented PATTERNS on fake hosts)")
    c = _challenge_frame()
    pc = _score_frame(c, m)
    hi, lo = dec_t["phishing_if_p_at_least"], dec_t["legit_if_p_below"]
    c = c.assign(prob=np.round(pc, 3),
                 decision=np.where(pc >= hi, "phishing", np.where(pc < lo, "legit", "unknown")),
                 old_rules=[extract_features(u)["classification"] for u in c["url"]])
    c["correct"] = np.where(c.decision == "unknown", "unknown",
                            np.where((c.decision == "phishing") == (c.label == 1), "yes", "NO"))
    for _, r in c.iterrows():
        u = r.url if r.label == 0 else defang(r.url)
        rep(f"    {r.correct:7} p={r.prob:.3f} {r.decision:8} | old: {r.old_rules:20} | {r.category:26} {u[:70]}")
    summ = c.groupby("label")["correct"].value_counts().unstack(fill_value=0)
    rep("\n    summary (rows: 0 = legit, 1 = phishing pattern):")
    for line in summ.to_string().splitlines():
        rep("    " + line)
    results["challenge"] = {str(k): v for k, v in c.groupby("label")["correct"].value_counts().unstack(fill_value=0)
                            .to_dict(orient="index").items()}
    c.to_csv(os.path.join(REPORT_DIR, "step7_challenge_results.csv"), index=False, encoding="utf-8-sig")

    rep("\n[C] EXAMPLE OUTPUT of predict_url() (the format the website will receive)")
    ex = predict_url("https://a.b.c.paypal.com.secure-check-center.xyz/signin/verify")
    for line in json.dumps(ex, indent=2).splitlines():
        rep("    " + line)

    rep(f"\nSaved: {rep.save('step7_external_test.txt')}")
    save_json("step7_external_test.json", results)


# =================================================================
# DOMAIN REPUTATION  (threat-intelligence rule applied AFTER the model)
# =================================================================
#
# Why: the challenge set showed the model flags real login pages of big brands
# (accounts.google.com, github.com/login): it never saw such legit pages.
# A popular registered domain (Tranco top-N) is strong outside knowledge that the
# OWNER is legitimate. It is NOT a model feature (that would leak: many training
# legit domains are popular), it is a rule outside the model, and it never applies to:
#   * hosts where anyone can publish (sites.google.com, docs.google.com, graph.org...)
#   * URLs with hard evidence of trickery (IP host, '@' before host, punycode)
# N is chosen on TRAIN only; the effect is then measured on TEST, S2 and C.

USER_CONTENT_HOSTS = {
    "sites.google.com", "docs.google.com", "forms.gle", "drive.google.com", "script.google.com",
    "storage.googleapis.com", "firebasestorage.googleapis.com", "googleusercontent.com",
    "onedrive.live.com", "1drv.ms", "sharepoint.com", "forms.office.com", "sway.office.com",
    "dropbox.com", "dropboxusercontent.com", "notion.site", "graph.org", "telegra.ph", "quip.com",
    "raw.githubusercontent.com", "gist.github.com", "bit.ly", "tinyurl.com", "t.co", "rb.gy",
    "cutt.ly", "is.gd", "linktr.ee", "wixsite.com", "weebly.com", "weeblysite.com", "blogspot.com",
    "wordpress.com", "000webhostapp.com", "ipfs.io", "web.app", "firebaseapp.com", "pages.dev",
    "workers.dev", "vercel.app", "netlify.app", "github.io", "herokuapp.com", "glitch.me", "repl.co",
    "square.site", "godaddysites.com", "webflow.io", "mailchi.mp", "typeform.com", "jotform.com",
    "surveymonkey.com", "r2.dev", "s3.amazonaws.com", "amazonaws.com", "azurewebsites.net",
    "blob.core.windows.net", "appspot.com", "canva.site", "my.canva.site", "webwave.dev", "xsph.ru",
    "duckdns.org", "ngrok.io", "ngrok-free.app", "translate.goog", "pantheonsite.io",
    "codesandbox.io", "glitch.com", "replit.app", "framer.website", "carrd.co", "strikingly.com",
    # added 2026-11-27: publishing / sharing / proxy services (tumblr, canva, wa.me and the yandex
    # image proxy appeared in the step-8 TEST leaks; the rest are the same kind of service)
    "tumblr.com", "canva.com", "wa.me", "t.me", "telegram.me", "resize.yandex.net", "disk.yandex.ru",
    "forms.yandex.ru", "medium.com", "substack.com", "zohopublic.com", "airtable.com", "trello.com",
    "padlet.com", "box.com", "wetransfer.com", "mediafire.com", "4shared.com", "scribd.com", "issuu.com",
    "flipsnack.com", "yolasite.com", "jimdosite.com", "site123.me", "mystrikingly.com", "myshopify.com",
    "gitlab.io", "bitbucket.io", "codepen.io", "jsfiddle.net", "web.core.windows.net", "page.link",
    "l.facebook.com", "lnkd.in", "ow.ly", "buff.ly", "shorturl.at", "s.id",
}
REPUTATION_CANDIDATES = [1000, 5000, 10000, 50000]
REPUTATION_MAX_LEAK = 0.005    # at most 0.5% of phishing (train) may be let through by the rule


_UGC_EXTRA = set()      # multi-tenant hosts learnt from the training phishing (ml/models/url/v3/ugc_hosts.txt)
_RANKS = {}             # registered domain -> Tranco rank (ml/models/url/v3/tranco_rank.txt, top 100k)


def set_reputation(ranks=None, ugc_extra=None):
    _RANKS.clear()
    _RANKS.update(ranks or {})
    _UGC_EXTRA.clear()
    _UGC_EXTRA.update(ugc_extra or ())


def load_reputation(model_dir):
    """Load the v3 reputation tables if present (rank list + multi-tenant hosts). Safe to call many times."""
    rp, up = os.path.join(model_dir, "tranco_rank.txt"), os.path.join(model_dir, "ugc_hosts.txt")
    if not os.path.exists(rp):
        return False
    ranks = {}
    with open(rp, encoding="utf-8") as f:
        for i, line in enumerate(f, 1):
            d = line.strip()
            if d:
                ranks.setdefault(d, i)
    ugc = set()
    if os.path.exists(up):
        ugc = {l.strip() for l in open(up, encoding="utf-8") if l.strip()}
    set_reputation(ranks, ugc)
    return True


def _is_user_content(host, reg):
    if any(host == h or host.endswith("." + h) or reg == h for h in USER_CONTENT_HOSTS):
        return True
    return bool(_UGC_EXTRA) and any(host == h or host.endswith("." + h) for h in _UGC_EXTRA)


def reputation_features(host, reg):
    """(log10 Tranco rank, 6.0 when unknown / multi-tenant) and the multi-tenant flag. Needs no internet."""
    ugc = _is_user_content(host, reg)
    r = _RANKS.get(reg)
    return (math.log10(r) if r and not ugc else 6.0), int(ugc)


def reg_of_host(host, find_domain):
    return find_domain(host)[0]


def _is_trusted(host, reg, feats, trusted):
    if reg not in trusted or _is_user_content(host, reg):
        return False
    return not (feats.get("is_ip") or feats.get("has_at") or feats.get("has_punycode"))


def _tranco_ranked_domains(find_domain):
    path = os.path.join(EXT_DIR, "tranco_top-1m.csv.zip")
    if not os.path.exists(path):
        print("Tranco list not found. Run first:  .\\venv\\Scripts\\python.exe ml\\pipeline.py collect-external")
        sys.exit(1)
    with zipfile.ZipFile(path) as z:
        name = [n for n in z.namelist() if n.endswith(".csv")][0]
        tr = pd.read_csv(z.open(name), header=None, names=["rank", "domain"], nrows=max(REPUTATION_CANDIDATES))
    tr["reg"] = tr["domain"].map(lambda d: find_domain(str(d).lower())[0])
    return tr


def cmd_reputation():
    m = _load_url_model()
    meta, find_domain = m["meta"], m["find_domain"]
    if "decision" not in meta:
        print("Run evaluate first:  .\\venv\\Scripts\\python.exe ml\\pipeline.py evaluate")
        sys.exit(1)
    hi, lo = meta["decision"]["phishing_if_p_at_least"], meta["decision"]["legit_if_p_below"]
    tranco = _tranco_ranked_domains(find_domain)
    rep = Report()
    rep("=" * 70)
    rep(f"STEP 8 - domain reputation rule (Tranco top-N)   run at (UTC): {now_utc()}")
    rep("=" * 70)

    def frame_with_probs(df, prob):
        f = df[["url", "label"]].copy().reset_index(drop=True)
        facts = [url_facts(u) or {"host": ""} for u in f["url"]]
        f["host"] = [x["host"] for x in facts]
        f["reg"] = [find_domain(h)[0] if h else "" for h in f["host"]]
        feats = [lexical_features(u, find_domain) for u in f["url"]]
        f["hard"] = [bool(x["is_ip"] or x["has_at"] or x["has_punycode"]) for x in feats]
        f["user_content"] = [_is_user_content(h, g) for h, g in zip(f["host"], f["reg"])]
        f["prob"] = prob
        f["dec"] = np.where(prob >= hi, "phishing", np.where(prob < lo, "legit", "unknown"))
        return f

    def effect(f, trusted):
        hit = f["reg"].isin(trusted) & ~f["user_content"] & ~f["hard"]
        after = np.where(hit, "legit", f["dec"])
        ph, lg = f["label"] == 1, f["label"] == 0
        return {"phish_leaked_before": float((f["dec"][ph] == "legit").mean()) if ph.any() else 0.0,
                "phish_leaked_after": float((after[ph.values] == "legit").mean()) if ph.any() else 0.0,
                "legit_flagged_before": float((f["dec"][lg] == "phishing").mean()) if lg.any() else 0.0,
                "legit_flagged_after": float((after[lg.values] == "phishing").mean()) if lg.any() else 0.0,
                "legit_unknown_before": float((f["dec"][lg] == "unknown").mean()) if lg.any() else 0.0,
                "legit_unknown_after": float((after[lg.values] == "unknown").mean()) if lg.any() else 0.0,
                "phish_hit": int((hit & ph).sum()), "legit_hit": int((hit & lg).sum())}

    data = pd.read_csv(URL_DATASET_CSV, low_memory=False)
    oof = pd.read_csv(os.path.join(MODEL_DIR, "oof_train_probs.csv"))
    trn = data[data.split == "train"].merge(oof[["sample_id", f"oof_{meta['model']}"]], on="sample_id")
    cal = m["calibrator"]
    p_trn = cal.predict(trn[f"oof_{meta['model']}"].values) if cal is not None else trn[f"oof_{meta['model']}"].values
    print("scoring train / test / S2 / C ...")
    F_trn = frame_with_probs(trn, p_trn)
    tst = data[data.split == "test"].reset_index(drop=True)
    F_tst = frame_with_probs(tst, _score_frame(tst, m))
    s2 = pd.read_csv(EXTERNAL_CSV) if os.path.exists(EXTERNAL_CSV) else pd.DataFrame(columns=["url", "label"])
    s2_ph = s2[s2.label == 1].reset_index(drop=True)            # S2 legit come FROM Tranco: not a fair check
    F_s2 = frame_with_probs(s2_ph, _score_frame(s2_ph, m)) if len(s2_ph) else None
    c = _challenge_frame()
    F_c = frame_with_probs(c, _score_frame(c, m))

    rep("NOTE: PhiUSIIL's legit sites may themselves come from popularity lists, so the gain on TEST legit")
    rep("      can be optimistic. The challenge set (real login pages) is the fairer check of the benefit;")
    rep("      'phishing let through' on TEST and S2 is the cost that matters.")
    rep("\n[A] CHOOSING N on TRAIN (out-of-fold probabilities): largest N that lets through at most "
        f"{REPUTATION_MAX_LEAK:.1%} more phishing")
    rep("      N     | phishing let through (before -> after) | legit flagged (before -> after) | legit unknown (before -> after)")
    chosen, table = None, {}
    for n in REPUTATION_CANDIDATES:
        trusted = set(tranco.loc[tranco["rank"] <= n, "reg"])
        e = effect(F_trn, trusted)
        table[n] = e
        rep(f"    {n:6}  |        {e['phish_leaked_before']:.2%} -> {e['phish_leaked_after']:.2%}           |"
            f"      {e['legit_flagged_before']:.2%} -> {e['legit_flagged_after']:.2%}       |"
            f"      {e['legit_unknown_before']:.2%} -> {e['legit_unknown_after']:.2%}")
        if e["phish_leaked_after"] - e["phish_leaked_before"] <= REPUTATION_MAX_LEAK:
            chosen = n
    if chosen is None:
        rep("\n    No N is safe enough. Reputation stays OFF.")
        meta["reputation"] = {"enabled": False, "reason": "every N leaked too much phishing on train"}
    else:
        rep(f"\n    chosen N = {chosen:,}")
        trusted = set(tranco.loc[tranco["rank"] <= chosen, "reg"])
        with open(os.path.join(MODEL_DIR, "trusted_domains.txt"), "w", encoding="utf-8") as f:
            f.write("\n".join(sorted(trusted)))
        res = {"train": table[chosen], "test": effect(F_tst, trusted), "challenge": effect(F_c, trusted)}
        if F_s2 is not None:
            res["s2_phishing"] = effect(F_s2, trusted)
        rep("\n[B] EFFECT of the chosen rule, measured on data NOT used to choose it")
        for name, e in res.items():
            if name == "train":
                continue
            rep(f"    {name:12}: phishing let through {e['phish_leaked_before']:.2%} -> {e['phish_leaked_after']:.2%}"
                f" ({e['phish_hit']} phishing URLs on trusted domains)")
            if name != "s2_phishing":
                rep(f"    {'':12}  legit flagged {e['legit_flagged_before']:.2%} -> {e['legit_flagged_after']:.2%} | "
                    f"legit unknown {e['legit_unknown_before']:.2%} -> {e['legit_unknown_after']:.2%}")
        hit_ph = F_tst[(F_tst.label == 1) & F_tst.reg.isin(trusted) & ~F_tst.user_content & ~F_tst.hard]
        if len(hit_ph):
            rep("\n    phishing in TEST that the rule would let through (defanged):")
            for u in hit_ph["url"].head(10):
                rep("      " + defang(u)[:110])
        cc = F_c.assign(after=np.where(F_c.reg.isin(trusted) & ~F_c.user_content & ~F_c.hard, "legit", F_c.dec))
        rep("\n    challenge set, legit cases: decision before -> after")
        for _, rr in cc[cc.label == 0].iterrows():
            rep(f"      {rr.dec:8} -> {rr.after:8}  {rr.url[:80]}")
        rep("    challenge set, phishing patterns let through after the rule: "
            f"{int(((cc.label == 1) & (cc.after == 'legit')).sum())} of {int((cc.label == 1).sum())}")
        meta["reputation"] = {"enabled": True, "source": "Tranco top-1M (file in data/raw/external)",
                              "top_n": chosen, "chosen_on": "train OOF", "max_extra_leak": REPUTATION_MAX_LEAK,
                              "effects": {k: {kk: round(vv, 4) if isinstance(vv, float) else vv
                                              for kk, vv in v.items()} for k, v in res.items()}}
    with open(os.path.join(MODEL_DIR, "metadata.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)
    rep(f"\nSaved: {rep.save('step8_reputation.txt')}")


# =================================================================
# ENTRY POINT
# =================================================================

COMMANDS = {"build": cmd_build, "inspect": cmd_inspect,
            "collect-legit": cmd_collect_legit, "legit-summary": legit_summary,
            "train": cmd_train, "evaluate": cmd_evaluate, "predict": cmd_predict,
            "collect-external": cmd_collect_external, "external-test": cmd_external_test,
            "reputation": cmd_reputation}

if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else "build"
    if command not in COMMANDS:
        print("Unknown command:", command, "| use one of:", ", ".join(COMMANDS))
        sys.exit(1)
    COMMANDS[command]()
