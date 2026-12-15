"""Threat-intelligence feeds (free, no keys). Lists are only downloaded; no listed page is ever opened.

OpenPhish community feed : research use only, never shared (stored in the git-ignored instance DB)
Phishing.Database (MIT)  : links added today
URLhaus (abuse.ch, CC0)  : URLs currently distributing malware
Local archive            : ml/data/raw/openphish/*.txt already on disk
"""

import glob
import os
import sys
from urllib.parse import urlparse

import requests

from .. import config, db

sys.path.insert(0, config.ROOT)

FEEDS = {
    "openphish": "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt",
    "phishing_database": "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/"
                         "phishing-links-NEW-today.txt",
    # abuse.ch URLhaus is intentionally not listed: its public text download now answers HTTP 410 (retired);
    # the new API needs an account key, so it stays out until the team decides to add one.
}
UA = {"User-Agent": "HyperPhishingDetection/2.0 (academic project)"}


def _finder():
    from ml.pipeline import make_domain_finder
    return make_domain_finder()[0]


def _shared_domains():
    """Popular domains and publishing platforms: a phishing page hosted there must not
    turn the whole domain (e.g. google.com via sites.google.com) into an IOC."""
    from ml.pipeline import USER_CONTENT_HOSTS
    path = os.path.join(config.ROOT, "ml", "models", "url", "v1", "trusted_domains.txt")
    top = {l.strip() for l in open(path, encoding="utf-8")} if os.path.exists(path) else set()
    return top | set(USER_CONTENT_HOSTS)


def _rows(urls, find_domain, tag):
    rows, shared = [], _shared_domains()
    for u in urls:
        u = u.strip()
        if not u.lower().startswith(("http://", "https://")):
            continue
        host = (urlparse(u).hostname or "").lower()
        rows.append(("url", u, tag))
        reg = find_domain(host)[0] if host else ""
        if reg and reg not in shared and not any(host.endswith("." + s) or host == s for s in shared):
            rows.append(("domain", reg, tag))
    return rows


def refresh(source):
    run = db.execute("INSERT INTO feed_runs(source,started_at,status) VALUES(?,?,?)", (source, db.now(), "running"))
    try:
        r = requests.get(FEEDS[source], headers=UA, timeout=60)
        r.raise_for_status()
        urls = [l for l in r.text.splitlines() if l.strip() and not l.startswith("#")]
        added = db.upsert_iocs(_rows(urls, _finder(), source), source)
        db.execute("UPDATE feed_runs SET finished_at=?,status=?,total=?,added=? WHERE id=?",
                   (db.now(), "ok", len(urls), added, run))
        return {"source": source, "status": "ok", "total": len(urls), "added": added}
    except Exception as e:
        db.execute("UPDATE feed_runs SET finished_at=?,status=?,error=? WHERE id=?",
                   (db.now(), "error", f"{type(e).__name__}: {e}"[:300], run))
        return {"source": source, "status": "error", "error": f"{type(e).__name__}"}


def import_local():
    """Load OpenPhish snapshots that the ML pipeline already downloaded."""
    files = glob.glob(os.path.join(config.ROOT, "ml", "data", "raw", "openphish", "openphish_feed_*.txt"))
    total = 0
    find = _finder()
    for path in files:
        urls = open(path, encoding="utf-8", errors="replace").read().splitlines()
        total += db.upsert_iocs(_rows(urls, find, "openphish"), "openphish")
    return {"files": len(files), "added": total}


def lookup(url, host, reg_domain):
    hits = db.query("SELECT type,value,source,first_seen,last_seen FROM iocs WHERE (type='url' AND value=?) "
                    "OR (type='domain' AND value=?) LIMIT 20", (url, reg_domain))
    # a domain hit on a big shared platform is not evidence against every site on it
    return {"layer": "intel", "status": "ok", "hits": hits}


def stats():
    by_source = db.query("SELECT source, type, COUNT(*) n FROM iocs GROUP BY source, type")
    runs = db.query("SELECT * FROM feed_runs ORDER BY id DESC LIMIT 10")
    return {"by_source": by_source, "runs": runs}
