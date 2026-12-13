"""Layer: infrastructure intelligence (free sources, no API keys).

DNS      system resolver (A/AAAA) + DNS-over-HTTPS (Cloudflare) for NS / MX / TXT
RDAP     domain registration date, registrar (rdap.org bootstrap)
IP RDAP  network owner and country of the IP
TLS      certificate issuer, validity, age (ssl + cryptography)
Every lookup has a short timeout; a failed lookup is reported, never guessed.
"""

import re
import ipaddress
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import requests

TIMEOUT = 6
UA = {"User-Agent": "HyperPhishingDetection/2.0 (academic project)", "Accept": "application/json"}


def _doh(name, rtype):
    r = requests.get("https://cloudflare-dns.com/dns-query", params={"name": name, "type": rtype},
                     headers={"accept": "application/dns-json"}, timeout=TIMEOUT)
    r.raise_for_status()
    return [a.get("data", "").strip('"').rstrip(".") for a in r.json().get("Answer", []) if a.get("data")]


def dns_lookup(host, reg_domain):
    out = {"a": [], "ns": [], "mx": [], "spf": None, "errors": []}
    try:
        infos = socket.getaddrinfo(host, None)
        out["a"] = sorted({i[4][0] for i in infos})
    except socket.gaierror as e:
        out["errors"].append(f"resolve: {e}")
    for rtype, key in (("NS", "ns"), ("MX", "mx")):
        try:
            out[key] = _doh(reg_domain, rtype)
        except Exception as e:
            out["errors"].append(f"{rtype}: {type(e).__name__}")
    try:
        txt = _doh(reg_domain, "TXT")
        out["spf"] = next((t for t in txt if t.lower().startswith("v=spf1")), None)
    except Exception as e:
        out["errors"].append(f"TXT: {type(e).__name__}")
    return out


def _parse_date(s):
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None


def rdap_domain(reg_domain):
    r = requests.get(f"https://rdap.org/domain/{reg_domain}", headers=UA, timeout=TIMEOUT)
    if r.status_code == 404:
        return {"status": "not_found"}
    r.raise_for_status()
    j = r.json()
    ev = {e.get("eventAction"): _parse_date(e.get("eventDate")) for e in j.get("events", [])}
    created = ev.get("registration")
    registrar = None
    for ent in j.get("entities", []):
        if "registrar" in ent.get("roles", []):
            for item in (ent.get("vcardArray") or [None, []])[1]:
                if item and item[0] == "fn":
                    registrar = item[3]
    now = datetime.now(timezone.utc)
    return {
        "status": "ok",
        "created": created.isoformat() if created else None,
        "age_days": (now - created).days if created else None,
        "expires": ev.get("expiration").isoformat() if ev.get("expiration") else None,
        "registrar": registrar,
        "statuses": j.get("status", []),
    }


def rdap_ip(ip):
    r = requests.get(f"https://rdap.org/ip/{ip}", headers=UA, timeout=TIMEOUT)
    r.raise_for_status()
    j = r.json()
    return {"status": "ok", "network": j.get("name"), "country": j.get("country"),
            "range": f"{j.get('startAddress')} - {j.get('endAddress')}"}


def tls_certificate(host, port=443):
    from cryptography import x509
    from cryptography.x509.oid import NameOID, ExtensionOID

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE                       # read the certificate even if it is invalid
    with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as s:
            der = s.getpeercert(binary_form=True)
    cert = x509.load_der_x509_certificate(der)

    def name_attr(name, oid):
        vals = name.get_attributes_for_oid(oid)
        return vals[0].value if vals else None

    try:
        san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value.get_values_for_type(
            x509.DNSName)
    except Exception:
        san = []
    nb = cert.not_valid_before_utc
    na = cert.not_valid_after_utc
    now = datetime.now(timezone.utc)
    # does the certificate actually cover this host?
    covers = any(host == d or (d.startswith("*.") and host.endswith(d[1:]) and host.count(".") == d.count("."))
                 for d in san)
    return {
        "status": "ok",
        "issuer": name_attr(cert.issuer, NameOID.ORGANIZATION_NAME) or name_attr(cert.issuer, NameOID.COMMON_NAME),
        "subject": name_attr(cert.subject, NameOID.COMMON_NAME),
        "org": name_attr(cert.subject, NameOID.ORGANIZATION_NAME),        # set on OV/EV certificates (the CA verified the organisation); empty on DV
        "not_before": nb.isoformat(), "not_after": na.isoformat(),
        "age_days": (now - nb).days, "validity_days": (na - nb).days,
        "expired": now > na, "san_count": len(san), "covers_host": covers,
        "san_sample": san[:8],
    }


def _safe(fn, *args):
    try:
        return fn(*args)
    except Exception as e:
        return {"status": "error", "error": f"{type(e).__name__}: {str(e)[:120]}"}


def analyze(host, reg_domain, scheme="https"):
    """Run all lookups in parallel (about 6 s at most)."""
    result = {"layer": "infra", "status": "ok"}
    with ThreadPoolExecutor(max_workers=4) as pool:
        f_dns = pool.submit(_safe, dns_lookup, host, reg_domain)
        f_rdap = pool.submit(_safe, rdap_domain, reg_domain)
        f_tls = pool.submit(_safe, tls_certificate, host) if scheme == "https" else None
        result["dns"] = f_dns.result()
        result["whois"] = f_rdap.result()
        result["tls"] = f_tls.result() if f_tls else {"status": "skipped", "error": "plain http"}
    ips = result["dns"].get("a", []) if isinstance(result["dns"], dict) else []
    public = [ip for ip in ips if not _private(ip)]
    result["ip"] = public[0] if public else (ips[0] if ips else None)
    result["ip_owner"] = _safe(rdap_ip, result["ip"]) if result["ip"] and not _private(result["ip"]) else None
    result["evidence"] = evidence(result)
    return result


def _private(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_loopback or a.is_link_local or a.is_reserved
    except ValueError:
        return False


def evidence(r):
    ev = []
    w = r.get("whois") or {}
    if w.get("status") == "ok" and w.get("age_days") is not None:
        if w["age_days"] < 30:
            ev.append({"type": "new_domain", "severity": "high",
                       "description": f"تم تسجيل الدومين منذ {w['age_days']} يوم فقط."})
        elif w["age_days"] < 180:
            ev.append({"type": "young_domain", "severity": "medium",
                       "description": f"الدومين حديث (عمره {w['age_days']} يوم)."})
    t = r.get("tls") or {}
    if t.get("status") == "ok":
        if t.get("age_days") is not None and t["age_days"] < 7:
            ev.append({"type": "fresh_certificate", "severity": "low",
                       "description": f"شهادة TLS صدرت منذ {t['age_days']} يوم."})
        if not t.get("covers_host"):
            ev.append({"type": "certificate_mismatch", "severity": "medium",
                       "description": "شهادة TLS لا تغطي اسم هذا المضيف."})
        if t.get("expired"):
            ev.append({"type": "certificate_expired", "severity": "medium",
                       "description": "شهادة TLS منتهية الصلاحية."})
    d = r.get("dns") or {}
    if isinstance(d, dict) and not d.get("a") and d.get("errors"):
        ev.append({"type": "no_dns", "severity": "info", "description": "اسم المضيف لا يُترجم إلى عنوان IP."})
    if isinstance(d, dict) and d.get("a") and not d.get("mx") and not d.get("errors"):
        ev.append({"type": "no_mail", "severity": "info",
                   "description": "الدومين بلا سجلات بريد (MX)، وهذا شائع في المواقع المؤقتة."})
    for e in ev:
        e["observed_in"] = "infrastructure"
    return ev


def ct_lookup(reg_domain, limit=400):
    """Certificate Transparency (crt.sh, free): certificates ever issued for the domain and its sub-domains."""
    out = {"source": "crt.sh", "status": "ok"}
    try:
        r = requests.get("https://crt.sh/", params={"q": f"%.{reg_domain}", "output": "json"}, headers=UA, timeout=20)
        r.raise_for_status()
        rows = r.json()[:limit]
    except Exception as e:
        return {"source": "crt.sh", "status": "unavailable", "error": type(e).__name__}
    names, issuers, dates = set(), {}, []
    for c in rows:
        for n in (c.get("name_value") or "").lower().split("\n"):
            if n and n.endswith(reg_domain):
                names.add(n.lstrip("*."))
        iss = (c.get("issuer_name") or "")
        m = re.search(r"O=([^,]+)", iss)
        issuers[m.group(1) if m else iss[:40]] = issuers.get(m.group(1) if m else iss[:40], 0) + 1
        if c.get("not_before"):
            dates.append(c["not_before"][:10])
    out.update(certificates=len(rows), first_seen=min(dates) if dates else None, last_seen=max(dates) if dates else None,
               subdomains=sorted(names)[:60], issuers=sorted(issuers.items(), key=lambda x: -x[1])[:5])
    sus = [n for n in names if re.search(r"(login|verify|secure|account|update|signin|wallet|support)", n)]
    out["suspicious_subdomains"] = sorted(sus)[:20]
    return out
