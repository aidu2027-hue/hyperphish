import re
import ipaddress
from urllib.parse import urlparse

# =========================
# CONSTANTS
# =========================

# Suffixes made of two labels. For these, the "registered name" is the
# label right BEFORE the suffix (bbc.co.uk -> "bbc", x.vercel.app -> "x").
# NOTE: this is a small hand-written list, not the full Public Suffix List.
MULTI_PART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.eg", "edu.eg", "gov.eg", "org.eg", "net.eg",
    "com.sa", "edu.sa", "gov.sa",
    "com.au", "co.nz", "co.jp", "co.in", "co.za", "com.br", "com.tr",
}

# Free hosting platforms: the subdomain is chosen by whoever signs up,
# so hyphens/length there say nothing about the platform itself.
FREE_HOSTING_SUFFIXES = {
    "vercel.app", "netlify.app", "github.io", "pages.dev", "web.app",
    "firebaseapp.com", "herokuapp.com", "glitch.me", "onrender.com",
    "workers.dev", "blogspot.com", "weebly.com", "wixsite.com",
}

SUSPICIOUS_KEYWORDS = [
    "login", "signin", "verify", "secure",
    "update", "account", "banking", "password",
]


# =========================
# HELPERS
# =========================

def normalize_url(url):
    """Add https:// only when the URL really has no http(s) scheme."""
    url = url.strip()
    if not re.match(r"^https?://", url, flags=re.IGNORECASE):
        url = "https://" + url
    return url


def split_hostname(hostname):
    """Return (subdomains, registered_label, suffix, is_free_hosting)."""
    labels = hostname.split(".")
    last_two = ".".join(labels[-2:])

    is_free_hosting = last_two in FREE_HOSTING_SUFFIXES
    suffix_len = 2 if (is_free_hosting or last_two in MULTI_PART_SUFFIXES) else 1

    suffix = ".".join(labels[-suffix_len:])

    if len(labels) <= suffix_len:
        return [], hostname, suffix, is_free_hosting

    registered_label = labels[-suffix_len - 1]
    subdomains = labels[:-suffix_len - 1]

    # "www" is not a real subdomain for our purposes
    if subdomains and subdomains[0] == "www":
        subdomains = subdomains[1:]

    return subdomains, registered_label, suffix, is_free_hosting


def is_ip_host(hostname):
    """True for IPv4/IPv6 and for obfuscated decimal / hex IPs."""
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        pass
    return bool(re.fullmatch(r"\d{8,10}|0x[0-9a-f]+", hostname))


def count_keywords(text):
    """Number of DISTINCT suspicious keywords found in text."""
    return sum(1 for keyword in SUSPICIOUS_KEYWORDS if keyword in text)


# =========================
# MAIN
# =========================

def extract_features(url):

    url = normalize_url(url)

    features = {}
    reasons = []
    risk_score = 0

    try:
        parsed_url = urlparse(url)
        hostname = (parsed_url.hostname or "").lower()
    except ValueError:
        parsed_url = None
        hostname = ""

    if not hostname:
        return {
            "features": {},
            "risk_score": 20,
            "classification": "Likely Safe",
            "reasons": ["The URL does not contain a valid hostname."],
        }

    subdomains, registered_label, suffix, is_free_hosting = split_hostname(hostname)

    # =========================
    # URL Length (without query string / fragment)
    # =========================

    base_url = f"{parsed_url.scheme}://{parsed_url.netloc}{parsed_url.path}"
    url_length = len(base_url)

    features["url_length"] = url_length

    if url_length > 75:
        risk_score += 15
        reasons.append("URL is unusually long which is common in phishing websites.")
    elif url_length > 50:
        risk_score += 8
        reasons.append("URL length looks slightly suspicious.")

    # =========================
    # @ Symbol (only meaningful before the host)
    # =========================

    has_at = "@" in parsed_url.netloc
    features["has_at"] = 1 if has_at else 0

    if has_at:
        risk_score += 20
        reasons.append("The URL contains '@' which can hide the real destination.")

    # =========================
    # Credential keywords
    # host hits are a strong signal, path hits are weak (login pages are normal)
    # =========================

    host_hits = count_keywords(hostname)
    path_hits = count_keywords((parsed_url.path + "?" + parsed_url.query).lower())

    features["keyword_hits"] = host_hits + path_hits
    features["host_keyword_hits"] = host_hits
    features["path_keyword_hits"] = path_hits

    if host_hits >= 2:
        risk_score += 25
        reasons.append("Multiple credential-related keywords detected in the domain name.")
    elif host_hits == 1:
        risk_score += 10
        reasons.append("The domain contains suspicious authentication-related words.")

    if path_hits >= 2:
        risk_score += 8
        reasons.append("Multiple credential-related words detected in the URL path.")

    # =========================
    # HTTPS
    # =========================

    features["has_https"] = 1 if parsed_url.scheme == "https" else 0

    if parsed_url.scheme != "https":
        risk_score += 15
        reasons.append("Website is not using HTTPS encryption.")

    # =========================
    # Subdomains (counted on the hostname only, "www" ignored)
    # =========================

    subdomain_count = len(subdomains)

    features["subdomain_count"] = subdomain_count
    features["dot_count"] = hostname.count(".")

    if subdomain_count >= 3:
        risk_score += 15
        reasons.append("Too many subdomains detected.")
    elif subdomain_count == 2:
        risk_score += 7
        reasons.append("The domain structure looks unusual.")

    # =========================
    # IP address as host
    # =========================

    has_ip = is_ip_host(hostname)
    features["has_ip"] = 1 if has_ip else 0

    if has_ip:
        risk_score += 30
        reasons.append("Using an IP address instead of a domain is highly suspicious.")

    # =========================
    # Free hosting platform
    # =========================

    features["is_free_hosting"] = 1 if is_free_hosting else 0

    if is_free_hosting:
        risk_score += 5
        reasons.append(
            f"The site is hosted on a free hosting platform ({suffix}), "
            "which is used by developers but also abused by attackers."
        )

    # =========================
    # Hyphens (skipped on free hosting: the name is auto-generated there)
    # =========================

    hyphen_count = hostname.count("-")
    features["hyphen_count"] = hyphen_count

    if not is_free_hosting:
        if hyphen_count >= 3:
            risk_score += 15
            reasons.append("Too many hyphens detected in the domain.")
        elif hyphen_count >= 1:
            risk_score += 5
            reasons.append("Domain contains hyphens which may indicate impersonation.")

    # =========================
    # Final Score Normalization
    # =========================

    if risk_score > 100:
        risk_score = 100

    # =========================
    # Final Classification
    # =========================

    if risk_score >= 70:
        classification = "Phishing / Dangerous"
    elif risk_score >= 40:
        classification = "Suspicious"
    else:
        classification = "Likely Safe"

    return {
        "features": features,
        "risk_score": risk_score,
        "classification": classification,
        "reasons": reasons,
    }