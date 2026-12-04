import requests
import cloudscraper
from bs4 import BeautifulSoup
import re
import time
from urllib.parse import urlparse, urljoin

from feature_extraction import split_hostname

# =========================
# TRANSFORMERS
# =========================

from transformers import pipeline

print("LOADING AI MODEL...")

phishing_classifier = pipeline(
    "text-classification",
    model="ealvaradob/bert-finetuned-phishing"
)

print("AI MODEL LOADED SUCCESSFULLY")

# =========================
# SELENIUM
# =========================

from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from webdriver_manager.chrome import ChromeDriverManager
from selenium.webdriver.chrome.service import Service

# =========================
# SELENIUM FALLBACK
# =========================

def fetch_with_selenium(url):

    chrome_options = Options()

    chrome_options.add_argument("--headless=new")
    chrome_options.add_argument("--disable-gpu")
    chrome_options.add_argument("--no-sandbox")
    chrome_options.add_argument("--disable-dev-shm-usage")

    chrome_options.add_argument(
        "--disable-blink-features=AutomationControlled"
    )

    chrome_options.add_experimental_option(
        "excludeSwitches",
        ["enable-automation"]
    )

    chrome_options.add_experimental_option(
        "useAutomationExtension",
        False
    )

    chrome_options.add_argument(
        "user-agent=Mozilla/5.0 "
        "(Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 "
        "(KHTML, like Gecko) "
        "Chrome/120.0 Safari/537.36"
    )

    driver = webdriver.Chrome(
        service=Service(ChromeDriverManager().install()),
        options=chrome_options
    )

    driver.set_page_load_timeout(25)

    try:

        driver.get(url)

        time.sleep(5)

        html = driver.page_source
        current_url = driver.current_url

        return html, current_url

    except Exception as e:

        print("SELENIUM FETCH ERROR:", e)

        return None, None

    finally:

        driver.quit()

# =========================
# SAFE BRANDS
# =========================

SAFE_BRANDS = [

    "google.com",
    "github.com",
    "microsoft.com",
    "apple.com",
    "amazon.com",
    "facebook.com",
    "instagram.com",
    "twitter.com",
    "linkedin.com",
    "youtube.com"

]

# =========================
# DOMAIN CHECK
# =========================

def is_suspicious_domain(url):

    parsed = urlparse(url)

    domain = parsed.netloc.lower()

    suspicious_patterns = [

        "@",
        "login-",
        "verify-",
        "secure-",
        "update-",
        "account-"

    ]

    if len(domain) > 45:
        return True

    if domain.count("-") >= 2:
        return True

    for pattern in suspicious_patterns:

        if pattern in domain:
            return True

    return False

# =========================
# FORM ANALYSIS
# =========================

def site_key(hostname):
    # 'login.paypal.com' -> 'paypal.com'   |   'a.bbc.co.uk' -> 'bbc.co.uk'

    _, registered_label, suffix, _ = split_hostname(hostname)

    return f"{registered_label}.{suffix}"


def analyze_forms(forms, page_url):

    # CHANGED (step 2):
    # 1) compares the real SITE (registered domain), not a substring check
    # 2) only counts forms that contain a password field (real login forms)
    # 3) resolves relative and protocol-relative ("//host") form actions

    suspicious_forms = 0

    reasons = []

    page_host = urlparse(page_url).hostname or ""

    if not page_host:
        return suspicious_forms, reasons

    page_site = site_key(page_host)

    for form in forms:

        action = (form.get("action") or "").strip()

        if not action or action.startswith(("#", "javascript:")):
            continue

        if form.find("input", {"type": "password"}) is None:
            continue

        try:
            action_host = urlparse(urljoin(page_url, action)).hostname
        except ValueError:
            continue

        if not action_host:
            continue

        if site_key(action_host) != page_site:

            suspicious_forms += 1

            reasons.append(
                "A login form submits data to an external domain."
            )

    return suspicious_forms, reasons

# =========================
# AI PHISHING ANALYSIS
# =========================

def ai_phishing_score(text):

    try:

        cleaned_text = text[:512]

        prediction = phishing_classifier(cleaned_text)

        label = prediction[0]["label"].lower()

        score = prediction[0]["score"]

        print("AI PREDICTION:", prediction)

        if "phishing" in label:
            return True, score

        return False, score

    except Exception as e:

        print("AI ERROR:", e)

        return False, 0

# =========================
# WORD COUNTING (used by intent detection)
# =========================

def count_word_hits(text, words):
    # Counts WHOLE-WORD occurrences (a plural "s" is allowed).
    # "bank" matches "bank"/"banks" but not "bankruptcy".

    total = 0

    for word in words:

        pattern = r"(?<!\w)" + re.escape(word) + r"s?(?!\w)"

        total += len(re.findall(pattern, text))

    return total

# =========================
# THREAT INTENT ENGINE
# =========================

def detect_threat_intent(

    text,
    password_fields,
    suspicious_domain,
    hidden_iframes,
    suspicious_forms,
    ai_detected,
    ai_score

):

    reasons = []

    intent = "Legitimate Website"

    risk_score = 0

    # CHANGED (step 3): the language model (BERT) does not decide alone.
    # It gets its full weight only when the page ALSO shows behavioral
    # evidence: login fields, a login form sending data to another site,
    # or hidden iframes. Without that evidence it adds only 10 points.

    behavior_evidence = (
        password_fields > 0
        or suspicious_forms > 0
        or hidden_iframes > 0
    )

    ai_trusted = ai_detected and behavior_evidence

    # =========================
    # AI DETECTION
    # =========================

    if ai_trusted:

        risk_score += int(ai_score * 40)

        reasons.append(
            f"AI phishing detection confidence: {round(ai_score * 100)}%."
        )

    elif ai_detected:

        risk_score += 10

        reasons.append(
            "The language model flagged the page text, but no behavioral "
            "evidence was found (login fields, external forms, hidden frames)."
        )

    # =========================
    # DOMAIN CHECK
    # =========================

    if suspicious_domain:

        risk_score += 15

        reasons.append(
            "The domain structure appears suspicious or impersonation-like."
        )

    # =========================
    # PASSWORD FIELDS
    # =========================

    if password_fields > 0:

        risk_score += 15

        reasons.append(
            "Credential or login fields were detected."
        )

    # =========================
    # HIDDEN IFRAMES
    # =========================

    if hidden_iframes > 0:

        risk_score += 20

        reasons.append(
            "Hidden iframe behavior was detected."
        )

    # =========================
    # SUSPICIOUS FORMS
    # =========================

    if suspicious_forms > 0:
        risk_score += 20

    # =========================
    # BANKING
    # =========================

    banking_words = [

        "bank",
        "banking",
        "credit card",
        "billing",
        "payment",
        "transaction",
        "verify account"

    ]

    # =========================
    # SOCIAL MEDIA
    # =========================

    social_words = [

        "facebook",
        "instagram",
        "twitter",
        "tiktok",
        "snapchat",
        "linkedin"

    ]

    # =========================
    # STREAMING / SERVICES
    # =========================

    service_words = [

        "netflix",
        "spotify",
        "steam",
        "epic games",
        "disney+",
        "prime video",
        "hulu",
        
        "xbox",
        "playstation",
        "discord"

    ]

    # =========================
    # CRYPTO
    # ==  =======================

    crypto_words = [

        "wallet",
        "crypto",
        "bitcoin",
        "metamask",
        "binance"

    ]

    # =========================
    # MALWARE
    # =========================

    malware_words = [

        ".exe",
        "setup.exe",
        "download now",
        "install now"

    ]

    # =========================
    # INTENT DETECTION
    # =========================

    # CHANGED (step 1): the category with the MOST whole-word hits wins,
    # instead of the first "elif" that matches anything.

    intent_categories = [

        (
            "Banking Credential Theft",
            banking_words,
            25,
            "Banking phishing indicators were detected."
        ),

        (
            "Social Media Account Theft",
            social_words,
            20,
            "Social media impersonation indicators were detected."
        ),

        (
            "Entertainment / Service Account Theft",
            service_words,
            18,
            "Streaming or digital service impersonation indicators were detected."
        ),

        (
            "Crypto Wallet Scam",
            crypto_words,
            20,
            "Cryptocurrency scam indicators were detected."
        ),

        (
            "Malware Distribution",
            malware_words,
            25,
            "Potential malware delivery behavior was detected."
        ),

    ]

    best = None
    best_hits = 0

    if ai_trusted:

        all_hits = {}

        for name, words, bonus, reason in intent_categories:

            hits = count_word_hits(text, words)

            all_hits[name] = hits

            if hits > best_hits:

                best = (name, bonus, reason)
                best_hits = hits

        print("INTENT HITS:", all_hits)

    if best:

        intent, bonus, reason = best

        risk_score += bonus

        reasons.append(reason)

    elif ai_trusted and password_fields > 0:

        intent = "Credential Harvesting"

        risk_score += 20

        reasons.append(
            "Credential harvesting behavior was detected."
        )

    # =========================
    # SAFE FALLBACK
    # =========================

    if risk_score < 25:

        intent = "Legitimate Website"

        reasons = [

            "No major phishing indicators were detected.",
            "The website behavior appears technically normal.",
            "No malicious credential harvesting patterns were identified."

        ]

    return intent, risk_score, reasons

# =========================
# GOAL MESSAGE
# =========================

def generate_goal_message(intent, website_status):

    if website_status == "Safe Website":

        return (
            "This website appears to operate as a legitimate and safe public service."
        )

    if intent == "Banking Credential Theft":

        return (
            "This website may attempt to steal banking credentials or payment information."
        )

    elif intent == "Social Media Account Theft":

        return (
            "This webpage may impersonate social media platforms to steal user accounts."
        )

    elif intent == "Entertainment / Service Account Theft":

        return (
            "This website may attempt to steal entertainment or digital service accounts."
        )

    elif intent == "Crypto Wallet Scam":

        return (
            "This website appears related to cryptocurrency wallet scams."
        )

    elif intent == "Malware Distribution":

        return (
            "This webpage may attempt to distribute malicious software or harmful files."
        )

    elif intent == "Credential Harvesting":

        return (
            "This website appears designed to collect user login credentials."
        )

    return (
        "Suspicious website behavior was detected during analysis."
    )

# =========================
# MAIN ANALYSIS
# =========================

def analyze_website_content(url):

    try:

        headers = {

            "User-Agent": (

                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/120.0 Safari/537.36"

            )

        }

        if not url.startswith("http"):
            url = "https://" + url

        parsed = urlparse(url)

        domain = parsed.netloc.lower()

        # Do not bypass analysis based on brand-name substring matches.

        scraper = cloudscraper.create_scraper()

        html = None

        # =========================
        # REQUEST
        # =========================

        try:

            response = scraper.get(

                url,
                headers=headers,
                timeout=15,
                allow_redirects=True

            )

            if response.status_code == 200:
                html = response.text

        except Exception as e:

            print("REQUEST ERROR:", e)

        # =========================
        # SELENIUM FALLBACK
        # =========================

        if not html or len(html) < 1000:

            print("USING SELENIUM FALLBACK...")

            html, final_url = fetch_with_selenium(url)

            if final_url:
                url = final_url

        # =========================
        # WEBSITE FAILED
        # =========================

        if not html or len(html) < 200:

            return (

                [],
                "Website Unreachable",
                "Website unavailable.",
                [
                    "The website may be offline or blocking automated analysis."
                ],
                "Website unavailable."

            )

        # =========================
        # PARSE HTML
        # =========================

        soup = BeautifulSoup(
            html,
            "html.parser"
        )

        text = soup.get_text().lower()

        text = re.sub(r'\s+', ' ', text)

        # =========================
        # HTML FEATURES
        # =========================

        forms = soup.find_all("form")

        password_inputs = soup.find_all(
            "input",
            {"type": "password"}
        )

        iframes = soup.find_all("iframe")

        current_domain = urlparse(url).netloc.lower()

        hidden_iframes = 0

        for iframe in iframes:

            iframe_style = str(iframe).lower()

            if (
                "display:none" in iframe_style
                or "visibility:hidden" in iframe_style
                or "hidden" in iframe_style
            ):

                hidden_iframes += 1

        suspicious_domain = is_suspicious_domain(url)

        suspicious_forms, form_reasons = analyze_forms(
            forms,
            url
        )

        # =========================
        # AI ANALYSIS
        # =========================

        ai_detected, ai_score = ai_phishing_score(text)

        # =========================
        # THREAT ENGINE
        # =========================

        intent, risk_score, reasons = detect_threat_intent(

            text=text,

            password_fields=len(password_inputs),

            suspicious_domain=suspicious_domain,

            hidden_iframes=hidden_iframes,

            suspicious_forms=suspicious_forms,

            ai_detected=ai_detected,

            ai_score=ai_score

        )

        reasons.extend(form_reasons)

        # =========================
        # HTTPS CHECK
        # =========================

        if not url.startswith("https"):

            risk_score += 10

            reasons.append(
                "The website does not use HTTPS encryption."
            )

        # =========================
        # FINAL STATUS
        # =========================

        if risk_score >= 60:

            website_status = "Dangerous Website"

        elif risk_score >= 30:

            website_status = "Suspicious Website"

        else:

            website_status = "Safe Website"

        # =========================
        # GOAL
        # =========================

        goal_message = generate_goal_message(
            intent,
            website_status
        )

        reasons = list(dict.fromkeys(reasons))

        return (

            [],
            website_status,
            goal_message,
            reasons,
            goal_message

        )

    except Exception as e:

        print("MAIN ERROR:", e)

        return (

            [],
            "Website Unreachable",
            "Analysis unavailable.",
            [
                "The analysis engine encountered an unexpected error."
            ],
            "Analysis unavailable."

        )