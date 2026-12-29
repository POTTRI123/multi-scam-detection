import re
import requests
from urllib.parse import urlparse

from gmail.gmail_service import (
    get_messages,
    get_message
)


# ============================================================
# PHISHING API
# ============================================================

PHISHING_API_URL = (
    "http://127.0.0.1:8000/predict/phishing"
)


# ============================================================
# TRUSTED DOMAINS
# ============================================================

TRUSTED_DOMAINS = {
    "google.com",
    "gmail.com",
    "youtube.com",
    "facebook.com",
    "instagram.com",
    "linkedin.com",
    "microsoft.com",
    "apple.com",
    "amazon.com",
    "amazon.in",
    "flipkart.com",
    "github.com",
    "wikipedia.org",
    "paypal.com",
    "netflix.com",
    "whatsapp.com",
    "x.com",
    "twitter.com",
    "quora.com",
    "reddit.com",
    "stackoverflow.com",
    "stackoverflow.co",
    "chatgpt.com",
    "openai.com",
    "nptel.ac.in",
    "iitm.ac.in",
    "iitr.ac.in",
    "iitd.ac.in",
}


# ============================================================
# TRACKING HOSTS
# ============================================================

TRACKING_HOSTS = {
    "track.customer.io",
    "cm.naukri.com",
    "fpkpromo.sendclean.net",
    "logs.naukri.com",
    "delivery.angelbroking.in",

    # Udemy marketing/tracking infrastructure
    "ablink.students.udemy.com",
}


# ============================================================
# TRACKING PATHS
# ============================================================

TRACKING_PATHS = {
    "/qemail/tc",
    "/qemail/mark_read",
    "/unsubscribe",
    "/unsub",
    "/opt-out",
    "/optout",
    "/preferences",
    "/email-preferences",
    "/manage-preferences",
    "/tracking",
    "/track",
}


# ============================================================
# TRACKING PATH KEYWORDS
# ============================================================

TRACKING_PATH_KEYWORDS = {
    "/tracking",
    "/track/",
    "/click/",
    "/click?",
    "/redirect/",
    "/redirect?",
    "/unsubscribe",
    "/unsub",
    "/opt-out",
    "/optout",
    "/preferences",
    "/email-preferences",
    "/manage-preferences",
    "/qemail/tc",
    "/qemail/mark_read",

    # Common email marketing redirect
    "/ls/click",
}


# ============================================================
# TRACKING QUERY PARAMETERS
# ============================================================

TRACKING_QUERY_PARAMETERS = {
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_content",
    "utm_term",

    "tracking",
    "tracking_id",
    "trackingid",

    "clickid",
    "click_id",

    "email_id",
    "emailid",

    "request_id",
    "requestid",

    "campaign",
    "campaign_id",

    "aoid",
    "al_imp",
    "al_pri",

    "q_aid",

    "email",
    "message_id",
    "messageid",

    "subscriber",
    "subscriber_id",

    "source",
    "medium",

    "mc_cid",
    "mc_eid",
}


# ============================================================
# SUSPICIOUS WORDS
# ============================================================

SUSPICIOUS_WORDS = [
    "urgent",
    "verify",
    "verification",
    "account suspended",
    "account blocked",
    "login",
    "password",
    "bank",
    "bank account",
    "credit card",
    "debit card",
    "otp",
    "one time password",
    "click here",
    "claim",
    "winner",
    "won",
    "prize",
    "reward",
    "lottery",
    "free",
    "cash",
    "refund",
    "payment",
    "transaction",
    "limited time",
    "immediately",
    "security alert",
    "confirm your account",
    "update your account",
]


# ============================================================
# URL SHORTENERS
# ============================================================

SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "cutt.ly",
    "rb.gy",
}


# ============================================================
# IGNORED FILE EXTENSIONS
# ============================================================

IGNORED_EXTENSIONS = {
    ".pdf",
    ".jpeg",
    ".jpg",
    ".svg",
    ".mp4",
    ".woff2",
    ".css",
    ".gif",
    ".webp",
    ".js",
    ".ttf",
    ".woff",
    ".png",
    ".ico",
    ".webm",
    ".mp3",
    ".heic",
}


# ============================================================
# GET DOMAIN
# ============================================================

def get_domain(url):

    try:

        parsed = urlparse(url)

        hostname = (
            parsed.netloc
            .lower()
            .split(":")[0]
        )

        if hostname.startswith("www."):
            hostname = hostname[4:]

        return hostname

    except Exception:

        return ""


# ============================================================
# TRUSTED DOMAIN CHECK
# ============================================================

def is_trusted_domain(url):

    try:

        hostname = get_domain(url)

        if not hostname:
            return False

        for domain in TRUSTED_DOMAINS:

            if (
                hostname == domain
                or hostname.endswith(
                    "." + domain
                )
            ):

                return True

        return False

    except Exception:

        return False


# ============================================================
# TRACKING HOST CHECK
# ============================================================

def is_tracking_host(url):

    try:

        hostname = get_domain(url)

        if not hostname:
            return False

        return hostname in TRACKING_HOSTS

    except Exception:

        return False


# ============================================================
# IGNORED EXTENSION CHECK
# ============================================================

def has_ignored_extension(url):

    try:

        path = urlparse(url).path.lower()

        for extension in IGNORED_EXTENSIONS:

            if path.endswith(extension):

                return True

        return False

    except Exception:

        return False


# ============================================================
# TRACKING URL CHECK
# ============================================================

def is_tracking_url(url):

    try:

        parsed = urlparse(url)

        hostname = get_domain(url)

        path = parsed.path.lower()

        query = parsed.query.lower()

        # ----------------------------------------------------
        # Tracking host
        # ----------------------------------------------------

        if hostname in TRACKING_HOSTS:

            return True

        # ----------------------------------------------------
        # Exact tracking path
        # ----------------------------------------------------

        if path in TRACKING_PATHS:

            return True

        # ----------------------------------------------------
        # Tracking path keywords
        # ----------------------------------------------------

        for keyword in TRACKING_PATH_KEYWORDS:

            if keyword in path:

                return True

        # ----------------------------------------------------
        # Tracking query parameters
        # ----------------------------------------------------

        for part in query.split("&"):

            parameter = (
                part
                .split("=")[0]
                .strip()
                .lower()
            )

            if (
                parameter
                in TRACKING_QUERY_PARAMETERS
            ):

                return True

        # ----------------------------------------------------
        # Quora email links
        # ----------------------------------------------------

        if (
            hostname.endswith("quora.com")
            and path.startswith("/qemail/")
        ):

            return True

        return False

    except Exception:

        return False


# ============================================================
# USEFUL URL CHECK
# ============================================================

def is_useful_url(url):

    if not url:

        return False

    try:

        parsed = urlparse(url)

        # Only HTTP/HTTPS
        if parsed.scheme.lower() not in (
            "http",
            "https"
        ):

            return False

        hostname = get_domain(url)

        if not hostname:

            return False

        # Ignore tracking URLs
        if is_tracking_url(url):

            return False

        # Ignore images/files/assets
        if has_ignored_extension(url):

            return False

        return True

    except Exception:

        return False


# ============================================================
# GET EMAIL HEADER
# ============================================================

def get_header(
    headers,
    name
):

    for header in headers:

        if (
            header.get(
                "name",
                ""
            ).lower()
            == name.lower()
        ):

            return header.get(
                "value",
                ""
            )

    return ""


# ============================================================
# DECODE GMAIL BODY
# ============================================================

def decode_body(data):

    if not data:

        return ""

    try:

        import base64

        decoded = (
            base64.urlsafe_b64decode(
                data
                + "="
                * (
                    -len(data)
                    % 4
                )
            )
        )

        return decoded.decode(
            "utf-8",
            errors="ignore"
        )

    except Exception:

        return ""


# ============================================================
# EXTRACT EMAIL BODY
# ============================================================

def extract_body(payload):

    body_text = ""

    if not payload:

        return body_text

    body = payload.get(
        "body",
        {}
    )

    data = body.get(
        "data"
    )

    if data:

        body_text += decode_body(
            data
        )

    parts = payload.get(
        "parts",
        []
    )

    for part in parts:

        mime_type = part.get(
            "mimeType",
            ""
        )

        part_data = (
            part
            .get("body", {})
            .get("data")
        )

        if part_data:

            decoded = decode_body(
                part_data
            )

            if mime_type in (
                "text/plain",
                "text/html"
            ):

                body_text += (
                    "\n"
                    + decoded
                )

        if part.get("parts"):

            body_text += (
                "\n"
                + extract_body(part)
            )

    return body_text


# ============================================================
# CLEAN HTML
# ============================================================

def clean_html(text):

    if not text:

        return ""

    text = re.sub(
        r"<script.*?>.*?</script>",
        " ",
        text,
        flags=re.I | re.S
    )

    text = re.sub(
        r"<style.*?>.*?</style>",
        " ",
        text,
        flags=re.I | re.S
    )

    text = re.sub(
        r"<[^>]+>",
        " ",
        text
    )

    text = re.sub(
        r"\s+",
        " ",
        text
    )

    return text.strip()


# ============================================================
# DETECT SUSPICIOUS WORDS
# ============================================================

def detect_suspicious_words(text):

    text_lower = text.lower()

    found = []

    for word in SUSPICIOUS_WORDS:

        if word.lower() in text_lower:

            found.append(word)

    return found


# ============================================================
# EXTRACT URLS
# ============================================================

def extract_urls(text):

    if not text:

        return []

    url_pattern = (
        r"https?://[^\s<>\"]+"
    )

    urls = re.findall(
        url_pattern,
        text,
        flags=re.I
    )

    cleaned_urls = []

    for url in urls:

        url = url.rstrip(
            ".,;:!?)]}'\""
        )

        if url not in cleaned_urls:

            cleaned_urls.append(
                url
            )

    return cleaned_urls


# ============================================================
# DETECT SUSPICIOUS URLS
# ============================================================

def detect_suspicious_urls(
    urls
):

    suspicious = []

    for url in urls:

        # Tracking URLs are not suspicious
        if is_tracking_url(url):

            continue

        # Trusted domains are not suspicious
        if is_trusted_domain(url):

            continue

        try:

            hostname = get_domain(
                url
            )

            # URL shorteners
            if hostname in SHORTENER_DOMAINS:

                suspicious.append(url)

                continue

            # IP address instead of domain
            if re.match(
                r"^\d{1,3}(\.\d{1,3}){3}$",
                hostname
            ):

                suspicious.append(url)

                continue

            suspicious_words = [

                "login",
                "verify",
                "verification",
                "secure",
                "account",
                "update",
                "bank",
                "password",
                "confirm",
                "suspended",
                "wallet",
                "payment",

            ]

            url_lower = url.lower()

            for word in suspicious_words:

                if word in url_lower:

                    suspicious.append(
                        url
                    )

                    break

        except Exception:

            continue

    return suspicious


# ============================================================
# CHECK URL WITH PHISHING MODEL
# ============================================================

def check_url_with_phishing_model(
    url
):

    # --------------------------------------------------------
    # Tracking URL
    # --------------------------------------------------------

    if is_tracking_url(url):

        return {

            "url":
                url,

            "prediction":
                "TRACKING_URL",

            "risk_level":
                "LOW",

            "confidence":
                0.0,

            "phishing_probability":
                0.0,

            "legitimate_probability":
                100.0,

        }

    # --------------------------------------------------------
    # Trusted domain
    # --------------------------------------------------------

    if is_trusted_domain(url):

        return {

            "url":
                url,

            "prediction":
                "LEGITIMATE",

            "risk_level":
                "LOW",

            "confidence":
                99.0,

            "phishing_probability":
                1.0,

            "legitimate_probability":
                99.0,

        }

    # --------------------------------------------------------
    # Phishing model
    # --------------------------------------------------------

    try:
        from app.services.url_detector import url_detector

        detected = url_detector.detect(url)
        is_phish = (
            detected.classification in ("SCAM", "HIGH_RISK")
            or detected.risk_score >= 50
        )
        is_susp = detected.classification == "SUSPICIOUS"

        if is_phish:
            prediction = "PHISHING"
            risk_level = "HIGH"
        elif is_susp:
            prediction = "SUSPICIOUS"
            risk_level = "MEDIUM"
        else:
            prediction = "LEGITIMATE"
            risk_level = "LOW"

        return {
            "url": url,
            "prediction": prediction,
            "risk_level": risk_level,
            "confidence": float(detected.confidence) * 100.0,
            "phishing_probability": float(detected.risk_score),
            "legitimate_probability": max(0.0, 100.0 - float(detected.risk_score)),
        }
    except Exception:
        pass

    try:

        response = requests.post(
            PHISHING_API_URL,
            json={
                "url": url
            },
            timeout=10
        )

        response.raise_for_status()

        result = response.json()

        prediction = str(
            result.get(
                "prediction",
                result.get(
                    "result",
                    "UNKNOWN"
                )
            )
        ).upper()

        confidence = float(
            result.get(
                "confidence",
                0
            )
        )

        phishing_probability = float(
            result.get(
                "phishing_probability",
                (
                    confidence
                    if prediction == "PHISHING"
                    else 0
                )
            )
        )

        legitimate_probability = float(
            result.get(
                "legitimate_probability",
                100
                - phishing_probability
            )
        )

        if prediction in (
            "PHISHING",
            "SCAM",
            "MALICIOUS",
            "HIGH_RISK"
        ):

            risk_level = "HIGH"

        elif prediction == "SUSPICIOUS":

            risk_level = "MEDIUM"

        else:

            risk_level = "LOW"

        return {

            "url":
                url,

            "prediction":
                prediction,

            "risk_level":
                risk_level,

            "confidence":
                confidence,

            "phishing_probability":
                phishing_probability,

            "legitimate_probability":
                legitimate_probability,

        }

    except Exception as e:

        return {

            "url":
                url,

            "prediction":
                "UNKNOWN",

            "risk_level":
                "UNKNOWN",

            "confidence":
                0,

            "phishing_probability":
                0,

            "legitimate_probability":
                0,

            "error":
                str(e),

        }


# ============================================================
# CALCULATE EMAIL RISK
# ============================================================

def calculate_risk(
    suspicious_words,
    suspicious_urls,
    phishing_results
):

    score = 0

    # Suspicious words
    score += min(
        len(suspicious_words) * 5,
        30
    )

    # Suspicious URLs
    score += min(
        len(suspicious_urls) * 10,
        30
    )

    # Phishing model results
    for result in phishing_results:

        prediction = str(
            result.get(
                "prediction",
                ""
            )
        ).upper()

        # Tracking URLs never add risk
        if prediction == "TRACKING_URL":

            continue

        if prediction in ("PHISHING", "SCAM", "HIGH_RISK", "MALICIOUS"):
            url = result.get("url", "")
            if not is_trusted_domain(url):
                score += 50
        elif prediction == "SUSPICIOUS":
            score += 25

    return min(
        score,
        100
    )


# ============================================================
# GET FINAL RESULT
# ============================================================

def get_result(score):

    if score >= 60:

        return "SCAM"

    elif score >= 30:

        return "SUSPICIOUS"

    else:

        return "NOT_SCAM"


# ============================================================
# ANALYZE GMAIL MESSAGE
# ============================================================

def analyze_gmail_message(
    message
):

    payload = message.get(
        "payload",
        {}
    )

    headers = payload.get(
        "headers",
        []
    )

    sender = get_header(
        headers,
        "From"
    )

    subject = get_header(
        headers,
        "Subject"
    )

    body = extract_body(
        payload
    )

    clean_body_text = clean_html(
        body
    )

    complete_text = (
        subject
        + "\n"
        + clean_body_text
    )

    # --------------------------------------------------------
    # Suspicious words
    # --------------------------------------------------------

    try:
        from app.services.email_detector import email_detector
        email_ml = email_detector.detect(clean_body_text, subject, sender)
    except Exception:
        email_ml = None

    suspicious_words = (
        detect_suspicious_words(
            complete_text
        )
    )

    # --------------------------------------------------------
    # Extract all URLs
    # --------------------------------------------------------

    urls = extract_urls(
        complete_text
    )

    # --------------------------------------------------------
    # Suspicious URLs
    # --------------------------------------------------------

    suspicious_urls = (
        detect_suspicious_urls(
            urls
        )
    )

    # --------------------------------------------------------
    # Select only useful URLs
    #
    # Tracking URLs are removed here.
    # Therefore marketing redirect URLs such as:
    #
    # ablink.students.udemy.com/ls/click
    #
    # will NOT reach the phishing model.
    # --------------------------------------------------------

    analysis_urls = []

    for url in urls:

        if not is_useful_url(
            url
        ):

            continue

        if url not in analysis_urls:

            analysis_urls.append(
                url
            )

    # --------------------------------------------------------
    # Phishing model analysis
    # --------------------------------------------------------

    phishing_results = []

    for url in analysis_urls:

        phishing_results.append(
            check_url_with_phishing_model(
                url
            )
        )

    # --------------------------------------------------------
    # Calculate risk
    # --------------------------------------------------------

    risk_score = calculate_risk(
        suspicious_words,
        suspicious_urls,
        phishing_results
    )

    if email_ml is not None:
        risk_score = max(
            risk_score,
            float(email_ml.risk_score)
        )

    # --------------------------------------------------------
    # Final result
    # --------------------------------------------------------

    result = get_result(
        risk_score
    )

    # --------------------------------------------------------
    # Confidence
    # --------------------------------------------------------

    if result == "SCAM":

        confidence = float(
            min(
                60
                + risk_score * 0.4,
                99
            )
        )

    elif result == "SUSPICIOUS":

        confidence = float(
            50
            + risk_score * 0.3
        )

    else:

        confidence = float(
            max(
                99
                - risk_score,
                70
            )
        )

    # --------------------------------------------------------
    # Final result object
    # --------------------------------------------------------

    return {

        "id":
            message.get(
                "id",
                ""
            ),

        "sender":
            sender,

        "subject":
            subject,

        "body":
            clean_body_text,

        "result":
            result,

        "risk_score":
            risk_score,

        "confidence":
            confidence,

        "suspicious_words":
            suspicious_words,

        "suspicious_urls":
            suspicious_urls,

        "all_urls":
            urls,

        "analysis_urls":
            analysis_urls,

        "phishing_results":
            phishing_results,

    }


# ============================================================
# ANALYZE RECENT EMAILS
# ============================================================

def analyze_recent_emails(
    max_results=5
):

    print()
    print("=" * 70)
    print(
        "ANALYZING RECENT GMAIL EMAILS"
    )
    print("=" * 70)

    results = []

    try:

        messages = get_messages(
            max_results=max_results
        )

    except Exception as e:

        print(
            "Error getting Gmail messages:"
        )

        print(e)

        return results

    print(
        f"Found {len(messages)} Gmail messages."
    )

    for message_info in messages:

        message_id = message_info.get(
            "id"
        )

        if not message_id:

            continue

        try:

            message = get_message(
                message_id
            )

            result = analyze_gmail_message(
                message
            )

            results.append(
                result
            )

        except Exception as e:

            print(
                f"Error analyzing message "
                f"{message_id}:"
            )

            print(e)

    print()
    print(
        f"Successfully analyzed "
        f"{len(results)} emails."
    )

    return results