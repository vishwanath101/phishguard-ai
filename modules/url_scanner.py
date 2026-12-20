import joblib
import pandas as pd
import re
import ipaddress

from urllib.parse import urlparse
from modules.url_features import extract_features


# Load trained ML model
model_data = joblib.load("models/url_model.pkl")
model_data = joblib.load("models/url_model_compressed.pkl")

model = model_data["model"]
feature_names = model_data["feature_names"]


# Recognized domains
TRUSTED_DOMAINS = {
    "google.com",
    "microsoft.com",
    "youtube.com",
    "wikipedia.org",
    "amazon.com",
    "facebook.com",
    "github.com",
    "apple.com"
}


SUSPICIOUS_WORDS = [
    "login", "verify", "update", "secure",
    "account", "banking", "password",
    "signin", "wallet", "confirm"
]


def is_trusted_domain(hostname):

    hostname = hostname.lower().rstrip(".")

    return any(
        hostname == domain or hostname.endswith("." + domain)
        for domain in TRUSTED_DOMAINS
    )


def scan_url(url):

    url = str(url).strip()

    if not url or len(url) > 2048:
        return {
            "url": url,
            "result": "Invalid URL",
            "risk": "Unknown",
            "confidence": 0,
            "reasons": ["URL is empty or too long."]
        }

    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = "https://" + url

    try:
        parsed = urlparse(url)
        hostname = parsed.hostname or ""

        # Validate port if supplied
        _ = parsed.port

    except ValueError:
        return {
            "url": url,
            "result": "Invalid URL",
            "risk": "Unknown",
            "confidence": 0,
            "reasons": ["Invalid URL format."]
        }

    if parsed.scheme not in ["http", "https"] or not hostname:
        return {
            "url": url,
            "result": "Invalid URL",
            "risk": "Unknown",
            "confidence": 0,
            "reasons": ["Invalid HTTP or HTTPS URL."]
        }

    hostname = hostname.lower().rstrip(".")

    reasons = []
    severe_flags = []

    # Check IP address
    try:
        ipaddress.ip_address(hostname)
        severe_flags.append(
            "URL uses an IP address instead of a domain."
        )
    except ValueError:
        pass

    # Check suspicious words
    if any(word in url.lower() for word in SUSPICIOUS_WORDS):
        reasons.append(
            "Contains suspicious security-related words."
        )

    # Check @ symbol
    if "@" in parsed.netloc:
        severe_flags.append(
            "Contains an @ symbol in the network location."
        )

    # Check punycode
    if "xn--" in hostname:
        severe_flags.append(
            "Contains a potentially deceptive internationalized domain."
        )

    # Check HTTP
    if parsed.scheme == "http":
        reasons.append(
            "Connection does not use HTTPS."
        )

    # Trusted domain recognition
    trusted = is_trusted_domain(hostname)

    # Machine learning prediction
    features = extract_features(url)

    input_data = pd.DataFrame(
        [features],
        columns=feature_names
    )

    prediction = int(model.predict(input_data)[0])

    probabilities = model.predict_proba(input_data)[0]

    malicious_probability = float(
        probabilities[list(model.classes_).index(1)]
    )

    confidence = round(malicious_probability * 100, 2)

    # Combine ML and security signals
    if severe_flags:

        result = "Suspicious"
        risk = "High Risk"
        reasons.extend(severe_flags)

    elif trusted and confidence >= 70:

        result = "Conflicting Signals"
        risk = "Medium Risk"

        reasons.append(
            "Domain matches our recognition list, "
            "but ML detected strong suspicious patterns."
        )

    elif trusted:

        result = "Recognized Domain"
        risk = "Low Risk"

        reasons.append(
            "Hostname matches our limited recognition list. "
            "This does not guarantee safety."
        )

    elif prediction == 1:

        result = "Malicious"
        risk = "High Risk"

        reasons.append(
            "ML detected malicious URL patterns."
        )

    elif confidence >= 35:

        result = "Suspicious"
        risk = "Medium Risk"

        reasons.append(
            "ML detected suspicious URL patterns."
        )

    else:

        result = "Benign-looking"
        risk = "Low Risk"

        reasons.append(
            "No major warning signs detected. "
            "This does not guarantee safety."
        )

    return {
        "url": url,
        "result": result,
        "risk": risk,
        "confidence": confidence,
        "reasons": reasons
    }