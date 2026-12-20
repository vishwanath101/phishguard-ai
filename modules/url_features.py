import re
import math
import ipaddress
from urllib.parse import urlparse


SUSPICIOUS_WORDS = [
    "login", "verify", "update", "secure",
    "account", "banking", "confirm",
    "password", "signin", "wallet"
]


def extract_features(url):

    url = str(url).strip()

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url

    # Safely parse URL
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname or ""
        path = parsed.path or ""
        query = parsed.query or ""

    except ValueError:
        hostname = ""
        path = ""
        query = ""
        parsed = urlparse("http://invalid.local/")

    # Check whether hostname is an IP address
    try:
        ipaddress.ip_address(hostname)
        is_ip = 1
    except ValueError:
        is_ip = 0

    # Calculate hostname entropy
    entropy = 0

    if hostname:
        probabilities = [
            hostname.count(char) / len(hostname)
            for char in set(hostname)
        ]

        entropy = -sum(
            p * math.log2(p) for p in probabilities
        )

    # Extract 20 features
    features = {
        "url_length": len(url),
        "domain_length": len(hostname),
        "is_https": int(parsed.scheme == "https"),
        "is_domain_ip": is_ip,
        "num_dots": url.count("."),
        "num_hyphens": url.count("-"),
        "num_digits": sum(c.isdigit() for c in url),
        "num_slashes": url.count("/"),
        "has_at": int("@" in url),
        "has_question": int("?" in url),
        "has_equal": int("=" in url),
        "num_underscores": url.count("_"),
        "num_percent": url.count("%"),
        "num_ampersands": url.count("&"),
        "has_suspicious_word": int(
            any(word in url.lower() for word in SUSPICIOUS_WORDS)
        ),
        "subdomain_count": max(0, len(hostname.split(".")) - 2),
        "hostname_entropy": entropy,
        "path_length": len(path),
        "query_length": len(query),
        "hostname_special_chars": sum(
            not c.isalnum() and c not in ".-" for c in hostname
        )
    }

    return features