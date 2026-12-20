import cv2
import re
from urllib.parse import urlparse

from modules.url_scanner import scan_url


def scan_qr(image_path):

    image = cv2.imread(image_path)

    if image is None:
        return {
            "result": "Error",
            "risk": "Unknown",
            "score": 0,
            "reasons": ["Unable to read the uploaded image."]
        }

    detector = cv2.QRCodeDetector()
    data, points, _ = detector.detectAndDecode(image)

    if not data:
        return {
            "result": "No QR Code Found",
            "risk": "Unknown",
            "score": 0,
            "reasons": ["No readable QR code was detected."]
        }

    content = data.strip()

    # Check whether QR content looks like a URL
    candidate = content

    if candidate.lower().startswith("www."):
        candidate = "https://" + candidate

    elif not re.match(r"^https?://", candidate, re.IGNORECASE):
        candidate = "https://" + candidate

    parsed = urlparse(candidate)

    is_url = (
        bool(parsed.hostname)
        and "." in parsed.hostname
        and " " not in content
    )

    if is_url:

        result = scan_url(candidate)

        result["qr_content"] = content
        result["reasons"].insert(
            0, "QR code contains a URL. URL security analysis completed."
        )

        return result

    return {
        "qr_content": content,
        "result": "Text QR Code Detected",
        "risk": "Needs Review",
        "score": 0,
        "reasons": [
            "QR code contains text rather than a recognized web URL.",
            "The extracted text has not been checked for scams."
        ]
    }