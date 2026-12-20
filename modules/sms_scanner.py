import re

SUSPICIOUS_WORDS = [
    "urgent",
    "account blocked",
    "account will be blocked",
    "bank account will be blocked",
    "account suspended",
    "verify your account",
    "verify your kyc",
    "kyc update",
    "kyc expired",
    "bank details",
    "claim your reward",
    "cashback",
    "lottery",
    "winner",
    "prize",
    "free gift",
    "limited time",
    "click here",
    "investment offer",
    "loan approved",
    "suspended immediately"
]


def scan_sms(message):

    message = str(message).strip()

    if not message:
        return {
            "result": "Invalid Message",
            "risk": "Unknown",
            "score": 0,
            "reasons": ["Please enter an SMS message."]
        }

    text = message.lower()
    score = 0
    reasons = []

    # Check suspicious phrases
    for word in SUSPICIOUS_WORDS:
        if word in text:
            score += 20
            reasons.append(
                f"Contains suspicious phrase: '{word}'."
            )

    # Check suspicious links
    if re.search(r"https?://|www\.", text):
        score += 25
        reasons.append("Contains a web link.")

    # Check actual requests for sensitive information
    asks_sensitive_info = re.search(
        r"(share|send|provide|reply with|enter|submit).{0,40}(otp|pin|password)",
        text
    )

    # Ignore protective warnings such as "Do not share your OTP"
    protective_warning = any(phrase in text for phrase in [
        "do not share",
        "don't share",
        "never share",
        "do not disclose",
        "never disclose"
    ])

    if asks_sensitive_info and not protective_warning:
        score += 40
        reasons.append(
            "Requests sensitive information such as OTP, PIN or password."
        )

    # Check urgency
    urgency_words = [
        "immediately",
        "right now",
        "within 24 hours",
        "act now",
        "last warning"
    ]

    if any(word in text for word in urgency_words):
        score += 15
        reasons.append("Uses urgency or pressure tactics.")

    score = min(score, 100)

    # Determine risk
    if score >= 60:
        result = "Suspicious"
        risk = "High Risk"

    elif score >= 30:
        result = "Needs Review"
        risk = "Medium Risk"

    else:
        result = "No Major Warning Signs"
        risk = "Low Risk"

    if not reasons:
        reasons.append("No major suspicious patterns detected.")

    return {
        "message": message,
        "result": result,
        "risk": risk,
        "score": score,
        "reasons": reasons
    }