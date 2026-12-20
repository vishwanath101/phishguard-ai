import re


SUSPICIOUS_WORDS = [
    "account suspended",
    "account blocked",
    "verify your account",
    "password expired",
    "update your kyc",
    "urgent action required",
    "claim your reward",
    "claim your prize",
    "you have won",
    "you won",
    "lottery",
    "lottery winner",
    "bank account blocked",
    "payment failed",
    "unusual login activity",
    "security alert",
    "limited time offer",
    "confirm your identity",
    "click here",
    "free gift",
    "congratulations"
]


def scan_email(sender, subject, body):

    sender = str(sender).strip()
    subject = str(subject).strip()
    body = str(body).strip()

    if not sender or not subject or not body:
        return {
            "result": "Invalid Email",
            "risk": "Unknown",
            "score": 0,
            "reasons": [
                "Please provide sender, subject and email content."
            ]
        }

    score = 0
    reasons = []

    email_text = (subject + " " + body).lower()

    # Check sender email format
    email_pattern = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"

    if not re.match(email_pattern, sender):
        score += 20
        reasons.append("Sender email address has an invalid format.")

    # Check suspicious phrases
    for word in SUSPICIOUS_WORDS:
        if word in email_text:
            score += 15
            reasons.append(
                f"Contains suspicious phrase: '{word}'."
            )

    # Check suspicious links
    if re.search(r"https?://|www\.", email_text):
        score += 25
        reasons.append("Email contains a web link.")

    # Check requests for sensitive information
    sensitive_pattern = (
        r"(share|send|provide|enter|submit|reply with)"
        r".{0,40}(otp|pin|password|bank details)"
    )

    protective_warning = any(phrase in email_text for phrase in [
        "do not share",
        "don't share",
        "never share",
        "do not disclose"
    ])

    if re.search(sensitive_pattern, email_text) and not protective_warning:
        score += 40
        reasons.append(
            "Email appears to request sensitive information."
        )

    # Check urgency
    urgency_words = [
        "immediately",
        "right now",
        "within 24 hours",
        "act now",
        "last warning"
    ]

    if any(word in email_text for word in urgency_words):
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
        "sender": sender,
        "subject": subject,
        "result": result,
        "risk": risk,
        "score": score,
        "reasons": reasons
    }