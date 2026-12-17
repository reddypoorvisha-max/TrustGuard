import re
from urllib.parse import urlsplit

MAX_MESSAGE_LENGTH = 5000


def analyze_message(text: str, category: str) -> tuple[str, int, list[str], str, list[str]]:
    score = 0
    indicators: list[str] = []
    normalized = text.lower()

    checks = (
        (r"\b(otp|one.?time password|verification code|security code|pin)\b", "Requests an OTP, PIN or verification code.", 35),
        (r"\b(password|passcode|cvv|bank account|credit card|debit card|account details)\b", "Requests passwords or sensitive account information.", 35),
        (r"\b(pay|payment|fee|deposit|processing fee|gift card|crypto|bitcoin|upi)\b", "Contains a payment or money-transfer request.", 20),
        (r"\b(congratulations|winner|won|prize|lottery|jackpot|reward|claim now)\b", "Promotes an unrealistic prize, reward or lottery claim.", 25),
        (r"\b(urgent|immediately|now|within [0-9]+ (minute|hour)|act fast|limited time|final notice|account suspended)\b", "Uses urgency or pressure to force immediate action.", 20),
        (r"\b(bank|government|police|customs|tax|delivery|courier|support|customer care)\b", "May impersonate a bank, government, delivery or support organization.", 10),
        (r"\b(install|download|apk|remote support|screen.?sharing)\b", "Requests installation of software or remote access.", 20),
        (r"\b(job|work from home|earn|income|salary|investment|guaranteed)\b", "Contains job, investment or guaranteed-income language.", 15),
        (r"\b(verify|confirm|reactivate|unlock|suspend|refund)\b", "Uses account-verification or refund pretexts.", 15),
    )

    for pattern, indicator, points in checks:
        if re.search(pattern, normalized):
            indicators.append(indicator)
            score += points

    urls = re.findall(r"(?i)\b(?:https?://|www\.)[^\s<>]+", text)
    if urls:
        suspicious_url = False
        for raw_url in urls:
            candidate = raw_url if raw_url.lower().startswith(("http://", "https://")) else "http://" + raw_url
            try:
                parsed = urlsplit(candidate)
                hostname = (parsed.hostname or "").lower().rstrip(".")
                labels = hostname.split(".")
                if parsed.scheme.lower() == "http":
                    suspicious_url = True
                    score += 10
                if len(labels) > 4:
                    suspicious_url = True
                    score += 10
                if re.search(r"[-]", hostname) or re.search(r"(login|verify|secure|account)", hostname):
                    suspicious_url = True
                    score += 10
                if re.search(r"@(gmail|yahoo|outmail|hotmail)", candidate, re.I):
                    suspicious_url = True
                    score += 5
            except ValueError:
                suspicious_url = True
                score += 10

        if suspicious_url:
            indicators.append("Contains a suspicious or potentially misleading link.")

    misspellings = ("g00gle", "micros0ft", "paypa1", "netf1ix", "amaz0n", "bankof", "custmer")
    if any(marker in normalized for marker in misspellings):
        score += 25
        indicators.append("Contains misspelled or misleading brand/domain patterns.")

    if score <= 24:
        risk_level = "Low"
    elif score <= 49:
        risk_level = "Medium"
    else:
        risk_level = "High"

    score = min(score, 100)

    if indicators:
        explanation = (
            f"The message may be suspicious because it includes {len(indicators)} warning indicator"
            f"{'s' if len(indicators) != 1 else ''} associated with common scam patterns."
        )
    else:
        explanation = "No obvious heuristic warning patterns were detected in the submitted text."

    recommendations = [
        "Do not share passwords, OTPs, PINs or banking details.",
        "Verify any request through an official organization or app before responding.",
        "Do not open unexpected links or install applications suggested by the message.",
        "Do not send money, gift cards or cryptocurrency as part of an unsolicited request.",
    ]

    return risk_level, score, indicators or ["No obvious heuristic warning patterns were detected."], explanation, recommendations
