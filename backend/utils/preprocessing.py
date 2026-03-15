from __future__ import annotations

import re


URL_PATTERN = re.compile(r"https?://[^\s)\]}>,]+", flags=re.IGNORECASE)
WORD_PATTERN = re.compile(r"[a-zA-Z0-9_@.$%-]+")

SUSPICIOUS_KEYWORDS = {
    "urgency_language": [
        "urgent",
        "immediately",
        "act now",
        "within 24 hours",
        "limited time",
        "final warning",
    ],
    "credential_theft": [
        "verify your account",
        "reset password",
        "otp",
        "one-time password",
        "login now",
    ],
    "financial_bait": [
        "claim reward",
        "lottery",
        "you won",
        "refund",
        "gift card",
        "bank transfer",
        "crypto",
    ],
    "fear_pressure": [
        "account suspended",
        "legal action",
        "penalty",
        "security alert",
        "unauthorized activity",
    ],
}


def clean_text(text: str) -> str:
    text = text.replace("\u200b", " ").replace("\xa0", " ")
    text = re.sub(r"\s+", " ", text)
    return text.strip()


def truncate_text(text: str, max_chars: int) -> str:
    if len(text) <= max_chars:
        return text
    return text[:max_chars]


def extract_urls(text: str) -> list[str]:
    return URL_PATTERN.findall(text)


def extract_words(text: str) -> list[str]:
    return WORD_PATTERN.findall(text.lower())


def detect_suspicious_patterns(text: str, urls: list[str] | None = None) -> list[str]:
    lowered = text.lower()
    matches: list[str] = []

    for signal_name, variants in SUSPICIOUS_KEYWORDS.items():
        if any(variant in lowered for variant in variants):
            matches.append(signal_name)

    url_list = urls or extract_urls(text)
    if url_list:
        matches.append("contains_links")

    # Basic domain hygiene check for common scam tricks.
    suspicious_tlds = (".top", ".xyz", ".click", ".vip", ".work", ".loan")
    if any(url.lower().endswith(suspicious_tlds) for url in url_list):
        matches.append("suspicious_domain")

    return sorted(set(matches))
