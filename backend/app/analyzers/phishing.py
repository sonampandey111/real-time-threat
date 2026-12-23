"""Phishing URL (ML lexical model + heuristics) & Email header/content analyzer."""
from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlparse

from ..ml_engine import SentinelMLEngine, shannon_entropy
from ..risk import score_to_severity

SUSPICIOUS_TLDS = {".zip", ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click", ".loan", ".work", ".rest", ".mov"}
PHISHING_KEYWORDS = [
    "login", "signin", "verify", "account", "secure", "update", "confirm", "banking",
    "wallet", "password", "reset", "urgent", "suspended", "invoice", "auth", "kyc", "otp",
]
BRAND_LOOKALIKES = [
    ("paypal", r"payp[a4@1]l|pay-pal"),
    ("microsoft", r"micr[o0]s[o0]ft|rnicrosoft|office365-verify"),
    ("google", r"g[o0]{2}gle|google-secure"),
    ("amazon", r"arnaz[o0]n|amaz[o0]n-verify"),
    ("apple", r"app[1l]e-id|ic[1l]oud-verify"),
    ("sbi/bank", r"sbi-kyc|hdfc-update|icici-verify"),
]
EMAIL_URGENCY_RE = re.compile(
    r"(urgent|immediately|24 hours|account (will be )?suspended|verify your identity|click (here|below)|"
    r"unauthorized (login|transaction)|confirm your password|wire transfer|gift card|kyc expired)",
    re.I,
)


def extract_url_features(url: str) -> tuple[dict[str, float], list[str], str]:
    raw = url.strip()
    if not re.match(r"^https?://", raw, re.I):
        raw = "http://" + raw
    parsed = urlparse(raw)
    host = (parsed.hostname or "").lower()

    has_ip = 0.0
    try:
        ipaddress.ip_address(host)
        has_ip = 1.0
    except ValueError:
        pass

    tld = f".{host.split('.')[-1]}" if "." in host else ""
    susp_tld = 1.0 if tld in SUSPICIOUS_TLDS else 0.0
    kw_hits = sum(1 for kw in PHISHING_KEYWORDS if kw in raw.lower())
    subdomains = max(0, len(host.split(".")) - 2) if has_ip == 0 else 0

    features = {
        "url_length": float(len(raw)),
        "hostname_length": float(len(host)),
        "num_dots": float(raw.count(".")),
        "num_hyphens": float(raw.count("-")),
        "num_digits": float(sum(ch.isdigit() for ch in raw)),
        "has_ip_host": has_ip,
        "has_at_symbol": 1.0 if "@" in raw else 0.0,
        "is_https": 1.0 if parsed.scheme == "https" else 0.0,
        "suspicious_tld": susp_tld,
        "url_entropy": round(shannon_entropy(raw), 3),
        "keyword_hits": float(kw_hits),
        "subdomain_depth": float(subdomains),
    }

    reasons: list[str] = []
    if has_ip:
        reasons.append("URL uses a raw IP address instead of a domain name.")
    if features["has_at_symbol"]:
        reasons.append("Contains '@' symbol, commonly used to obscure real destination.")
    if susp_tld:
        reasons.append(f"High-abuse top-level domain detected ({tld}).")
    if not features["is_https"]:
        reasons.append("Insecure HTTP scheme (no TLS encryption).")
    if subdomains >= 3:
        reasons.append(f"Deeply nested subdomains ({subdomains} levels) suggest spoofing.")
    if "xn--" in host:
        reasons.append("Punycode (xn--) detected — possible homoglyph/lookalike attack.")
    if kw_hits >= 2:
        reasons.append(f"Contains {kw_hits} credential/urgency keywords.")

    for brand, pat in BRAND_LOOKALIKES:
        if re.search(pat, host) and not host.endswith(f"{brand}.com"):
            reasons.append(f"Possible brand impersonation targeting '{brand}' in hostname.")

    return features, reasons, host


def analyze_phishing(
    ml_engine: SentinelMLEngine,
    url: str = "",
    email_subject: str = "",
    email_body: str = "",
    sender: str = "",
) -> dict[str, Any]:
    reasons: list[str] = []
    ml_prob = 0.0
    heuristic_score = 0.0
    url_features: dict[str, float] = {}
    extracted_urls: list[str] = []
    drivers: list[dict[str, Any]] = []

    if url.strip():
        extracted_urls.append(url.strip())
    if email_body:
        extracted_urls.extend(re.findall(r"https?://[^\s<>\"']+", email_body)[:5])

    best_url_prob = 0.0
    for candidate in extracted_urls:
        feats, u_reasons, _ = extract_url_features(candidate)
        pred = ml_engine.predict_phishing_url(feats)
        if pred["phishing_probability"] >= best_url_prob:
            best_url_prob = pred["phishing_probability"]
            url_features = feats
            drivers = pred["drivers"]
        reasons.extend(u_reasons)
        if "xn--" in candidate.lower():
            heuristic_score += 28
        if any(re.search(pat, candidate.lower()) for _, pat in BRAND_LOOKALIKES):
            heuristic_score += 26

    ml_prob = best_url_prob

    # Email text & sender analysis
    email_text = f"{email_subject}\n{email_body}".strip()
    if email_text:
        urgency_hits = EMAIL_URGENCY_RE.findall(email_text)
        if urgency_hits:
            heuristic_score += min(48.0, len(urgency_hits) * 16.0)
            reasons.append(f"Found {len(urgency_hits)} social-engineering / urgency phrase(s) in email content.")
        if re.search(r"\.(zip|exe|scr|html|htm|docm|xlsm)\b", email_text, re.I):
            heuristic_score += 24.0
            reasons.append("Mentions a high-risk attachment extension.")

    if sender.strip():
        s_low = sender.lower()
        if any(free in s_low for free in ("@gmail.com", "@yahoo.com", "@outlook.com")) and any(
            corp in email_text.lower() for corp in ("bank", "it support", "hr department", "payroll", "security team")
        ):
            heuristic_score += 28.0
            reasons.append("Corporate/bank urgency claimed from a free webmail sender address.")
        if re.search(r"\.(zip|xyz|top|tk|click)$", s_low):
            heuristic_score += 25.0
            reasons.append("Sender domain uses a high-risk TLD.")

    # Deduplicate reasons cleanly
    unique_reasons = list(dict.fromkeys(reasons))
    risk_score = round(min(100.0, max(ml_prob * 0.72 + heuristic_score * 0.45, heuristic_score * 0.9, ml_prob * 0.92)), 1)
    severity = score_to_severity(risk_score)
    verdict = "Phishing" if risk_score >= 65 else "Suspicious" if risk_score >= 30 else "Safe"

    return {
        "scan_type": "phishing",
        "target": url.strip() or email_subject.strip() or sender.strip() or "Email/URL Check",
        "ml_phishing_probability": ml_prob,
        "heuristic_score": round(min(100.0, heuristic_score), 1),
        "risk_score": risk_score,
        "severity": severity,
        "verdict": verdict,
        "reasons": unique_reasons or ["No strong phishing indicators detected."],
        "ml_drivers": drivers,
        "extracted_urls": list(dict.fromkeys(extracted_urls)),
        "features": url_features,
    }
