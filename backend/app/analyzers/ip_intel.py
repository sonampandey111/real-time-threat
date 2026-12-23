"""IP Threat Intelligence analyzer with local curated intel, history correlation, and optional AbuseIPDB."""
from __future__ import annotations

import ipaddress
import json
import urllib.request
from typing import Any

from ..config import ABUSEIPDB_API_KEY
from ..risk import score_to_severity

# Curated local demo/documentation threat-intel ranges (RFC 5737 test nets + sample indicators)
# NOTE: Clearly labeled as local threat-intel rules; live reputation uses ABUSEIPDB_API_KEY when configured.
LOCAL_INTEL_DB: dict[str, dict[str, Any]] = {
    "185.220.101.1": {"category": "Tor Exit Node", "confidence": 72, "country": "DE", "asn": "AS205100"},
    "185.220.101.42": {"category": "Tor Exit / Scanner", "confidence": 78, "country": "DE", "asn": "AS205100"},
    "198.51.100.44": {"category": "Lab Attack Simulator IP (TEST-NET-2)", "confidence": 88, "country": "LAB", "asn": "RFC5737"},
    "203.0.113.77": {"category": "Lab Brute-Force Source (TEST-NET-3)", "confidence": 85, "country": "LAB", "asn": "RFC5737"},
    "203.0.113.199": {"category": "Lab Exfil Endpoint (TEST-NET-3)", "confidence": 92, "country": "LAB", "asn": "RFC5737"},
    "192.0.2.55": {"category": "Lab Port Scanner (TEST-NET-1)", "confidence": 79, "country": "LAB", "asn": "RFC5737"},
    "45.155.205.233": {"category": "Known Mass Scanner Range", "confidence": 81, "country": "RU", "asn": "AS210644"},
    "89.248.165.146": {"category": "Internet-Wide Scanner", "confidence": 74, "country": "NL", "asn": "AS202425"},
}


def _query_abuseipdb(ip: str) -> dict[str, Any] | None:
    if not ABUSEIPDB_API_KEY:
        return None
    try:
        url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90"
        req = urllib.request.Request(url, headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=4) as resp:
            data = json.loads(resp.read().decode("utf-8")).get("data", {})
            return {
                "abuse_confidence_score": int(data.get("abuseConfidenceScore") or 0),
                "country_code": data.get("countryCode"),
                "isp": data.get("isp"),
                "usage_type": data.get("usageType"),
                "total_reports": int(data.get("totalReports") or 0),
                "source": "AbuseIPDB Live API",
            }
    except Exception:
        return None


def analyze_ip(ip_str: str, db_stats: dict[str, Any] | None = None, is_blocked: bool = False) -> dict[str, Any]:
    ip_clean = ip_str.strip()
    try:
        ip_obj = ipaddress.ip_address(ip_clean)
    except ValueError:
        return {
            "scan_type": "ip_intel",
            "target": ip_clean,
            "valid": False,
            "error": "Invalid IPv4/IPv6 address format.",
            "risk_score": 0,
            "severity": "Low",
        }

    is_private = ip_obj.is_private
    is_loopback = ip_obj.is_loopback
    is_reserved = ip_obj.is_reserved or ip_obj.is_multicast

    intel = LOCAL_INTEL_DB.get(ip_clean)
    external = None if (is_private or is_loopback) else _query_abuseipdb(ip_clean)

    reasons: list[str] = []
    score = 0.0

    if is_blocked:
        score = max(score, 90.0)
        reasons.append("IP is currently on the active SentinelAI blocklist.")

    if intel:
        score = max(score, float(intel["confidence"]))
        reasons.append(f"Matched local threat-intel feed: {intel['category']} ({intel['asn']}).")

    if external:
        score = max(score, float(external["abuse_confidence_score"]))
        reasons.append(
            f"AbuseIPDB reports {external['abuse_confidence_score']}% abuse confidence "
            f"({external['total_reports']} reports, ISP: {external['isp']})."
        )

    db_stats = db_stats or {}
    threats = int(db_stats.get("threat_events") or 0)
    critical = int(db_stats.get("critical_events") or 0)
    if threats > 0:
        hist_boost = min(40.0, threats * 6.0 + critical * 12.0)
        score = min(100.0, max(score, 25.0) + hist_boost * 0.5)
        reasons.append(f"Correlated with {threats} threat event(s) ({critical} critical) in local telemetry.")

    if is_loopback:
        reasons.append("Loopback address (localhost).")
    elif is_private:
        reasons.append("RFC1918 private internal network address.")
    elif not reasons:
        reasons.append("No malicious indicators found in local threat intel or telemetry history.")

    risk_score = round(min(100.0, score), 1)
    severity = score_to_severity(risk_score)
    verdict = "Malicious" if risk_score >= 70 else "Suspicious" if risk_score >= 30 else "Clean"

    return {
        "scan_type": "ip_intel",
        "target": ip_clean,
        "valid": True,
        "version": f"IPv{ip_obj.version}",
        "is_private": is_private,
        "is_loopback": is_loopback,
        "is_reserved": is_reserved,
        "is_blocked": is_blocked,
        "country": (external or {}).get("country_code") or (intel or {}).get("country") or ("LOCAL" if is_private else "UNKNOWN"),
        "asn": (intel or {}).get("asn") or (external or {}).get("isp") or ("Internal Network" if is_private else "N/A"),
        "intel_category": (intel or {}).get("category") or (external or {}).get("usage_type") or "Unclassified",
        "external_api": "AbuseIPDB" if external else ("Configured (offline/err)" if ABUSEIPDB_API_KEY and not is_private else "Not configured (using local intel)"),
        "telemetry_history": db_stats,
        "risk_score": risk_score,
        "severity": severity,
        "verdict": verdict,
        "reasons": reasons,
    }
