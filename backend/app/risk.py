"""Unified 0-100 Risk Scoring Engine with transparent factor breakdown."""
from __future__ import annotations

from typing import Any


def score_to_severity(score: float) -> str:
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Medium"
    return "Low"


def compute_composite_risk(
    rule_score: float = 0.0,
    ml_confidence: float = 0.0,
    anomaly_score: float = 0.0,
    ip_reputation: float = 0.0,
    history_penalty: float = 0.0,
    is_blocked: bool = False,
) -> dict[str, Any]:
    """
    Combine detection signals into a transparent 0-100 risk score.

    Weights reflect SOC best practices:
    - IDS/static rules carry strong precision weight
    - ML probability captures learned threat patterns
    - Unsupervised anomaly score catches novel behavior
    - IP reputation & repeat-offender history amplify risk
    """
    rule_score = max(0.0, min(100.0, rule_score))
    ml_confidence = max(0.0, min(100.0, ml_confidence))
    anomaly_score = max(0.0, min(100.0, anomaly_score))
    ip_reputation = max(0.0, min(100.0, ip_reputation))
    history_penalty = max(0.0, min(25.0, history_penalty))

    weighted = (
        0.42 * rule_score
        + 0.28 * ml_confidence
        + 0.16 * anomaly_score
        + 0.14 * ip_reputation
        + history_penalty
    )

    # Strong deterministic floor so critical signatures are never diluted
    floor = max(rule_score * 0.92, ml_confidence * 0.85 if ml_confidence >= 80 else 0.0)
    final_score = max(weighted, floor)

    if is_blocked:
        final_score = max(final_score, 85.0)

    final_score = round(min(100.0, max(0.0, final_score)), 1)
    severity = score_to_severity(final_score)

    return {
        "risk_score": final_score,
        "severity": severity,
        "factors": {
            "rule_signal": round(rule_score, 1),
            "ml_signal": round(ml_confidence, 1),
            "anomaly_signal": round(anomaly_score, 1),
            "ip_reputation": round(ip_reputation, 1),
            "history_boost": round(history_penalty, 1),
        },
    }
