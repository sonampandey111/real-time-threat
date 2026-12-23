"""AI Security Copilot: grounded in live telemetry & alerts, with optional Gemini API integration."""
from __future__ import annotations

import json
import urllib.request
from typing import Any

from .config import GEMINI_API_KEY
from .storage import SentinelStorage

PLAYBOOKS = {
    "sql injection": (
        "**Remediation Playbook — SQL Injection (MITRE T1190)**\n"
        "1. Immediately isolate or rate-limit the source IP.\n"
        "2. Replace string-concatenated queries with parameterized prepared statements / ORM bindings.\n"
        "3. Apply strict allow-list input validation and least-privilege DB user permissions.\n"
        "4. Review application & DB audit logs for unauthorized `SELECT` / schema reads."
    ),
    "xss": (
        "**Remediation Playbook — Cross-Site Scripting (MITRE T1189)**\n"
        "1. Context-encode all untrusted output before rendering in HTML/JS.\n"
        "2. Enforce a strict `Content-Security-Policy` (CSP) blocking inline scripts.\n"
        "3. Set `HttpOnly`, `Secure`, and `SameSite=Lax/Strict` on session cookies."
    ),
    "brute force": (
        "**Remediation Playbook — Brute Force (MITRE T1110)**\n"
        "1. Block offending source IP temporarily and revoke suspicious sessions.\n"
        "2. Enable MFA (TOTP/Passkeys) and progressive account lockouts.\n"
        "3. Add per-IP + per-account rate limiting on `/auth/login`."
    ),
    "port scan": (
        "**Remediation Playbook — Port Scan / Recon (MITRE T1046)**\n"
        "1. Restrict exposed ports using firewall default-deny rules.\n"
        "2. Move admin services (SSH/RDP/DB) behind VPN or zero-trust access.\n"
        "3. Correlate scan IP against follow-up exploitation attempts."
    ),
    "ddos": (
        "**Remediation Playbook — DDoS / Flood (MITRE T1498)**\n"
        "1. Activate CDN/WAF rate-limiting and challenge rules.\n"
        "2. Block top high-velocity source IPs at the edge firewall.\n"
        "3. Scale stateless frontends and protect downstream DB pools."
    ),
    "data exfiltration": (
        "**Remediation Playbook — Data Exfiltration (MITRE T1041)**\n"
        "1. Freeze compromised user tokens/API keys immediately.\n"
        "2. Audit outbound transfer volume, destination ASN, and export endpoints.\n"
        "3. Apply DLP alerts and egress allow-lists on production workloads."
    ),
    "phishing": (
        "**Remediation Playbook — Phishing (MITRE T1566)**\n"
        "1. Do not click links or open attachments; quarantine matching emails.\n"
        "2. Reset credentials and revoke active sessions if any user interacted.\n"
        "3. Verify SPF, DKIM, and DMARC enforcement for your sending domains."
    ),
    "malware": (
        "**Remediation Playbook — Malware Artifact (MITRE T1204)**\n"
        "1. Quarantine the file without executing it; preserve SHA-256 hash for hunting.\n"
        "2. Search endpoints for matching hash, persistence keys, or C2 callbacks.\n"
        "3. Run full EDR/antivirus scan on affected hosts."
    ),
}


def _ask_gemini(prompt: str, context: str) -> str | None:
    if not GEMINI_API_KEY:
        return None
    try:
        url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key={GEMINI_API_KEY}"
        body = json.dumps(
            {
                "contents": [
                    {
                        "parts": [
                            {
                                "text": (
                                    "You are SentinelAI Security Copilot, a concise defensive SOC analyst assistant. "
                                    "Answer strictly using the live telemetry context below and sound cybersecurity guidance.\n\n"
                                    f"LIVE CONTEXT:\n{context}\n\nUSER QUESTION: {prompt}"
                                )
                            }
                        ]
                    }
                ]
            }
        ).encode("utf-8")
        req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=8) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return data["candidates"][0]["content"]["parts"][0]["text"]
    except Exception:
        return None


def answer_copilot(question: str, storage: SentinelStorage) -> dict[str, Any]:
    summary = storage.get_summary_metrics()
    recent_alerts = storage.list_alerts(limit=5)
    top_ip_txt = ", ".join(f"{x['ip']} ({x['count']})" for x in summary["top_ips"][:5]) or "None"
    top_cat_txt = ", ".join(f"{k}: {v}" for k, v in list(summary["category_breakdown"].items())[:5]) or "None"

    context = (
        f"Total events: {summary['total_events']}, Threats: {summary['threats_detected']}, "
        f"Critical alerts: {summary['critical_alerts']}, Open alerts: {summary['open_alerts']}, "
        f"Blocked IPs: {summary['blocked_ips']}, Avg risk: {summary['avg_threat_risk']}. "
        f"Top categories: {top_cat_txt}. Top source IPs: {top_ip_txt}. "
        f"Latest alert: {recent_alerts[0]['title'] if recent_alerts else 'None'}."
    )

    llm_answer = _ask_gemini(question, context)
    if llm_answer:
        return {"answer": llm_answer, "mode": "gemini-live", "context_snapshot": summary}

    q = question.lower()
    for key, playbook in PLAYBOOKS.items():
        if key in q or (key == "sql injection" and "sqli" in q) or (key == "ddos" and "flood" in q):
            return {
                "answer": f"{playbook}\n\n**Current Exposure:** {summary['category_breakdown'].get(key.title(), 0)} matching event(s) in recent telemetry.",
                "mode": "local-soc-grounded",
                "context_snapshot": summary,
            }

    if any(w in q for w in ("summary", "status", "overview", "report", "happening", "kya")):
        lines = [
            "### Live SOC Status Summary",
            f"- **Monitored Events:** {summary['total_events']} ({summary['threats_detected']} flagged as threats)",
            f"- **Open Alerts:** {summary['open_alerts']} ({summary['critical_alerts']} Critical)",
            f"- **Blocked IPs:** {summary['blocked_ips']} | **Average Threat Risk:** {summary['avg_threat_risk']}/100",
            f"- **Top Categories:** {top_cat_txt}",
            f"- **Top Source IPs:** {top_ip_txt}",
        ]
        if recent_alerts:
            a = recent_alerts[0]
            lines.append(
                f"\n**Highest-Priority Recent Alert:** `{a['severity']}` — {a['title']} from `{a['source_ip']}` (Risk {a['risk_score']}/100)."
            )
        return {"answer": "\n".join(lines), "mode": "local-soc-grounded", "context_snapshot": summary}

    if any(w in q for w in ("ip", "attacker", "block", "top")):
        if not summary["top_ips"]:
            return {"answer": "No hostile source IPs recorded yet. Start monitoring or ingest events first.", "mode": "local-soc-grounded", "context_snapshot": summary}
        rows = "\n".join(f"- `{x['ip']}` — {x['count']} threat event(s)" for x in summary["top_ips"][:5])
        return {
            "answer": f"### Top Flagged Source IPs\n{rows}\n\nYou can inspect any IP in the **Scanners → IP Threat Intel** tab or block it directly from **Alerts**.",
            "mode": "local-soc-grounded",
            "context_snapshot": summary,
        }

    return {
        "answer": (
            f"Currently tracking **{summary['total_events']}** events, **{summary['threats_detected']}** threats, and "
            f"**{summary['critical_alerts']}** active Critical alerts (Top threat types: {top_cat_txt}).\n\n"
            "Try asking me:\n"
            "- *\"Give me a live SOC status summary\"*\n"
            "- *\"Who are the top attacking IPs?\"*\n"
            "- *\"How do I remediate SQL Injection / Brute Force / XSS / Phishing / Malware?\"*\n\n"
            "*(Tip: Set `GEMINI_API_KEY` in the backend environment to upgrade Copilot to live generative LLM analysis.)*"
        ),
        "mode": "local-soc-grounded",
        "context_snapshot": summary,
    }
