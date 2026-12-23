"""Intrusion Detection System (IDS) signature engine + sliding-window behavioral trackers."""
from __future__ import annotations

import re
import threading
import time
from collections import defaultdict, deque
from typing import Any

from ..ml_engine import shannon_entropy

SQLI_PATTERNS = [
    re.compile(r"(\bunion\b\s+\bselect\b|\bselect\b.+\bfrom\b|\binformation_schema\b)", re.I),
    re.compile(r"(\bor\b\s+1\s*=\s*1|\band\b\s+1\s*=\s*1|'\s*or\s*'|\"?\s*or\s*\"?1\"?=\"?1)", re.I),
    re.compile(r"(;\s*(drop|delete|insert|update|alter|exec)\b|\bsleep\s*\(|\bbenchmark\s*\(|--|/\*)", re.I),
]

XSS_PATTERNS = [
    re.compile(r"<\s*script[^>]*>", re.I),
    re.compile(r"javascript\s*:", re.I),
    re.compile(r"\bon(error|load|click|mouseover|focus)\s*=", re.I),
    re.compile(r"(document\.cookie|eval\s*\(|alert\s*\(|<\s*iframe|<\s*svg[^>]+onload)", re.I),
]

PATH_TRAVERSAL_PATTERNS = [
    re.compile(r"(\.\./|\.\.\\|%2e%2e%2f|%2e%2e\\|/etc/passwd|/etc/shadow|windows\\system32|boot\.ini)", re.I),
]

CMD_INJECTION_PATTERNS = [
    re.compile(r"(;|\||&&|\$\()\s*(whoami|cat\s+|id\b|curl\s+|wget\s+|nc\s+|bash\s+-i|powershell|cmd\.exe)", re.I),
]

SCANNER_UA_PATTERNS = re.compile(
    r"(sqlmap|nikto|nmap|masscan|acunetix|nessus|dirbuster|gobuster|wfuzz|metasploit|hydra|zgrab)",
    re.I,
)


class IntrusionDetector:
    """Real-time IDS combining signature matching and sliding-window velocity detection."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._req_times: dict[str, deque[float]] = defaultdict(deque)
        self._failed_logins: dict[str, deque[float]] = defaultdict(deque)
        self._ports_seen: dict[str, deque[tuple[float, int]]] = defaultdict(deque)

    def _prune(self, dq: deque, cutoff: float, is_tuple: bool = False) -> None:
        while dq:
            ts = dq[0][0] if is_tuple else dq[0]
            if ts < cutoff:
                dq.popleft()
            else:
                break

    def analyze(self, event: dict[str, Any]) -> dict[str, Any]:
        now = time.time()
        ip = str(event.get("source_ip") or "0.0.0.0")
        path = str(event.get("path") or "/")
        payload = str(event.get("payload") or "")
        user_agent = str(event.get("user_agent") or "")
        status_code = int(event.get("status_code") or 200)
        method = str(event.get("method") or "GET").upper()
        bytes_out = float(event.get("bytes_out") or 0.0)
        dest_port = int(event.get("dest_port") or 443)
        event_type = str(event.get("event_type") or "http_request")

        combined_text = f"{path} {payload} {user_agent}"

        # Track sliding-window velocity per IP
        with self._lock:
            rt = self._req_times[ip]
            rt.append(now)
            self._prune(rt, now - 10.0)
            req_rate_10s = len(rt)

            fl = self._failed_logins[ip]
            if event_type in ("login_failed", "ssh_failed") or (status_code in (401, 403) and "login" in path.lower()):
                fl.append(now)
            self._prune(fl, now - 60.0)
            failed_logins_60s = len(fl)

            ps = self._ports_seen[ip]
            ps.append((now, dest_port))
            self._prune(ps, now - 60.0, is_tuple=True)
            unique_ports_60s = len({p for _, p in ps})

        # Allow explicit event telemetry overrides (e.g., from upstream collectors or safe lab simulator)
        req_rate_10s = max(req_rate_10s, int(event.get("req_rate_10s") or 0))
        failed_logins_60s = max(failed_logins_60s, int(event.get("failed_logins_60s") or 0))
        unique_ports_60s = max(unique_ports_60s, int(event.get("unique_ports_60s") or 0))

        matches: list[dict[str, Any]] = []
        rule_score = 0.0
        category = "Normal"
        mitre_id = None

        sqli_hits = sum(1 for p in SQLI_PATTERNS if p.search(combined_text))
        if sqli_hits > 0:
            matches.append({"rule": "SQL_INJECTION_SIGNATURE", "detail": "Detected SQL injection syntax in request", "mitre": "T1190"})
            rule_score = max(rule_score, 84.0 + min(12.0, sqli_hits * 4))
            category = "SQL Injection"
            mitre_id = "T1190"

        xss_hits = sum(1 for p in XSS_PATTERNS if p.search(combined_text))
        if xss_hits > 0:
            matches.append({"rule": "XSS_PAYLOAD_SIGNATURE", "detail": "Detected script/event handler XSS vector", "mitre": "T1189"})
            if rule_score < 76:
                category = "XSS Attack"
                mitre_id = "T1189"
            rule_score = max(rule_score, 76.0 + min(12.0, xss_hits * 4))

        if any(p.search(combined_text) for p in PATH_TRAVERSAL_PATTERNS):
            matches.append({"rule": "PATH_TRAVERSAL", "detail": "Attempted directory traversal or sensitive file read", "mitre": "T1083"})
            if rule_score < 80:
                category = "Path Traversal"
                mitre_id = "T1083"
            rule_score = max(rule_score, 82.0)

        if any(p.search(combined_text) for p in CMD_INJECTION_PATTERNS):
            matches.append({"rule": "COMMAND_INJECTION", "detail": "Detected OS command chaining/execution pattern", "mitre": "T1059"})
            category = "Command Injection"
            mitre_id = "T1059"
            rule_score = max(rule_score, 92.0)

        if SCANNER_UA_PATTERNS.search(user_agent):
            matches.append({"rule": "SECURITY_SCANNER_UA", "detail": f"Automated scanner user-agent detected: {user_agent[:60]}", "mitre": "T1595"})
            if rule_score < 58:
                category = "Reconnaissance"
                mitre_id = "T1595"
            rule_score = max(rule_score, 62.0)

        if failed_logins_60s >= 5:
            matches.append({"rule": "BRUTE_FORCE_BURST", "detail": f"{failed_logins_60s} failed auth attempts in 60s", "mitre": "T1110"})
            if rule_score < 78:
                category = "Brute Force"
                mitre_id = "T1110"
            rule_score = max(rule_score, min(95.0, 68.0 + failed_logins_60s * 2.2))

        if unique_ports_60s >= 8:
            matches.append({"rule": "PORT_SCAN_BEHAVIOR", "detail": f"{unique_ports_60s} unique destination ports touched in 60s", "mitre": "T1046"})
            if rule_score < 70:
                category = "Port Scan"
                mitre_id = "T1046"
            rule_score = max(rule_score, min(88.0, 58.0 + unique_ports_60s * 1.4))

        if req_rate_10s >= 60:
            matches.append({"rule": "HIGH_REQUEST_FLOOD", "detail": f"{req_rate_10s} requests in 10s window (potential DoS)", "mitre": "T1498"})
            if rule_score < 82:
                category = "DDoS / Flood"
                mitre_id = "T1498"
            rule_score = max(rule_score, min(96.0, 70.0 + req_rate_10s * 0.2))

        bytes_out_kb = bytes_out / 1024.0
        if bytes_out_kb >= 800:
            matches.append({"rule": "LARGE_DATA_EGRESS", "detail": f"Unusual outbound transfer: {bytes_out_kb:.1f} KB", "mitre": "T1041"})
            if rule_score < 74:
                category = "Data Exfiltration"
                mitre_id = "T1041"
            rule_score = max(rule_score, min(92.0, 62.0 + bytes_out_kb / 80.0))

        # Extract ML feature vector
        special_chars = sum(1 for c in combined_text if c in "'\"<>;|&(){}$`\\=")
        special_ratio = special_chars / max(1, len(combined_text))
        features = {
            "req_rate_10s": float(req_rate_10s),
            "failed_logins_60s": float(failed_logins_60s),
            "payload_entropy": round(shannon_entropy(payload or path), 3),
            "special_char_ratio": round(special_ratio, 4),
            "path_depth": float(max(1, path.count("/"))),
            "bytes_out_kb": round(bytes_out_kb, 2),
            "status_error_flag": 1.0 if status_code >= 400 else 0.0,
            "unique_ports_60s": float(unique_ports_60s),
            "sqli_keyword_hits": float(sqli_hits),
            "xss_keyword_hits": float(xss_hits),
        }

        return {
            "matches": matches,
            "rule_score": round(rule_score, 1),
            "category": category,
            "mitre_id": mitre_id,
            "method": method,
            "features": features,
        }
