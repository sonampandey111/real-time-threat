"""Comprehensive verification tests for SentinelAI detection engines & FastAPI endpoints."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.analyzers.ids import IntrusionDetector
from app.analyzers.ip_intel import analyze_ip
from app.analyzers.malware import scan_file_bytes
from app.analyzers.phishing import analyze_phishing
from app.auth import create_access_token, decode_access_token, hash_password, verify_password
from app.ml_engine import SentinelMLEngine
from app.reports import build_report_data, render_report_csv, render_report_pdf
from app.risk import compute_composite_risk
from app.storage import SentinelStorage


def run_all_tests() -> None:
    # 1. Auth
    pw_hash = hash_password("Secret@123")
    assert verify_password("Secret@123", pw_hash)
    assert not verify_password("Wrong@123", pw_hash)
    tok = create_access_token({"id": "u1", "email": "a@b.com", "name": "Test", "role": "admin"})
    payload = decode_access_token(tok)
    assert payload is not None and payload["email"] == "a@b.com"

    # 2. ML Engine
    ml = SentinelMLEngine()
    metrics = ml.metrics
    assert metrics["threat_classifier"]["accuracy"] >= 0.85, metrics
    assert metrics["phishing_classifier"]["accuracy"] >= 0.85, metrics

    # 3. IDS Engine
    ids = IntrusionDetector()
    sqli = ids.analyze({
        "source_ip": "198.51.100.44",
        "method": "GET",
        "path": "/api/items?id=1' UNION SELECT username,password FROM users--",
        "payload": "' OR 1=1--",
        "user_agent": "sqlmap/1.8",
        "status_code": 403,
    })
    assert sqli["category"] == "SQL Injection" and sqli["rule_score"] >= 80
    ml_sqli = ml.predict_event(sqli["features"])
    assert ml_sqli["threat_probability"] > 50

    benign = ids.analyze({
        "source_ip": "10.0.1.5",
        "method": "GET",
        "path": "/api/health",
        "user_agent": "Mozilla/5.0 Chrome/131",
        "status_code": 200,
    })
    assert benign["rule_score"] == 0.0

    # 4. Malware Static Scanner
    eicar = scan_file_bytes("invoice.pdf.exe", b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
    assert eicar["verdict"] == "Malicious" and eicar["risk_score"] >= 80
    clean = scan_file_bytes("notes.txt", b"Meeting agenda: quarterly roadmap review.")
    assert clean["verdict"] == "Clean"

    # 5. Phishing Detector
    phish = analyze_phishing(
        ml_engine=ml,
        url="http://paypa1-secure-verify.account-login.xyz/auth?reset=true",
        sender="alerts@gmail.com",
        email_subject="URGENT: Your bank account will be suspended",
        email_body="Click here immediately to verify your identity.",
    )
    assert phish["verdict"] in ("Phishing", "Suspicious") and phish["risk_score"] >= 55

    safe_url = analyze_phishing(ml_engine=ml, url="https://github.com/explore")
    assert safe_url["risk_score"] < 40

    # 6. IP Intel
    bad_ip = analyze_ip("198.51.100.44")
    assert bad_ip["risk_score"] >= 75
    priv_ip = analyze_ip("192.168.1.10")
    assert priv_ip["is_private"] is True

    # 7. Risk Engine
    risk = compute_composite_risk(rule_score=85, ml_confidence=90, anomaly_score=70, ip_reputation=80)
    assert risk["severity"] == "Critical"

    # 8. Storage & Reports (PDF/CSV/JSON)
    store = SentinelStorage()
    rep = build_report_data(store, period="daily")
    assert "summary" in rep
    csv_out = render_report_csv(rep)
    assert "Alert ID" in csv_out
    pdf_bytes = render_report_pdf(rep)
    assert pdf_bytes.startswith(b"%PDF")

    print("ALL SENTINEL-AI CHECKS PASSED!")
    print("Storage engine:", store.engine)
    print("Threat RF accuracy:", metrics["threat_classifier"]["accuracy"])
    print("Phishing LR accuracy:", metrics["phishing_classifier"]["accuracy"])
    print("PDF report bytes:", len(pdf_bytes))


if __name__ == "__main__":
    run_all_tests()
