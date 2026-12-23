"""Security Report Generator (Daily / Weekly / Monthly) supporting JSON, CSV, and ReportLab PDF."""
from __future__ import annotations

import csv
import io
from datetime import datetime, timezone
from typing import Any

from .storage import SentinelStorage

PERIOD_DAYS = {"daily": 1, "weekly": 7, "monthly": 30}


def build_report_data(storage: SentinelStorage, period: str = "daily") -> dict[str, Any]:
    period_key = period.lower() if period.lower() in PERIOD_DAYS else "daily"
    days = PERIOD_DAYS[period_key]
    events = storage.get_events_since(days=days)
    alerts = storage.get_alerts_since(days=days)
    scans = storage.list_scans(limit=100)
    blocklist = storage.list_blocklist()

    threats = [e for e in events if e.get("is_threat")]
    sev_counts = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    cat_counts: dict[str, int] = {}
    ip_counts: dict[str, int] = {}
    mitre_counts: dict[str, int] = {}

    for e in threats:
        sev = e.get("severity", "Low")
        if sev in sev_counts:
            sev_counts[sev] += 1
        cat = e.get("category") or "Suspicious"
        cat_counts[cat] = cat_counts.get(cat, 0) + 1
        ip = e.get("source_ip") or "unknown"
        ip_counts[ip] = ip_counts.get(ip, 0) + 1
        if e.get("mitre_id"):
            mitre_counts[e["mitre_id"]] = mitre_counts.get(e["mitre_id"], 0) + 1

    avg_risk = round(sum(float(e.get("risk_score") or 0) for e in threats) / len(threats), 1) if threats else 0.0
    sim_count = sum(1 for e in events if e.get("source_mode") == "simulation")
    live_count = len(events) - sim_count

    recommendations = []
    if sev_counts["Critical"] > 0:
        recommendations.append("Immediately triage Critical alerts and verify containment for Repeat-Offender IPs.")
    if cat_counts.get("Brute Force", 0) > 0:
        recommendations.append("Enforce MFA, account lockout policies, and stricter login rate limiting.")
    if cat_counts.get("SQL Injection", 0) > 0 or cat_counts.get("XSS Attack", 0) > 0:
        recommendations.append("Audit parameterized queries, CSP headers, and deploy WAF signature blocking.")
    if cat_counts.get("Data Exfiltration", 0) > 0:
        recommendations.append("Inspect outbound egress ACLs and large export endpoints for unauthorized access.")
    if not recommendations:
        recommendations.append("Maintain continuous monitoring and keep threat-intelligence feeds updated.")

    return {
        "title": f"SentinelAI {period_key.capitalize()} Security Report",
        "period": period_key,
        "window_days": days,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "storage_engine": storage.engine,
        "summary": {
            "total_events": len(events),
            "live_events": live_count,
            "simulated_events": sim_count,
            "threats_detected": len(threats),
            "alerts_generated": len(alerts),
            "open_alerts": sum(1 for a in alerts if a.get("status") == "open"),
            "active_blocked_ips": len(blocklist),
            "scans_recorded": len(scans),
            "average_threat_risk": avg_risk,
        },
        "severity_breakdown": sev_counts,
        "top_categories": sorted(cat_counts.items(), key=lambda x: x[1], reverse=True)[:10],
        "top_source_ips": sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)[:10],
        "mitre_techniques": sorted(mitre_counts.items(), key=lambda x: x[1], reverse=True)[:10],
        "recent_alerts": alerts[:25],
        "recommendations": recommendations,
    }


def render_report_csv(report: dict[str, Any]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Alert ID", "Timestamp", "Severity", "Risk Score", "Category", "MITRE", "Source IP", "Status", "Mode", "Title"])
    for a in report.get("recent_alerts", []):
        writer.writerow([
            a.get("id", ""),
            a.get("timestamp", ""),
            a.get("severity", ""),
            a.get("risk_score", ""),
            a.get("category", ""),
            a.get("mitre_id", ""),
            a.get("source_ip", ""),
            a.get("status", ""),
            a.get("source_mode", ""),
            a.get("title", ""),
        ])
    return buf.getvalue()


def render_report_pdf(report: dict[str, Any]) -> bytes:
    """Generate a clean executive SOC PDF report using ReportLab."""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import cm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=1.8 * cm, rightMargin=1.8 * cm, topMargin=1.8 * cm, bottomMargin=1.8 * cm)
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("TitleDark", parent=styles["Heading1"], textColor=colors.HexColor("#0f172a"), fontSize=18, spaceAfter=6)
    h2_style = ParagraphStyle("H2Dark", parent=styles["Heading2"], textColor=colors.HexColor("#0e7490"), fontSize=12, spaceBefore=12, spaceAfter=6)
    meta_style = ParagraphStyle("Meta", parent=styles["Normal"], textColor=colors.HexColor("#475569"), fontSize=9, spaceAfter=10)

    story = [
        Paragraph(report["title"], title_style),
        Paragraph(
            f"Generated: {report['generated_at']}  |  Window: Last {report['window_days']} day(s)  |  Storage: {report['storage_engine'].upper()}",
            meta_style,
        ),
        Paragraph("Executive Summary", h2_style),
    ]

    s = report["summary"]
    kpi_data = [
        ["Metric", "Value", "Metric", "Value"],
        ["Total Events", str(s["total_events"]), "Threats Detected", str(s["threats_detected"])],
        ["Live Events", str(s["live_events"]), "Simulated Events", str(s["simulated_events"])],
        ["Alerts Generated", str(s["alerts_generated"]), "Open Alerts", str(s["open_alerts"])],
        ["Blocked IPs", str(s["active_blocked_ips"]), "Avg Threat Risk", f"{s['average_threat_risk']}/100"],
    ]
    kpi_table = Table(kpi_data, colWidths=[4.2 * cm, 4.0 * cm, 4.2 * cm, 4.0 * cm])
    kpi_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#f8fafc")),
                ("PADDING", (0, 0), (-1, -1), 6),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
            ]
        )
    )
    story.append(kpi_table)

    story.append(Paragraph("Severity Breakdown", h2_style))
    sev = report["severity_breakdown"]
    sev_table = Table(
        [["Low", "Medium", "High", "Critical"], [str(sev["Low"]), str(sev["Medium"]), str(sev["High"]), str(sev["Critical"])]],
        colWidths=[4.1 * cm] * 4,
    )
    sev_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(sev_table)

    if report["top_categories"]:
        story.append(Paragraph("Top Threat Categories", h2_style))
        cat_rows = [["Category", "Events"]] + [[str(k), str(v)] for k, v in report["top_categories"]]
        cat_table = Table(cat_rows, colWidths=[11 * cm, 5.4 * cm])
        cat_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0e7490")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                    ("PADDING", (0, 0), (-1, -1), 5),
                    ("FONTSIZE", (0, 0), (-1, -1), 9),
                ]
            )
        )
        story.append(cat_table)

    if report["recent_alerts"]:
        story.append(Paragraph("Recent Security Alerts (Top 12)", h2_style))
        alert_rows = [["Severity", "Risk", "Category", "Source IP", "Status"]]
        for a in report["recent_alerts"][:12]:
            alert_rows.append([
                str(a.get("severity", "")),
                str(a.get("risk_score", "")),
                str(a.get("category", "")),
                str(a.get("source_ip", "")),
                str(a.get("status", "")),
            ])
        al_table = Table(alert_rows, colWidths=[2.6 * cm, 2.0 * cm, 4.8 * cm, 4.2 * cm, 2.8 * cm])
        al_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(al_table)

    story.append(Paragraph("Recommended Actions", h2_style))
    for idx, rec in enumerate(report["recommendations"], 1):
        story.append(Paragraph(f"{idx}. {rec}", styles["Normal"]))
        story.append(Spacer(1, 3))

    doc.build(story)
    return buf.getvalue()
