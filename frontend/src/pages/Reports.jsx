import React, { useEffect, useState } from "react";
import { FileText, Download, FileSpreadsheet, FileJson } from "lucide-react";
import { apiRequest } from "../api";

export default function Reports() {
  const [period, setPeriod] = useState("daily");
  const [report, setReport] = useState(null);
  const [loading, setLoading] = useState(false);

  const loadReport = async (p) => {
    setLoading(true);
    try {
      const data = await apiRequest(`/api/reports/generate?period=${p}&format=json`);
      setReport(data);
    } catch (err) {
      alert(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadReport(period);
  }, [period]);

  const downloadFile = (fmt) => {
    window.open(`/api/reports/generate?period=${period}&format=${fmt}`, "_blank");
  };

  const s = report?.summary || {};

  return (
    <div>
      <div className="card" style={{ marginBottom: 18 }}>
        <div className="card-header" style={{ flexWrap: "wrap" }}>
          <div>
            <div className="card-title"><FileText size={16} color="#22d3ee" /> Executive Security Reports</div>
            <div className="card-subtitle">Live aggregation from monitored events, alerts, scanners, and active blocklist</div>
          </div>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <div className="tabs" style={{ marginBottom: 0 }}>
              {["daily", "weekly", "monthly"].map((p) => (
                <button key={p} className={`tab-btn ${period === p ? "active" : ""}`} onClick={() => setPeriod(p)}>
                  {p.charAt(0).toUpperCase() + p.slice(1)}
                </button>
              ))}
            </div>
            <button className="btn btn-primary btn-sm" onClick={() => downloadFile("pdf")}>
              <Download size={14} /> Export PDF
            </button>
            <button className="btn btn-sm" onClick={() => downloadFile("csv")}>
              <FileSpreadsheet size={14} /> CSV
            </button>
            <button className="btn btn-sm" onClick={() => downloadFile("json")}>
              <FileJson size={14} /> JSON
            </button>
          </div>
        </div>

        {loading || !report ? (
          <div style={{ padding: 24, color: "var(--text-dim)" }}>Generating {period} report...</div>
        ) : (
          <div>
            <div className="grid-kpi" style={{ marginBottom: 18 }}>
              <div className="card" style={{ padding: 14 }}>
                <div className="card-subtitle">Total Events</div>
                <div className="kpi-value" style={{ fontSize: 24 }}>{s.total_events}</div>
                <div className="kpi-meta">{s.live_events} live · {s.simulated_events} simulated</div>
              </div>
              <div className="card" style={{ padding: 14 }}>
                <div className="card-subtitle">Threats Detected</div>
                <div className="kpi-value" style={{ fontSize: 24, color: "#fdba74" }}>{s.threats_detected}</div>
                <div className="kpi-meta">Avg risk {s.average_threat_risk}/100</div>
              </div>
              <div className="card" style={{ padding: 14 }}>
                <div className="card-subtitle">Alerts Generated</div>
                <div className="kpi-value" style={{ fontSize: 24, color: "#fca5a5" }}>{s.alerts_generated}</div>
                <div className="kpi-meta">{s.open_alerts} still open</div>
              </div>
              <div className="card" style={{ padding: 14 }}>
                <div className="card-subtitle">Blocked IPs</div>
                <div className="kpi-value" style={{ fontSize: 24 }}>{s.active_blocked_ips}</div>
                <div className="kpi-meta">{s.scans_recorded} scanner logs</div>
              </div>
            </div>

            <div className="card" style={{ padding: 16 }}>
              <div className="card-title" style={{ marginBottom: 8 }}>Automated Security Recommendations</div>
              <ul style={{ margin: 0, paddingLeft: 18, color: "var(--text-muted)" }}>
                {(report.recommendations || []).map((r, i) => (
                  <li key={i} style={{ marginBottom: 6 }}>{r}</li>
                ))}
              </ul>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
