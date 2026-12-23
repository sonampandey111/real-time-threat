import React, { useState } from "react";
import { Activity, Send, Cpu, HardDrive, Network, Server } from "lucide-react";
import { apiRequest } from "../api";
import { RiskBadge, ModeBadge, RiskBar } from "../components/RiskBadge";

const PRESETS = [
  {
    label: "SQLi Probe",
    data: {
      source_ip: "198.51.100.44",
      method: "GET",
      path: "/api/users?id=1' UNION SELECT username,password FROM users--",
      payload: "' OR 1=1 --",
      user_agent: "sqlmap/1.8",
      status_code: 403,
      bytes_out: 1200,
    },
  },
  {
    label: "XSS Attempt",
    data: {
      source_ip: "198.51.100.88",
      method: "POST",
      path: "/comments",
      payload: "<script>alert(document.cookie)</script>",
      user_agent: "Mozilla/5.0",
      status_code: 400,
      bytes_out: 750,
    },
  },
  {
    label: "Brute Force",
    data: {
      source_ip: "203.0.113.77",
      event_type: "login_failed",
      method: "POST",
      path: "/api/auth/login",
      payload: "{\"user\":\"admin\"}",
      user_agent: "python-requests/2.32",
      status_code: 401,
      failed_logins_60s: 15,
      req_rate_10s: 28,
    },
  },
  {
    label: "Benign Traffic",
    data: {
      source_ip: "10.0.1.24",
      method: "GET",
      path: "/api/health",
      payload: "",
      user_agent: "Mozilla/5.0 Chrome/131",
      status_code: 200,
      bytes_out: 520,
    },
  },
];

export default function LiveMonitor({ events, telemetry, onEventIngested }) {
  const [form, setForm] = useState({
    source_ip: "198.51.100.44",
    method: "GET",
    path: "/api/search?q=test",
    payload: "",
    user_agent: "SentinelTestClient/1.0",
    status_code: 200,
    bytes_out: 640,
    event_type: "http_request",
    source_mode: "live",
  });
  const [threatsOnly, setThreatsOnly] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [lastResult, setLastResult] = useState(null);

  const t = telemetry || {};
  const visible = threatsOnly ? events.filter((e) => e.is_threat) : events;

  const ingest = async (payload) => {
    setSubmitting(true);
    try {
      const res = await apiRequest("/api/events/ingest", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      setLastResult(res.event);
      onEventIngested?.();
    } catch (err) {
      alert(err.message);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div>
      <div className="grid-kpi">
        <div className="card kpi-card">
          <div className="kpi-label">CPU Utilization <Cpu size={16} color="#22d3ee" /></div>
          <div className="kpi-value">{t.cpu_percent ?? 0}%</div>
          <div className="bar-track"><div className="bar-fill" style={{ width: `${t.cpu_percent ?? 0}%`, background: "#22d3ee" }} /></div>
        </div>
        <div className="card kpi-card">
          <div className="kpi-label">Memory Usage <Server size={16} color="#818cf8" /></div>
          <div className="kpi-value">{t.memory_percent ?? 0}%</div>
          <div className="kpi-meta">{t.memory_used_gb ?? 0} / {t.memory_total_gb ?? 0} GB</div>
        </div>
        <div className="card kpi-card">
          <div className="kpi-label">Disk Utilization <HardDrive size={16} color="#eab308" /></div>
          <div className="kpi-value">{t.disk_percent ?? 0}%</div>
          <div className="kpi-meta">{t.os || "Local Host"}</div>
        </div>
        <div className="card kpi-card">
          <div className="kpi-label">Network I/O <Network size={16} color="#22c55e" /></div>
          <div className="kpi-value" style={{ fontSize: 22 }}>{t.active_connections ?? 0} <span style={{ fontSize: 13, color: "var(--text-dim)" }}>conns</span></div>
          <div className="kpi-meta">TX {t.bytes_sent_mb ?? 0} MB · RX {t.bytes_recv_mb ?? 0} MB</div>
        </div>
      </div>

      <div className="card" style={{ marginBottom: 20 }}>
        <div className="card-header">
          <div>
            <div className="card-title"><Send size={15} color="#22d3ee" /> Live Event / Log Ingestion Tester</div>
            <div className="card-subtitle">Send any HTTP/network event through the real IDS + ML + Risk pipeline (<span className="mono">POST /api/events/ingest</span>)</div>
          </div>
          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
            {PRESETS.map((p) => (
              <button
                key={p.label}
                className="btn btn-sm"
                onClick={() => {
                  const next = { ...form, ...p.data, source_mode: "simulation" };
                  setForm(next);
                  ingest(next);
                }}
              >
                Test: {p.label}
              </button>
            ))}
          </div>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            ingest({ ...form, status_code: Number(form.status_code), bytes_out: Number(form.bytes_out) });
          }}
        >
          <div className="form-grid" style={{ marginBottom: 12 }}>
            <div>
              <label className="label">Source IP</label>
              <input className="input mono" value={form.source_ip} onChange={(e) => setForm({ ...form, source_ip: e.target.value })} />
            </div>
            <div>
              <label className="label">Method</label>
              <select className="select" value={form.method} onChange={(e) => setForm({ ...form, method: e.target.value })}>
                <option>GET</option>
                <option>POST</option>
                <option>PUT</option>
                <option>DELETE</option>
                <option>TCP</option>
              </select>
            </div>
            <div>
              <label className="label">Path / Endpoint</label>
              <input className="input mono" value={form.path} onChange={(e) => setForm({ ...form, path: e.target.value })} />
            </div>
            <div>
              <label className="label">User Agent</label>
              <input className="input mono" value={form.user_agent} onChange={(e) => setForm({ ...form, user_agent: e.target.value })} />
            </div>
            <div>
              <label className="label">Payload / Query</label>
              <input className="input mono" value={form.payload} onChange={(e) => setForm({ ...form, payload: e.target.value })} placeholder="Optional body or query string" />
            </div>
            <div style={{ display: "flex", alignItems: "flex-end" }}>
              <button className="btn btn-primary" style={{ width: "100%" }} type="submit" disabled={submitting}>
                {submitting ? "Analyzing..." : "Analyze & Ingest Event"}
              </button>
            </div>
          </div>
        </form>

        {lastResult && (
          <div style={{ padding: 12, borderRadius: 10, background: "rgba(6,10,19,0.7)", border: "1px solid var(--border)", display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 10 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
              <RiskBadge severity={lastResult.severity} score={lastResult.risk_score} />
              <span style={{ fontWeight: 600 }}>{lastResult.category}</span>
              <span style={{ fontSize: 12, color: "var(--text-muted)" }}>{lastResult.reasons?.[0]}</span>
            </div>
            <span className="mono" style={{ fontSize: 11.5, color: "var(--text-dim)" }}>
              ML: {lastResult.ml_analysis?.predicted_class} ({lastResult.ml_analysis?.class_confidence}%) · Anomaly: {lastResult.ml_analysis?.anomaly_score}
            </span>
          </div>
        )}
      </div>

      <div className="card">
        <div className="card-header">
          <div className="card-title"><Activity size={15} color="#22d3ee" /> Real-Time Event Feed ({visible.length})</div>
          <label style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 12.5, color: "var(--text-muted)", cursor: "pointer" }}>
            <input type="checkbox" checked={threatsOnly} onChange={(e) => setThreatsOnly(e.target.checked)} />
            Threats only
          </label>
        </div>
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Mode</th>
                <th>Source IP</th>
                <th>Request</th>
                <th>Category</th>
                <th>ML Class</th>
                <th>Risk Score</th>
              </tr>
            </thead>
            <tbody>
              {visible.slice(0, 60).map((ev) => (
                <tr key={ev.id}>
                  <td className="mono" style={{ fontSize: 11.5, color: "var(--text-dim)", whiteSpace: "nowrap" }}>
                    {new Date(ev.timestamp).toLocaleTimeString()}
                  </td>
                  <td><ModeBadge mode={ev.source_mode} /></td>
                  <td className="mono" style={{ fontSize: 12 }}>{ev.source_ip}</td>
                  <td className="mono" style={{ fontSize: 11.5, maxWidth: 260, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                    {ev.method} {ev.path}
                  </td>
                  <td>
                    <span style={{ fontWeight: ev.is_threat ? 600 : 400, color: ev.is_threat ? "#fca5a5" : "var(--text-muted)" }}>
                      {ev.category}
                    </span>
                    {ev.mitre_id && <span className="mono" style={{ fontSize: 10.5, color: "var(--text-dim)", marginLeft: 5 }}>{ev.mitre_id}</span>}
                  </td>
                  <td style={{ fontSize: 12, color: "var(--text-muted)" }}>
                    {ev.ml_analysis?.predicted_class} ({ev.ml_analysis?.class_confidence ?? 0}%)
                  </td>
                  <td><RiskBar score={ev.risk_score} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
