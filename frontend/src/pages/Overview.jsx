import React from "react";
import {
  Chart as ChartJS,
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  ArcElement,
  Filler,
  Tooltip,
  Legend,
} from "chart.js";
import { Line, Doughnut } from "react-chartjs-2";
import { Activity, ShieldAlert, Siren, Cpu, Ban, BrainCircuit } from "lucide-react";
import { RiskBadge, ModeBadge, RiskBar } from "../components/RiskBadge";

ChartJS.register(CategoryScale, LinearScale, PointElement, LineElement, ArcElement, Filler, Tooltip, Legend);

export default function Overview({ summary, events, telemetry, onSelectAlert, alerts, onNavigate }) {
  const s = summary || {};
  const sev = s.severity_breakdown || { Low: 0, Medium: 0, High: 0, Critical: 0 };
  const timeline = s.timeline || [];

  const lineData = {
    labels: timeline.map((t) => t.label),
    datasets: [
      {
        label: "Total Events",
        data: timeline.map((t) => t.events),
        borderColor: "#22d3ee",
        backgroundColor: "rgba(34, 211, 238, 0.14)",
        tension: 0.38,
        fill: true,
        pointRadius: 2.5,
      },
      {
        label: "Threats Detected",
        data: timeline.map((t) => t.threats),
        borderColor: "#ef4444",
        backgroundColor: "rgba(239, 68, 68, 0.16)",
        tension: 0.38,
        fill: true,
        pointRadius: 2.5,
      },
    ],
  };

  const lineOpts = {
    responsive: true,
    maintainAspectRatio: false,
    plugins: {
      legend: { labels: { color: "#94a3b8", boxWidth: 12, font: { size: 11.5 } } },
    },
    scales: {
      x: { ticks: { color: "#64748b", font: { size: 11 } }, grid: { color: "rgba(148,163,184,0.06)" } },
      y: { beginAtZero: true, ticks: { color: "#64748b", precision: 0 }, grid: { color: "rgba(148,163,184,0.08)" } },
    },
  };

  const donutData = {
    labels: ["Critical", "High", "Medium", "Low"],
    datasets: [
      {
        data: [sev.Critical || 0, sev.High || 0, sev.Medium || 0, sev.Low || 0],
        backgroundColor: ["#ef4444", "#f97316", "#eab308", "#22c55e"],
        borderColor: "#0f172a",
        borderWidth: 3,
      },
    ],
  };

  const modelAcc = s.model_metrics?.threat_classifier?.accuracy
    ? `${(s.model_metrics.threat_classifier.accuracy * 100).toFixed(1)}%`
    : "—";

  const t = telemetry || s.host_telemetry || {};

  return (
    <div>
      <div className="grid-kpi">
        <div className="card kpi-card">
          <div className="kpi-label">Total Monitored Events <Activity size={16} color="#22d3ee" /></div>
          <div className="kpi-value">{s.total_events ?? 0}</div>
          <div className="kpi-meta">Real-time ingestion & baseline telemetry</div>
        </div>
        <div className="card kpi-card">
          <div className="kpi-label">Threats Detected <ShieldAlert size={16} color="#f97316" /></div>
          <div className="kpi-value" style={{ color: "#fdba74" }}>{s.threats_detected ?? 0}</div>
          <div className="kpi-meta">Avg threat risk: {s.avg_threat_risk ?? 0}/100</div>
        </div>
        <div className="card kpi-card">
          <div className="kpi-label">Critical Alerts <Siren size={16} color="#ef4444" /></div>
          <div className="kpi-value" style={{ color: "#fca5a5" }}>{s.critical_alerts ?? 0}</div>
          <div className="kpi-meta">{s.open_alerts ?? 0} open alert(s) awaiting triage</div>
        </div>
        <div className="card kpi-card">
          <div className="kpi-label">Network / Host Health <Cpu size={16} color="#22c55e" /></div>
          <div className="kpi-value" style={{ fontSize: 22, color: "#86efac", paddingTop: 4 }}>
            {t.network_health || "Healthy"}
          </div>
          <div className="kpi-meta">
            CPU {t.cpu_percent ?? 0}% · RAM {t.memory_percent ?? 0}% · {t.active_connections ?? 0} conns
          </div>
        </div>
        <div className="card kpi-card">
          <div className="kpi-label">AI Model Accuracy <BrainCircuit size={16} color="#818cf8" /></div>
          <div className="kpi-value" style={{ color: "#a5b4fc" }}>{modelAcc}</div>
          <div className="kpi-meta">RandomForest + IsolationForest</div>
        </div>
        <div className="card kpi-card">
          <div className="kpi-label">Active Blocked IPs <Ban size={16} color="#22d3ee" /></div>
          <div className="kpi-value">{s.blocked_ips ?? 0}</div>
          <div className="kpi-meta">{s.scans_completed ?? 0} scanner check(s) logged</div>
        </div>
      </div>

      <div className="grid-2">
        <div className="card col-8">
          <div className="card-header">
            <div>
              <div className="card-title">Live Event & Threat Activity (Last 60 min)</div>
              <div className="card-subtitle">5-minute rolling windows aggregated from backend telemetry</div>
            </div>
            <button className="btn btn-sm" onClick={() => onNavigate("analytics")}>Deep Analytics</button>
          </div>
          <div style={{ height: 265 }}>
            <Line data={lineData} options={lineOpts} />
          </div>
        </div>

        <div className="card col-4">
          <div className="card-header">
            <div>
              <div className="card-title">Risk Severity Distribution</div>
              <div className="card-subtitle">Composite 0–100 threat bands</div>
            </div>
          </div>
          <div style={{ height: 220, display: "flex", alignItems: "center", justifyContent: "center" }}>
            <Doughnut
              data={donutData}
              options={{
                responsive: true,
                maintainAspectRatio: false,
                cutout: "66%",
                plugins: { legend: { position: "bottom", labels: { color: "#94a3b8", boxWidth: 11 } } },
              }}
            />
          </div>
        </div>
      </div>

      <div className="grid-2">
        <div className="card col-7">
          <div className="card-header">
            <div className="card-title">Recent High-Priority Alerts</div>
            <button className="btn btn-sm" onClick={() => onNavigate("alerts")}>View All Alerts</button>
          </div>
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Alert</th>
                  <th>Source IP</th>
                  <th>Severity</th>
                  <th>Mode</th>
                </tr>
              </thead>
              <tbody>
                {alerts.slice(0, 6).map((a) => (
                  <tr key={a.id} style={{ cursor: "pointer" }} onClick={() => onSelectAlert(a)}>
                    <td>
                      <div style={{ fontWeight: 500 }}>{a.title}</div>
                      <div className="mono" style={{ fontSize: 11, color: "var(--text-dim)" }}>
                        {a.category} {a.mitre_id ? `· ${a.mitre_id}` : ""}
                      </div>
                    </td>
                    <td className="mono">{a.source_ip}</td>
                    <td><RiskBadge severity={a.severity} score={a.risk_score} /></td>
                    <td><ModeBadge mode={a.source_mode} /></td>
                  </tr>
                ))}
                {alerts.length === 0 && (
                  <tr>
                    <td colSpan={4} style={{ color: "var(--text-dim)", textAlign: "center", padding: 20 }}>
                      No alerts yet. Start Lab Simulation or ingest an event.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="card col-5">
          <div className="card-header">
            <div className="card-title">Live Threat Stream Preview</div>
            <button className="btn btn-sm" onClick={() => onNavigate("monitor")}>Open Monitor</button>
          </div>
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Source</th>
                  <th>Category</th>
                  <th>Risk</th>
                </tr>
              </thead>
              <tbody>
                {events.slice(0, 7).map((ev) => (
                  <tr key={ev.id}>
                    <td className="mono" style={{ fontSize: 11.5 }}>{ev.source_ip}</td>
                    <td>
                      <span style={{ fontSize: 12 }}>{ev.category}</span>
                    </td>
                    <td><RiskBar score={ev.risk_score} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}
