import React from "react";
import {
  Chart as ChartJS,
  CategoryScale,
  LinearScale,
  BarElement,
  Tooltip,
  Legend,
} from "chart.js";
import { Bar } from "react-chartjs-2";
import { BrainCircuit, Target, ShieldAlert } from "lucide-react";

ChartJS.register(CategoryScale, LinearScale, BarElement, Tooltip, Legend);

export default function Analytics({ summary }) {
  const s = summary || {};
  const cats = Object.entries(s.category_breakdown || {});
  const mitre = Object.entries(s.mitre_tactics || {});
  const topIps = s.top_ips || [];
  const ml = s.model_metrics?.threat_classifier || {};
  const phish = s.model_metrics?.phishing_classifier || {};
  const featImp = Object.entries(ml.feature_importances || {});

  const barOpts = {
    responsive: true,
    maintainAspectRatio: false,
    plugins: { legend: { display: false } },
    scales: {
      x: { ticks: { color: "#94a3b8", font: { size: 11 } }, grid: { color: "rgba(148,163,184,0.06)" } },
      y: { beginAtZero: true, ticks: { color: "#64748b", precision: 0 }, grid: { color: "rgba(148,163,184,0.08)" } },
    },
  };

  return (
    <div>
      <div className="grid-2">
        <div className="card col-6">
          <div className="card-header">
            <div className="card-title"><ShieldAlert size={16} color="#f97316" /> Threat Categories</div>
          </div>
          <div style={{ height: 250 }}>
            <Bar
              data={{
                labels: cats.map(([k]) => k),
                datasets: [{ data: cats.map(([, v]) => v), backgroundColor: "#06b6d4", borderRadius: 6 }],
              }}
              options={barOpts}
            />
          </div>
        </div>

        <div className="card col-6">
          <div className="card-header">
            <div className="card-title"><Target size={16} color="#ef4444" /> Top Attacking Source IPs</div>
          </div>
          <div style={{ height: 250 }}>
            <Bar
              data={{
                labels: topIps.map((x) => x.ip),
                datasets: [{ data: topIps.map((x) => x.count), backgroundColor: "#ef4444", borderRadius: 6 }],
              }}
              options={{ ...barOpts, indexAxis: "y" }}
            />
          </div>
        </div>
      </div>

      <div className="grid-2">
        <div className="card col-7">
          <div className="card-header">
            <div>
              <div className="card-title"><BrainCircuit size={16} color="#818cf8" /> Explainable AI — Feature Importance (RandomForest)</div>
              <div className="card-subtitle">Top telemetry features driving multi-class threat classification</div>
            </div>
          </div>
          <div style={{ height: 260 }}>
            <Bar
              data={{
                labels: featImp.map(([k]) => k),
                datasets: [{ data: featImp.map(([, v]) => v), backgroundColor: "#6366f1", borderRadius: 6 }],
              }}
              options={{ ...barOpts, indexAxis: "y" }}
            />
          </div>
        </div>

        <div className="card col-5">
          <div className="card-header">
            <div className="card-title">ML Model Evaluation Metrics</div>
          </div>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10, marginBottom: 14 }}>
            <div className="card" style={{ padding: 12 }}>
              <div className="card-subtitle">Accuracy</div>
              <div style={{ fontSize: 22, fontWeight: 700, color: "#86efac" }}>
                {ml.accuracy ? `${(ml.accuracy * 100).toFixed(1)}%` : "—"}
              </div>
            </div>
            <div className="card" style={{ padding: 12 }}>
              <div className="card-subtitle">F1 Score</div>
              <div style={{ fontSize: 22, fontWeight: 700, color: "#22d3ee" }}>
                {ml.f1_score ? `${(ml.f1_score * 100).toFixed(1)}%` : "—"}
              </div>
            </div>
            <div className="card" style={{ padding: 12 }}>
              <div className="card-subtitle">Precision</div>
              <div style={{ fontSize: 22, fontWeight: 700 }}>
                {ml.precision ? `${(ml.precision * 100).toFixed(1)}%` : "—"}
              </div>
            </div>
            <div className="card" style={{ padding: 12 }}>
              <div className="card-subtitle">Phishing Model Acc</div>
              <div style={{ fontSize: 22, fontWeight: 700, color: "#a5b4fc" }}>
                {phish.accuracy ? `${(phish.accuracy * 100).toFixed(1)}%` : "—"}
              </div>
            </div>
          </div>

          <div className="card-title" style={{ marginBottom: 8, fontSize: 13 }}>MITRE ATT&CK Coverage</div>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 7 }}>
            {mitre.length === 0 ? (
              <span style={{ fontSize: 12, color: "var(--text-dim)" }}>No mapped techniques yet.</span>
            ) : (
              mitre.map(([id, cnt]) => (
                <span key={id} className="badge badge-info mono">
                  {id} · {cnt}
                </span>
              ))
            )}
          </div>
          <div style={{ marginTop: 14, fontSize: 11.5, color: "var(--text-dim)" }}>
            {s.model_metrics?.training_note}
          </div>
        </div>
      </div>
    </div>
  );
}
