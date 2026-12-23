import React from "react";

export function RiskBadge({ severity, score }) {
  const sev = (severity || "Low").toLowerCase();
  const cls =
    sev === "critical"
      ? "badge-critical"
      : sev === "high"
      ? "badge-high"
      : sev === "medium"
      ? "badge-medium"
      : "badge-low";
  return (
    <span className={`badge ${cls}`}>
      {severity || "Low"}
      {score !== undefined && score !== null ? ` · ${Math.round(score)}` : ""}
    </span>
  );
}

export function ModeBadge({ mode }) {
  if (mode === "simulation") {
    return <span className="badge badge-sim">SIMULATION</span>;
  }
  return <span className="badge badge-info">LIVE</span>;
}

export function StatusBadge({ status }) {
  const s = (status || "open").toLowerCase();
  const cls =
    s === "resolved"
      ? "badge-low"
      : s === "investigating"
      ? "badge-medium"
      : s === "contained"
      ? "badge-info"
      : "badge-critical";
  return <span className={`badge ${cls}`}>{s.toUpperCase()}</span>;
}

export function RiskBar({ score }) {
  const pct = Math.max(0, Math.min(100, Number(score || 0)));
  const color =
    pct >= 75 ? "#ef4444" : pct >= 50 ? "#f97316" : pct >= 25 ? "#eab308" : "#22c55e";
  return (
    <div style={{ display: "flex", alignItems: "center", gap: 8, minWidth: 100 }}>
      <div className="bar-track">
        <div className="bar-fill" style={{ width: `${pct}%`, background: color }} />
      </div>
      <span className="mono" style={{ fontSize: 12, width: 32, textAlign: "right" }}>
        {Math.round(pct)}
      </span>
    </div>
  );
}
