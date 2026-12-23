import React, { useState } from "react";
import { X, Ban, CheckCircle2, Search, MessageSquarePlus } from "lucide-react";
import { RiskBadge, ModeBadge, StatusBadge, RiskBar } from "./RiskBadge";

export default function AlertDrawer({ alert, onClose, onUpdateStatus, onBlockIP }) {
  const [note, setNote] = useState("");
  if (!alert) return null;

  const submitNote = async (e) => {
    e.preventDefault();
    if (!note.trim()) return;
    await onUpdateStatus(alert.id, alert.status, note.trim());
    setNote("");
  };

  return (
    <div className="drawer-backdrop" onClick={onClose}>
      <div className="drawer" onClick={(e) => e.stopPropagation()}>
        <div className="card-header">
          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <RiskBadge severity={alert.severity} score={alert.risk_score} />
            <StatusBadge status={alert.status} />
            <ModeBadge mode={alert.source_mode} />
          </div>
          <button className="btn btn-sm" onClick={onClose}>
            <X size={15} />
          </button>
        </div>

        <h3 style={{ margin: "0 0 6px", fontSize: 17 }}>{alert.title}</h3>
        <div className="mono" style={{ fontSize: 12, color: "var(--text-dim)", marginBottom: 16 }}>
          {alert.timestamp} · Source: {alert.source_ip}
          {alert.mitre_id ? ` · MITRE ${alert.mitre_id}` : ""}
        </div>

        <div className="card" style={{ marginBottom: 14, padding: 14 }}>
          <div className="card-title" style={{ marginBottom: 10 }}>Composite Risk Breakdown</div>
          <RiskBar score={alert.risk_score} />
          {alert.risk_factors && (
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8, marginTop: 12, fontSize: 12 }}>
              <div>IDS Rule Signal: <b>{alert.risk_factors.rule_signal}</b></div>
              <div>ML Threat Prob: <b>{alert.risk_factors.ml_signal}%</b></div>
              <div>Anomaly Score: <b>{alert.risk_factors.anomaly_signal}</b></div>
              <div>IP Reputation: <b>{alert.risk_factors.ip_reputation}</b></div>
            </div>
          )}
        </div>

        <div className="card" style={{ marginBottom: 14, padding: 14 }}>
          <div className="card-title" style={{ marginBottom: 8 }}>Explainable AI — Why Flagged?</div>
          <ul style={{ margin: 0, paddingLeft: 18, color: "var(--text-muted)", fontSize: 13 }}>
            {(alert.reasons || []).map((r, i) => (
              <li key={i} style={{ marginBottom: 4 }}>{r}</li>
            ))}
          </ul>
          {alert.top_features?.length > 0 && (
            <div style={{ marginTop: 12, display: "flex", flexWrap: "wrap", gap: 6 }}>
              {alert.top_features.map((f, i) => (
                <span key={i} className="badge badge-neutral mono">
                  {f.feature}={f.value} (z={f.z_score})
                </span>
              ))}
            </div>
          )}
        </div>

        <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 16 }}>
          <button className="btn btn-sm" onClick={() => onUpdateStatus(alert.id, "investigating")}>
            <Search size={13} /> Investigate
          </button>
          <button className="btn btn-success btn-sm" onClick={() => onUpdateStatus(alert.id, "resolved")}>
            <CheckCircle2 size={13} /> Mark Resolved
          </button>
          {alert.source_ip && !["local-upload", "email-url-scanner"].includes(alert.source_ip) && (
            <button
              className="btn btn-danger btn-sm"
              onClick={() => onBlockIP(alert.source_ip, `Blocked from alert: ${alert.category}`)}
            >
              <Ban size={13} /> Block {alert.source_ip}
            </button>
          )}
        </div>

        <div className="card" style={{ padding: 14 }}>
          <div className="card-title" style={{ marginBottom: 10 }}>Analyst Notes</div>
          <div style={{ display: "flex", flexDirection: "column", gap: 8, marginBottom: 10 }}>
            {(alert.notes || []).length === 0 ? (
              <div style={{ fontSize: 12, color: "var(--text-dim)" }}>No investigation notes yet.</div>
            ) : (
              alert.notes.map((n, i) => (
                <div key={i} style={{ background: "rgba(6,10,19,0.7)", borderRadius: 8, padding: "8px 10px", fontSize: 12.5 }}>
                  <div style={{ color: "var(--brand)", fontWeight: 600, fontSize: 11.5 }}>{n.author}</div>
                  <div>{n.text}</div>
                </div>
              ))
            )}
          </div>
          <form onSubmit={submitNote} style={{ display: "flex", gap: 8 }}>
            <input
              className="input"
              placeholder="Add investigation note..."
              value={note}
              onChange={(e) => setNote(e.target.value)}
            />
            <button className="btn btn-primary btn-sm" type="submit">
              <MessageSquarePlus size={14} /> Add
            </button>
          </form>
        </div>
      </div>
    </div>
  );
}
