import React, { useState } from "react";
import { Ban, ShieldCheck, Trash2, Search } from "lucide-react";
import { RiskBadge, ModeBadge, StatusBadge } from "../components/RiskBadge";

export default function Alerts({ alerts, blocklist, onSelectAlert, onUpdateStatus, onBlockIP, onUnblockIP }) {
  const [severityFilter, setSeverityFilter] = useState("all");
  const [statusFilter, setStatusFilter] = useState("all");
  const [newIP, setNewIP] = useState("");
  const [newReason, setNewReason] = useState("");

  const filtered = alerts.filter((a) => {
    if (severityFilter !== "all" && a.severity !== severityFilter) return false;
    if (statusFilter !== "all" && a.status !== statusFilter) return false;
    return true;
  });

  const handleAddBlock = async (e) => {
    e.preventDefault();
    if (!newIP.trim()) return;
    await onBlockIP(newIP.trim(), newReason.trim() || "Manual SOC block");
    setNewIP("");
    setNewReason("");
  };

  return (
    <div className="grid-2">
      <div className="card col-8">
        <div className="card-header" style={{ flexWrap: "wrap" }}>
          <div className="card-title">Security Alerts Queue ({filtered.length})</div>
          <div style={{ display: "flex", gap: 8 }}>
            <select className="select" style={{ width: 130 }} value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)}>
              <option value="all">All Severities</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
            </select>
            <select className="select" style={{ width: 130 }} value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
              <option value="all">All Status</option>
              <option value="open">Open</option>
              <option value="investigating">Investigating</option>
              <option value="resolved">Resolved</option>
            </select>
          </div>
        </div>

        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Incident</th>
                <th>Source IP</th>
                <th>Severity</th>
                <th>Status</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((a) => (
                <tr key={a.id}>
                  <td className="mono" style={{ fontSize: 11.5, color: "var(--text-dim)", whiteSpace: "nowrap" }}>
                    {new Date(a.timestamp).toLocaleTimeString()}
                  </td>
                  <td style={{ cursor: "pointer" }} onClick={() => onSelectAlert(a)}>
                    <div style={{ fontWeight: 500 }}>{a.title}</div>
                    <div style={{ display: "flex", gap: 6, marginTop: 3, alignItems: "center" }}>
                      <ModeBadge mode={a.source_mode} />
                      {a.mitre_id && <span className="badge badge-neutral mono">{a.mitre_id}</span>}
                    </div>
                  </td>
                  <td className="mono" style={{ fontSize: 12 }}>{a.source_ip}</td>
                  <td><RiskBadge severity={a.severity} score={a.risk_score} /></td>
                  <td><StatusBadge status={a.status} /></td>
                  <td>
                    <div style={{ display: "flex", gap: 5 }}>
                      <button className="btn btn-sm" title="Inspect XAI Details" onClick={() => onSelectAlert(a)}>
                        <Search size={13} />
                      </button>
                      {a.status !== "resolved" && (
                        <button className="btn btn-success btn-sm" title="Resolve" onClick={() => onUpdateStatus(a.id, "resolved")}>
                          <ShieldCheck size={13} />
                        </button>
                      )}
                      {a.source_ip && !["local-upload", "email-url-scanner"].includes(a.source_ip) && (
                        <button className="btn btn-danger btn-sm" title="Block IP" onClick={() => onBlockIP(a.source_ip, `Alert: ${a.category}`)}>
                          <Ban size={13} />
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
              {filtered.length === 0 && (
                <tr>
                  <td colSpan={6} style={{ textAlign: "center", padding: 24, color: "var(--text-dim)" }}>
                    No alerts match these filters.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="card col-4">
        <div className="card-header">
          <div className="card-title"><Ban size={16} color="#ef4444" /> Active IP Blocklist ({blocklist.length})</div>
        </div>
        <form onSubmit={handleAddBlock} style={{ display: "flex", flexDirection: "column", gap: 8, marginBottom: 14 }}>
          <input className="input mono" placeholder="e.g. 198.51.100.44" value={newIP} onChange={(e) => setNewIP(e.target.value)} required />
          <input className="input" placeholder="Reason (optional)" value={newReason} onChange={(e) => setNewReason(e.target.value)} />
          <button className="btn btn-danger btn-sm" type="submit">Add to Blocklist</button>
        </form>

        <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          {blocklist.length === 0 ? (
            <div style={{ fontSize: 12.5, color: "var(--text-dim)" }}>No IPs currently blocked.</div>
          ) : (
            blocklist.map((b) => (
              <div key={b.ip} style={{ padding: 10, borderRadius: 9, background: "rgba(6,10,19,0.7)", border: "1px solid var(--border)", display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                <div>
                  <div className="mono" style={{ fontWeight: 600, fontSize: 13 }}>{b.ip}</div>
                  <div style={{ fontSize: 11.5, color: "var(--text-dim)" }}>{b.reason}</div>
                </div>
                <button className="btn btn-sm" title="Unblock IP" onClick={() => onUnblockIP(b.ip)}>
                  <Trash2 size={13} />
                </button>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
