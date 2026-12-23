import React, { useEffect, useState } from "react";
import { Server, CheckCircle2, RefreshCw, ExternalLink, Code2, Database } from "lucide-react";
import { apiRequest } from "../api";

export default function SystemHub() {
  const [health, setHealth] = useState(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const fetchHealth = async () => {
    setLoading(true);
    setError("");
    try {
      const data = await apiRequest("/api/health");
      setHealth(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchHealth();
  }, []);

  return (
    <div>
      <div className="card" style={{ marginBottom: 18 }}>
        <div className="card-header" style={{ flexWrap: "wrap" }}>
          <div>
            <div className="card-title"><Server size={16} color="#22d3ee" /> Live Backend Health Check</div>
            <div className="card-subtitle">Same URL proxy: <span className="mono">/api/health</span></div>
          </div>
          <div style={{ display: "flex", gap: 8 }}>
            <button className="btn btn-sm" onClick={fetchHealth} disabled={loading}>
              <RefreshCw size={13} /> Refresh
            </button>
            <a className="btn btn-sm" href="/api/health" target="_blank" rel="noreferrer">
              <ExternalLink size={13} /> Open Raw JSON
            </a>
          </div>
        </div>

        {error ? (
          <div className="badge badge-critical">{error}</div>
        ) : !health ? (
          <div style={{ color: "var(--text-dim)" }}>Checking backend health...</div>
        ) : (
          <div>
            <div className="grid-kpi" style={{ marginBottom: 14 }}>
              <div className="card" style={{ padding: 13 }}>
                <div className="card-subtitle">Service Status</div>
                <div style={{ display: "flex", alignItems: "center", gap: 7, marginTop: 4, fontSize: 18, fontWeight: 700, color: "#86efac" }}>
                  <CheckCircle2 size={18} /> {health.status?.toUpperCase()}
                </div>
              </div>
              <div className="card" style={{ padding: 13 }}>
                <div className="card-subtitle">Storage Engine</div>
                <div style={{ display: "flex", alignItems: "center", gap: 7, marginTop: 4, fontSize: 18, fontWeight: 700, color: "#22d3ee" }}>
                  <Database size={18} /> {health.storage_engine?.toUpperCase()}
                </div>
              </div>
              <div className="card" style={{ padding: 13 }}>
                <div className="card-subtitle">API Version</div>
                <div style={{ marginTop: 4, fontSize: 18, fontWeight: 700 }}>v{health.version}</div>
              </div>
              <div className="card" style={{ padding: 13 }}>
                <div className="card-subtitle">WebSocket Clients</div>
                <div style={{ marginTop: 4, fontSize: 18, fontWeight: 700 }}>{health.ws_clients ?? 0}</div>
              </div>
            </div>
            <pre
              className="mono"
              style={{
                margin: 0,
                padding: 12,
                borderRadius: 10,
                background: "rgba(6,10,19,0.8)",
                border: "1px solid var(--border)",
                fontSize: 12,
                color: "#cbd5e1",
                overflowX: "auto",
              }}
            >
              {JSON.stringify(health, null, 2)}
            </pre>
          </div>
        )}
      </div>

      <div className="card" style={{ padding: 0, overflow: "hidden" }}>
        <div className="card-header" style={{ padding: "16px 20px", marginBottom: 0, borderBottom: "1px solid var(--border)" }}>
          <div>
            <div className="card-title"><Code2 size={16} color="#818cf8" /> Interactive API Docs (Swagger UI)</div>
            <div className="card-subtitle">All 27 REST endpoints available directly inside SentinelAI (<span className="mono">/docs</span>)</div>
          </div>
          <a className="btn btn-primary btn-sm" href="/docs" target="_blank" rel="noreferrer">
            <ExternalLink size={13} /> Open Fullscreen
          </a>
        </div>
        <iframe
          title="SentinelAI Swagger API Docs"
          src="/docs"
          style={{ width: "100%", height: "640px", border: "none", background: "#fff" }}
        />
      </div>
    </div>
  );
}
