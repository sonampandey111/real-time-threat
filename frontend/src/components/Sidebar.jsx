import React from "react";
import {
  LayoutDashboard,
  Activity,
  Bell,
  ScanSearch,
  BarChart3,
  FileText,
  Sparkles,
  ShieldCheck,
  Database,
  Server,
} from "lucide-react";

const NAV_ITEMS = [
  { id: "overview", label: "SOC Overview", icon: LayoutDashboard },
  { id: "monitor", label: "Real-Time Monitor", icon: Activity },
  { id: "alerts", label: "Alerts & Response", icon: Bell, badgeKey: "openAlerts" },
  { id: "scanners", label: "Threat Scanners", icon: ScanSearch },
  { id: "analytics", label: "Attack Analytics", icon: BarChart3 },
  { id: "reports", label: "Security Reports", icon: FileText },
  { id: "copilot", label: "AI Copilot", icon: Sparkles },
  { id: "system", label: "API & Health", icon: Server },
];

export default function Sidebar({ activePage, onNavigate, openAlerts, wsConnected, storageEngine, simRunning }) {
  return (
    <aside className="sidebar">
      <div className="brand-row">
        <div className="brand-icon">
          <ShieldCheck size={22} />
        </div>
        <div>
          <div className="brand-title">SentinelAI</div>
          <div className="brand-sub">Cyber Defense XDR</div>
        </div>
      </div>

      <div className="nav-section-label">Command Modules</div>
      <nav>
        {NAV_ITEMS.map(({ id, label, icon: Icon, badgeKey }) => {
          const count = badgeKey === "openAlerts" ? openAlerts : 0;
          return (
            <button
              key={id}
              className={`nav-btn ${activePage === id ? "active" : ""}`}
              onClick={() => onNavigate(id)}
            >
              <span className="nav-btn-left">
                <Icon size={17} />
                <span>{label}</span>
              </span>
              {count > 0 && <span className="nav-count">{count}</span>}
            </button>
          );
        })}
      </nav>

      <div className="sidebar-footer" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
        <div className="status-chip">
          <span className={`dot ${wsConnected ? "online" : "offline"}`} />
          <span>Stream: {wsConnected ? "WebSocket Live" : "Reconnecting..."}</span>
        </div>
        <div className="status-chip">
          <span className={`dot ${simRunning ? "sim" : "online"}`} />
          <span>{simRunning ? "Lab Simulator ON" : "Monitoring Passive"}</span>
        </div>
        <div className="status-chip">
          <Database size={14} color="#22d3ee" />
          <span>DB: {(storageEngine || "sqlite").toUpperCase()}</span>
        </div>
      </div>
    </aside>
  );
}

export { NAV_ITEMS };
