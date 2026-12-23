import React from "react";
import { Play, Square, LogIn, LogOut, RefreshCw, ShieldAlert } from "lucide-react";

const TITLES = {
  overview: ["SOC Command Overview", "Unified real-time monitoring, AI threat detection, and risk posture"],
  monitor: ["Real-Time Monitoring", "Live host telemetry, WebSocket event feed, and manual/lab ingestion"],
  alerts: ["Live Alerts & Incident Response", "Triage threats, inspect XAI reasons, and manage IP blocklist"],
  scanners: ["Threat Intelligence Scanners", "Static malware file inspection, phishing ML check, and IP intel"],
  analytics: ["Attack Analytics & ML Engine", "Historical trends, MITRE ATT&CK tactics, and model evaluation"],
  reports: ["Security Reports", "Generate daily, weekly, and monthly executive PDF, CSV & JSON exports"],
  copilot: ["AI Security Copilot", "Context-aware SOC investigation assistant grounded in live telemetry"],
  system: ["System Health & API Docs", "Unified backend health check and interactive Swagger UI inside SentinelAI"],
};

export default function Topbar({
  activePage,
  simRunning,
  onToggleSim,
  onRefresh,
  user,
  onOpenAuth,
  onLogout,
}) {
  const [title, sub] = TITLES[activePage] || TITLES.overview;
  return (
    <header className="topbar">
      <div>
        <div className="topbar-title">{title}</div>
        <div className="topbar-sub">{sub}</div>
      </div>

      <div className="topbar-actions">
        <button
          className={`btn btn-sm ${simRunning ? "btn-danger" : ""}`}
          onClick={onToggleSim}
          title="Uses RFC 5737 documentation IPs marked as SIMULATION"
        >
          {simRunning ? <Square size={14} /> : <Play size={14} />}
          {simRunning ? "Stop Lab Sim" : "Start Lab Sim"}
        </button>
        <button className="btn btn-sm" onClick={onRefresh} title="Refresh telemetry">
          <RefreshCw size={14} />
        </button>
        {user ? (
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <span className="badge badge-info">
              <ShieldAlert size={12} /> {user.name} ({user.role})
            </span>
            <button className="btn btn-sm" onClick={onLogout}>
              <LogOut size={14} /> Logout
            </button>
          </div>
        ) : (
          <button className="btn btn-primary btn-sm" onClick={onOpenAuth}>
            <LogIn size={14} /> Sign In
          </button>
        )}
      </div>
    </header>
  );
}
