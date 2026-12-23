import React, { useCallback, useEffect, useState } from "react";
import { apiRequest, createLiveSocket, getToken, setToken } from "./api";
import Sidebar, { NAV_ITEMS } from "./components/Sidebar";
import Topbar from "./components/Topbar";
import AuthModal from "./components/AuthModal";
import AlertDrawer from "./components/AlertDrawer";
import Overview from "./pages/Overview";
import LiveMonitor from "./pages/LiveMonitor";
import Alerts from "./pages/Alerts";
import Scanners from "./pages/Scanners";
import Analytics from "./pages/Analytics";
import Reports from "./pages/Reports";
import Copilot from "./pages/Copilot";
import SystemHub from "./pages/SystemHub";
import { RiskBadge } from "./components/RiskBadge";

export default function App() {
  const [activePage, setActivePage] = useState("overview");
  const [summary, setSummary] = useState(null);
  const [events, setEvents] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [blocklist, setBlocklist] = useState([]);
  const [telemetry, setTelemetry] = useState(null);
  const [wsConnected, setWsConnected] = useState(false);
  const [simRunning, setSimRunning] = useState(false);
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [toasts, setToasts] = useState([]);
  const [user, setUser] = useState(null);
  const [showAuth, setShowAuth] = useState(false);

  const pushToast = useCallback((alertObj) => {
    const id = `${alertObj.id}-${Date.now()}`;
    setToasts((prev) => [{ ...alertObj, toastId: id }, ...prev].slice(0, 3));
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.toastId !== id));
    }, 5500);
  }, []);

  const loadAll = useCallback(async () => {
    try {
      const [sum, ev, al, bl] = await Promise.all([
        apiRequest("/api/dashboard/summary"),
        apiRequest("/api/events?limit=80"),
        apiRequest("/api/alerts?limit=100"),
        apiRequest("/api/blocklist"),
      ]);
      setSummary(sum);
      setSimRunning(Boolean(sum.simulation_running));
      if (sum.host_telemetry) setTelemetry(sum.host_telemetry);
      setEvents(ev.events || []);
      setAlerts(al.alerts || []);
      setBlocklist(bl.blocklist || []);
    } catch (err) {
      console.error("Failed to fetch dashboard data:", err);
    }
  }, []);

  useEffect(() => {
    loadAll();
    if (getToken()) {
      apiRequest("/api/auth/me")
        .then((res) => setUser(res.user))
        .catch(() => setToken(""));
    }
  }, [loadAll]);

  useEffect(() => {
    const cleanup = createLiveSocket(
      (msg) => {
        if (msg.type === "event" && msg.data) {
          setEvents((prev) => [msg.data, ...prev].slice(0, 120));
          setSummary((prev) =>
            prev
              ? {
                  ...prev,
                  total_events: prev.total_events + 1,
                  threats_detected: prev.threats_detected + (msg.data.is_threat ? 1 : 0),
                }
              : prev
          );
        } else if (msg.type === "alert" && msg.data) {
          setAlerts((prev) => [msg.data, ...prev].slice(0, 120));
          if (msg.data.severity === "Critical" || msg.data.severity === "High") {
            pushToast(msg.data);
          }
          loadAll();
        } else if (msg.type === "alert_updated" && msg.data) {
          setAlerts((prev) => prev.map((a) => (a.id === msg.data.id ? msg.data : a)));
          setSelectedAlert((prev) => (prev && prev.id === msg.data.id ? msg.data : prev));
        } else if (msg.type === "blocklist_updated" && msg.data) {
          setBlocklist(msg.data);
        } else if (msg.type === "telemetry" && msg.data) {
          setTelemetry(msg.data);
        } else if (msg.type === "simulation_status" && msg.data) {
          setSimRunning(Boolean(msg.data.running));
        }
      },
      (connected) => setWsConnected(connected)
    );
    return cleanup;
  }, [loadAll, pushToast]);

  const handleToggleSim = async () => {
    const res = await apiRequest("/api/simulation", {
      method: "POST",
      body: JSON.stringify({ enabled: !simRunning, interval_seconds: 2.6 }),
    });
    setSimRunning(Boolean(res.simulation_running));
  };

  const handleUpdateAlert = async (alertId, status, note) => {
    const res = await apiRequest(`/api/alerts/${alertId}`, {
      method: "PATCH",
      body: JSON.stringify({ status, note }),
    });
    setAlerts((prev) => prev.map((a) => (a.id === alertId ? res.alert : a)));
    setSelectedAlert(res.alert);
    loadAll();
  };

  const handleBlockIP = async (ip, reason) => {
    await apiRequest("/api/blocklist", {
      method: "POST",
      body: JSON.stringify({ ip, reason }),
    });
    loadAll();
  };

  const handleUnblockIP = async (ip) => {
    await apiRequest(`/api/blocklist/${encodeURIComponent(ip)}`, { method: "DELETE" });
    loadAll();
  };

  const openAlertCount = alerts.filter((a) => a.status === "open").length;

  return (
    <div className="app-shell">
      <Sidebar
        activePage={activePage}
        onNavigate={setActivePage}
        openAlerts={openAlertCount}
        wsConnected={wsConnected}
        storageEngine={summary?.storage_engine}
        simRunning={simRunning}
      />

      <div className="main-col">
        <Topbar
          activePage={activePage}
          simRunning={simRunning}
          onToggleSim={handleToggleSim}
          onRefresh={loadAll}
          user={user}
          onOpenAuth={() => setShowAuth(true)}
          onLogout={() => {
            setToken("");
            setUser(null);
          }}
        />

        <div className="mobile-nav">
          {NAV_ITEMS.map(({ id, label }) => (
            <button key={id} className={`btn btn-sm ${activePage === id ? "btn-primary" : ""}`} onClick={() => setActivePage(id)}>
              {label}
            </button>
          ))}
        </div>

        <main className="content">
          {activePage === "overview" && (
            <Overview
              summary={summary}
              events={events}
              alerts={alerts}
              telemetry={telemetry}
              onSelectAlert={setSelectedAlert}
              onNavigate={setActivePage}
            />
          )}
          {activePage === "monitor" && (
            <LiveMonitor events={events} telemetry={telemetry} onEventIngested={loadAll} />
          )}
          {activePage === "alerts" && (
            <Alerts
              alerts={alerts}
              blocklist={blocklist}
              onSelectAlert={setSelectedAlert}
              onUpdateStatus={handleUpdateAlert}
              onBlockIP={handleBlockIP}
              onUnblockIP={handleUnblockIP}
            />
          )}
          {activePage === "scanners" && <Scanners onScanComplete={loadAll} />}
          {activePage === "analytics" && <Analytics summary={summary} />}
          {activePage === "reports" && <Reports />}
          {activePage === "copilot" && <Copilot />}
          {activePage === "system" && <SystemHub />}
        </main>
      </div>

      {showAuth && <AuthModal onClose={() => setShowAuth(false)} onSuccess={setUser} />}
      <AlertDrawer
        alert={selectedAlert}
        onClose={() => setSelectedAlert(null)}
        onUpdateStatus={handleUpdateAlert}
        onBlockIP={handleBlockIP}
      />

      <div className="toast-stack">
        {toasts.map((t) => (
          <div key={t.toastId} className="toast" style={{ cursor: "pointer" }} onClick={() => setSelectedAlert(t)}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 4 }}>
              <RiskBadge severity={t.severity} score={t.risk_score} />
              <span className="mono" style={{ fontSize: 10.5, color: "var(--text-dim)" }}>{t.source_ip}</span>
            </div>
            <div style={{ fontWeight: 600, fontSize: 13 }}>{t.title}</div>
          </div>
        ))}
      </div>
    </div>
  );
}
