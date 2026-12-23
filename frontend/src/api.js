const TOKEN_KEY = "sentinelai_token";
const API_BASE = (import.meta.env.VITE_API_BASE || "").replace(/\/$/, "");

export function getToken() {
  return localStorage.getItem(TOKEN_KEY) || "";
}

export function setToken(token) {
  if (token) localStorage.setItem(TOKEN_KEY, token);
  else localStorage.removeItem(TOKEN_KEY);
}

export function apiUrl(path) {
  return `${API_BASE}${path}`;
}

export async function apiRequest(path, options = {}) {
  const token = getToken();
  const headers = { ...(options.headers || {}) };
  if (!(options.body instanceof FormData) && !headers["Content-Type"]) {
    headers["Content-Type"] = "application/json";
  }
  if (token) headers["Authorization"] = `Bearer ${token}`;

  const res = await fetch(apiUrl(path), { ...options, headers });
  if (!res.ok) {
    let message = `Request failed (${res.status})`;
    try {
      const err = await res.json();
      message = err.detail || err.error || message;
    } catch {
      // ignore
    }
    throw new Error(message);
  }
  const ct = res.headers.get("content-type") || "";
  if (ct.includes("application/json")) return res.json();
  return res;
}

export function createLiveSocket(onMessage, onStatus) {
  let wsBase;
  if (API_BASE) {
    wsBase = API_BASE.replace(/^http/, "ws");
  } else {
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    wsBase = `${proto}//${window.location.host}`;
  }
  const url = `${wsBase}/ws/live`;
  let ws;
  let closed = false;
  let retryTimer;

  const connect = () => {
    if (closed) return;
    ws = new WebSocket(url);
    ws.onopen = () => onStatus?.(true);
    ws.onclose = () => {
      onStatus?.(false);
      if (!closed) retryTimer = setTimeout(connect, 2500);
    };
    ws.onerror = () => ws.close();
    ws.onmessage = (evt) => {
      try {
        const msg = JSON.parse(evt.data);
        onMessage?.(msg);
      } catch {
        // ignore malformed message
      }
    };
  };

  connect();
  return () => {
    closed = true;
    clearTimeout(retryTimer);
    ws?.close();
  };
}
