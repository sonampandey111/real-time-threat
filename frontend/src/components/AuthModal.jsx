import React, { useState } from "react";
import { X, ShieldCheck } from "lucide-react";
import { apiRequest, setToken } from "../api";

export default function AuthModal({ onClose, onSuccess }) {
  const [mode, setMode] = useState("login");
  const [name, setName] = useState("");
  const [email, setEmail] = useState("admin@sentinel.ai");
  const [password, setPassword] = useState("Admin@123");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");
    setLoading(true);
    try {
      const path = mode === "login" ? "/api/auth/login" : "/api/auth/register";
      const payload = mode === "login" ? { email, password } : { name, email, password };
      const res = await apiRequest(path, { method: "POST", body: JSON.stringify(payload) });
      setToken(res.token);
      onSuccess(res.user);
      onClose();
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="backdrop" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <div className="card-header">
          <div className="card-title">
            <ShieldCheck size={18} color="#22d3ee" />
            {mode === "login" ? "Sign in to SentinelAI" : "Create Analyst Account"}
          </div>
          <button className="btn btn-sm" onClick={onClose}>
            <X size={14} />
          </button>
        </div>

        <form onSubmit={handleSubmit} style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          {mode === "register" && (
            <div>
              <label className="label">Full Name</label>
              <input className="input" value={name} onChange={(e) => setName(e.target.value)} required placeholder="Priya Sharma" />
            </div>
          )}
          <div>
            <label className="label">Email Address</label>
            <input className="input" type="email" value={email} onChange={(e) => setEmail(e.target.value)} required />
          </div>
          <div>
            <label className="label">Password</label>
            <input className="input" type="password" value={password} onChange={(e) => setPassword(e.target.value)} required />
          </div>

          {error && <div className="badge badge-critical" style={{ borderRadius: 8, padding: "8px 10px" }}>{error}</div>}

          <button className="btn btn-primary" type="submit" disabled={loading}>
            {loading ? "Authenticating..." : mode === "login" ? "Sign In" : "Create Account"}
          </button>
        </form>

        <div style={{ marginTop: 14, fontSize: 12, color: "var(--text-dim)" }}>
          Demo credentials: <span className="mono">admin@sentinel.ai / Admin@123</span>
        </div>

        <button
          className="btn btn-sm"
          style={{ width: "100%", marginTop: 12 }}
          onClick={() => {
            setMode(mode === "login" ? "register" : "login");
            setError("");
          }}
        >
          {mode === "login" ? "Need an account? Register" : "Already have an account? Sign In"}
        </button>
      </div>
    </div>
  );
}
