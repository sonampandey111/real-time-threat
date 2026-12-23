import React, { useState } from "react";
import { Sparkles, Send } from "lucide-react";
import { apiRequest } from "../api";

const SUGGESTIONS = [
  "Give me a live SOC status summary",
  "Who are the top attacking IPs?",
  "How do I remediate SQL Injection?",
  "Playbook for Brute Force attacks",
  "How to respond to a phishing incident?",
];

export default function Copilot() {
  const [messages, setMessages] = useState([
    {
      role: "assistant",
      text:
        "I am **SentinelAI Security Copilot**, grounded in your live telemetry and alerts.\nAsk me for a SOC status summary, top attacker IPs, or remediation playbooks (SQLi, XSS, Brute Force, Phishing, Malware, DDoS).",
      mode: "local-soc-grounded",
    },
  ]);
  const [input, setInput] = useState("");
  const [loading, setLoading] = useState(false);

  const send = async (q) => {
    const question = (q ?? input).trim();
    if (!question) return;
    setInput("");
    setMessages((prev) => [...prev, { role: "user", text: question }]);
    setLoading(true);
    try {
      const res = await apiRequest("/api/copilot/ask", {
        method: "POST",
        body: JSON.stringify({ question }),
      });
      setMessages((prev) => [...prev, { role: "assistant", text: res.answer, mode: res.mode }]);
    } catch (err) {
      setMessages((prev) => [...prev, { role: "assistant", text: `Error: ${err.message}` }]);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="card">
      <div className="card-header" style={{ flexWrap: "wrap" }}>
        <div>
          <div className="card-title"><Sparkles size={16} color="#22d3ee" /> AI Security Copilot</div>
          <div className="card-subtitle">Grounded in real-time DB telemetry · Supports optional Gemini API upgrade via <span className="mono">GEMINI_API_KEY</span></div>
        </div>
      </div>

      <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginBottom: 14 }}>
        {SUGGESTIONS.map((s) => (
          <button key={s} className="btn btn-sm" onClick={() => send(s)}>
            {s}
          </button>
        ))}
      </div>

      <div className="chat-window" style={{ marginBottom: 14 }}>
        {messages.map((m, i) => (
          <div key={i} className={`chat-msg ${m.role}`}>
            {m.text}
            {m.mode && (
              <div style={{ marginTop: 6, fontSize: 10.5, color: "var(--text-dim)" }} className="mono">
                source: {m.mode}
              </div>
            )}
          </div>
        ))}
        {loading && <div className="chat-msg assistant" style={{ color: "var(--text-dim)" }}>Analyzing telemetry...</div>}
      </div>

      <form
        onSubmit={(e) => {
          e.preventDefault();
          send();
        }}
        style={{ display: "flex", gap: 10 }}
      >
        <input
          className="input"
          placeholder="Ask SentinelAI Copilot about active threats or remediation..."
          value={input}
          onChange={(e) => setInput(e.target.value)}
        />
        <button className="btn btn-primary" type="submit" disabled={loading}>
          <Send size={15} /> Ask
        </button>
      </form>
    </div>
  );
}
