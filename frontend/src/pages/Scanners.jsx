import React, { useRef, useState } from "react";
import { Upload, Globe, MailWarning, FileWarning, ShieldCheck } from "lucide-react";
import { apiRequest } from "../api";
import { RiskBadge, RiskBar } from "../components/RiskBadge";

export default function Scanners({ onScanComplete }) {
  const [tab, setTab] = useState("malware");
  const fileRef = useRef(null);

  // Malware state
  const [fileResult, setFileResult] = useState(null);
  const [scanningFile, setScanningFile] = useState(false);

  // Phishing state
  const [phishForm, setPhishForm] = useState({
    url: "",
    sender: "",
    email_subject: "",
    email_body: "",
  });
  const [phishResult, setPhishResult] = useState(null);
  const [scanningPhish, setScanningPhish] = useState(false);

  // IP intel state
  const [ipInput, setIpInput] = useState("198.51.100.44");
  const [ipResult, setIpResult] = useState(null);
  const [scanningIp, setScanningIp] = useState(false);

  const handleFileUpload = async (file) => {
    if (!file) return;
    setScanningFile(true);
    try {
      const fd = new FormData();
      fd.append("file", file);
      const res = await apiRequest("/api/scan/file", { method: "POST", body: fd });
      setFileResult(res);
      onScanComplete?.();
    } catch (err) {
      alert(err.message);
    } finally {
      setScanningFile(false);
    }
  };

  const handlePhishScan = async (e) => {
    e?.preventDefault();
    setScanningPhish(true);
    try {
      const res = await apiRequest("/api/scan/phishing", { method: "POST", body: JSON.stringify(phishForm) });
      setPhishResult(res);
      onScanComplete?.();
    } catch (err) {
      alert(err.message);
    } finally {
      setScanningPhish(false);
    }
  };

  const handleIpScan = async (e) => {
    e?.preventDefault();
    setScanningIp(true);
    try {
      const res = await apiRequest("/api/scan/ip", { method: "POST", body: JSON.stringify({ ip: ipInput }) });
      setIpResult(res);
      onScanComplete?.();
    } catch (err) {
      alert(err.message);
    } finally {
      setScanningIp(false);
    }
  };

  return (
    <div>
      <div className="tabs">
        <button className={`tab-btn ${tab === "malware" ? "active" : ""}`} onClick={() => setTab("malware")}>
          <FileWarning size={15} /> Malware File Scanner
        </button>
        <button className={`tab-btn ${tab === "phishing" ? "active" : ""}`} onClick={() => setTab("phishing")}>
          <MailWarning size={15} /> Phishing URL & Email
        </button>
        <button className={`tab-btn ${tab === "ip" ? "active" : ""}`} onClick={() => setTab("ip")}>
          <Globe size={15} /> IP Threat Intelligence
        </button>
      </div>

      {tab === "malware" && (
        <div className="grid-2">
          <div className="card col-6">
            <div className="card-header">
              <div>
                <div className="card-title">Static File Analyzer (Non-Executing)</div>
                <div className="card-subtitle">Computes MD5/SHA-256, Shannon entropy, magic bytes, extension spoofing & YARA-style rules</div>
              </div>
            </div>
            <div
              className="dropzone"
              onClick={() => fileRef.current?.click()}
              onDragOver={(e) => e.preventDefault()}
              onDrop={(e) => {
                e.preventDefault();
                handleFileUpload(e.dataTransfer.files?.[0]);
              }}
            >
              <Upload size={28} color="#22d3ee" style={{ marginBottom: 8 }} />
              <div style={{ fontWeight: 600, marginBottom: 4 }}>
                {scanningFile ? "Inspecting file safely..." : "Click or drag any file to scan"}
              </div>
              <div style={{ fontSize: 12, color: "var(--text-dim)" }}>Max 10 MB · Files are never executed on the server</div>
              <input ref={fileRef} type="file" hidden onChange={(e) => handleFileUpload(e.target.files?.[0])} />
            </div>
            <div style={{ marginTop: 12, fontSize: 12, color: "var(--text-dim)" }}>
              Tip: Try uploading a harmless `.txt` file containing `EICAR-STANDARD-ANTIVIRUS-TEST-FILE` or PowerShell strings to test static detection.
            </div>
          </div>

          <div className="card col-6">
            <div className="card-title" style={{ marginBottom: 12 }}>Scan Report</div>
            {!fileResult ? (
              <div style={{ color: "var(--text-dim)", padding: 24, textAlign: "center" }}>Upload a file to view static analysis results.</div>
            ) : (
              <div>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 10 }}>
                  <div>
                    <div style={{ fontWeight: 600, fontSize: 15 }}>{fileResult.target}</div>
                    <div style={{ fontSize: 12, color: "var(--text-dim)" }}>{fileResult.magic_type} · {fileResult.file_size_bytes} bytes · Entropy {fileResult.entropy}/8</div>
                  </div>
                  <RiskBadge severity={fileResult.severity} score={fileResult.risk_score} />
                </div>
                <RiskBar score={fileResult.risk_score} />
                <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)", marginTop: 12, wordBreak: "break-all" }}>
                  <div>SHA-256: {fileResult.sha256}</div>
                  <div>MD5: {fileResult.md5}</div>
                </div>
                <div style={{ marginTop: 14 }}>
                  <div style={{ fontWeight: 600, fontSize: 12.5, marginBottom: 6 }}>Verdict: {fileResult.verdict}</div>
                  {(fileResult.findings || []).length === 0 ? (
                    <div className="badge badge-low"><ShieldCheck size={13} /> No malicious static indicators matched</div>
                  ) : (
                    fileResult.findings.map((f, i) => (
                      <div key={i} style={{ padding: 9, borderRadius: 8, background: "rgba(239,68,68,0.08)", border: "1px solid rgba(239,68,68,0.25)", marginBottom: 6, fontSize: 12.5 }}>
                        <div style={{ fontWeight: 600 }}>{f.rule} <span className="mono" style={{ fontSize: 11, color: "var(--text-dim)" }}>({f.mitre})</span></div>
                        <div style={{ color: "var(--text-muted)" }}>{f.detail}</div>
                      </div>
                    ))
                  )}
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {tab === "phishing" && (
        <div className="grid-2">
          <div className="card col-6">
            <div className="card-header">
              <div>
                <div className="card-title">ML Phishing URL & Email Analyzer</div>
                <div className="card-subtitle">LogisticRegression lexical classifier + brand lookalike & social-engineering heuristics</div>
              </div>
              <button
                className="btn btn-sm"
                onClick={() =>
                  setPhishForm({
                    url: "http://paypa1-secure-verify.account-login.xyz/auth?reset=true",
                    sender: "security-alert@gmail.com",
                    email_subject: "URGENT: Your bank account will be suspended in 24 hours",
                    email_body: "Verify your identity immediately by clicking http://paypa1-secure-verify.account-login.xyz/auth",
                  })
                }
              >
                Load Sample
              </button>
            </div>
            <form onSubmit={handlePhishScan} style={{ display: "flex", flexDirection: "column", gap: 11 }}>
              <div>
                <label className="label">Suspicious URL</label>
                <input className="input mono" placeholder="https://..." value={phishForm.url} onChange={(e) => setPhishForm({ ...phishForm, url: e.target.value })} />
              </div>
              <div>
                <label className="label">Sender Email (optional)</label>
                <input className="input" placeholder="sender@domain.com" value={phishForm.sender} onChange={(e) => setPhishForm({ ...phishForm, sender: e.target.value })} />
              </div>
              <div>
                <label className="label">Email Subject (optional)</label>
                <input className="input" placeholder="Urgent verification required" value={phishForm.email_subject} onChange={(e) => setPhishForm({ ...phishForm, email_subject: e.target.value })} />
              </div>
              <div>
                <label className="label">Email Body (optional)</label>
                <textarea className="textarea" rows={4} placeholder="Paste suspicious email content..." value={phishForm.email_body} onChange={(e) => setPhishForm({ ...phishForm, email_body: e.target.value })} />
              </div>
              <button className="btn btn-primary" type="submit" disabled={scanningPhish}>
                {scanningPhish ? "Scanning..." : "Analyze for Phishing"}
              </button>
            </form>
          </div>

          <div className="card col-6">
            <div className="card-title" style={{ marginBottom: 12 }}>Phishing Verdict</div>
            {!phishResult ? (
              <div style={{ color: "var(--text-dim)", padding: 24, textAlign: "center" }}>Submit a URL or email to run ML + heuristic analysis.</div>
            ) : (
              <div>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 10 }}>
                  <div style={{ fontSize: 18, fontWeight: 700 }}>{phishResult.verdict}</div>
                  <RiskBadge severity={phishResult.severity} score={phishResult.risk_score} />
                </div>
                <RiskBar score={phishResult.risk_score} />
                <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10, marginTop: 14, fontSize: 12.5 }}>
                  <div className="card" style={{ padding: 11 }}>ML URL Probability: <b>{phishResult.ml_phishing_probability}%</b></div>
                  <div className="card" style={{ padding: 11 }}>Heuristic Score: <b>{phishResult.heuristic_score}/100</b></div>
                </div>
                <div style={{ marginTop: 14 }}>
                  <div style={{ fontWeight: 600, fontSize: 12.5, marginBottom: 6 }}>Indicators</div>
                  <ul style={{ margin: 0, paddingLeft: 18, color: "var(--text-muted)", fontSize: 13 }}>
                    {(phishResult.reasons || []).map((r, i) => (
                      <li key={i} style={{ marginBottom: 4 }}>{r}</li>
                    ))}
                  </ul>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {tab === "ip" && (
        <div className="grid-2">
          <div className="card col-6">
            <div className="card-header">
              <div>
                <div className="card-title">IP Threat Intelligence Lookup</div>
                <div className="card-subtitle">Local intel + DB event correlation + optional AbuseIPDB live API</div>
              </div>
            </div>
            <form onSubmit={handleIpScan} style={{ display: "flex", gap: 10, marginBottom: 12 }}>
              <input className="input mono" value={ipInput} onChange={(e) => setIpInput(e.target.value)} placeholder="Enter IPv4 or IPv6..." required />
              <button className="btn btn-primary" type="submit" disabled={scanningIp}>
                {scanningIp ? "Checking..." : "Lookup"}
              </button>
            </form>
            <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
              {["198.51.100.44", "203.0.113.77", "185.220.101.42", "192.0.2.55", "8.8.8.8"].map((sampleIp) => (
                <button key={sampleIp} className="btn btn-sm mono" onClick={() => setIpInput(sampleIp)}>
                  {sampleIp}
                </button>
              ))}
            </div>
          </div>

          <div className="card col-6">
            <div className="card-title" style={{ marginBottom: 12 }}>Reputation Report</div>
            {!ipResult ? (
              <div style={{ color: "var(--text-dim)", padding: 24, textAlign: "center" }}>Lookup an IP address to inspect threat reputation.</div>
            ) : (
              <div>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 10 }}>
                  <div>
                    <div className="mono" style={{ fontSize: 17, fontWeight: 700 }}>{ipResult.target}</div>
                    <div style={{ fontSize: 12, color: "var(--text-dim)" }}>{ipResult.country} · {ipResult.asn} · {ipResult.intel_category}</div>
                  </div>
                  <RiskBadge severity={ipResult.severity} score={ipResult.risk_score} />
                </div>
                <RiskBar score={ipResult.risk_score} />
                <div style={{ marginTop: 12, fontSize: 12, color: "var(--text-muted)" }}>
                  External Feed: <span className="mono">{ipResult.external_api}</span>
                </div>
                <ul style={{ margin: "12px 0 0", paddingLeft: 18, color: "var(--text-muted)", fontSize: 13 }}>
                  {(ipResult.reasons || []).map((r, i) => (
                    <li key={i} style={{ marginBottom: 4 }}>{r}</li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
