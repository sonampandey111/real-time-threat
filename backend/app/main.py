"""SentinelAI FastAPI Application: REST APIs, WebSocket Live Stream, Auth, ML, Scanners, Reports."""
from __future__ import annotations

import asyncio
import contextlib
import json
import urllib.request
from contextlib import asynccontextmanager
from typing import Any, Optional

from fastapi import Depends, FastAPI, File, Header, HTTPException, Query, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from pathlib import Path

from .analyzers.ids import IntrusionDetector
from .analyzers.ip_intel import analyze_ip
from .analyzers.malware import scan_file_bytes
from .analyzers.phishing import analyze_phishing
from .auth import create_access_token, decode_access_token, verify_password
from .config import ALERT_WEBHOOK_URL, APP_NAME, APP_VERSION, CORS_ORIGINS
from .copilot import answer_copilot
from .ml_engine import SentinelMLEngine
from .monitor import collect_host_telemetry, generate_simulated_event
from .reports import build_report_data, render_report_csv, render_report_pdf
from .risk import compute_composite_risk
from .storage import SentinelStorage, utc_now_iso

# Global singletons
storage = SentinelStorage()
ml_engine = SentinelMLEngine()
ids_engine = IntrusionDetector()


class ConnectionManager:
    def __init__(self) -> None:
        self.active: list[WebSocket] = []

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self.active.append(ws)

    def disconnect(self, ws: WebSocket) -> None:
        if ws in self.active:
            self.active.remove(ws)

    async def broadcast(self, message: dict[str, Any]) -> None:
        dead: list[WebSocket] = []
        payload = json.dumps(message)
        for ws in list(self.active):
            try:
                await ws.send_text(payload)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)


ws_manager = ConnectionManager()


class RuntimeState:
    def __init__(self) -> None:
        self.simulation_running = False
        self.simulation_interval = 2.8
        self.sim_task: Optional[asyncio.Task[Any]] = None
        self.telemetry_task: Optional[asyncio.Task[Any]] = None


runtime = RuntimeState()


def _send_webhook_alert(alert: dict[str, Any]) -> None:
    if not ALERT_WEBHOOK_URL:
        return
    try:
        body = json.dumps({
            "content": f"[SentinelAI {alert['severity']}] {alert['title']} | IP: {alert['source_ip']} | Risk: {alert['risk_score']}/100"
        }).encode("utf-8")
        req = urllib.request.Request(ALERT_WEBHOOK_URL, data=body, headers={"Content-Type": "application/json"}, method="POST")
        urllib.request.urlopen(req, timeout=3)
    except Exception:
        pass


async def process_and_record_event(raw_event: dict[str, Any]) -> dict[str, Any]:
    """Full detection pipeline: IDS -> ML Classifier -> Anomaly Detector -> IP Correlation -> Risk Score -> Alert."""
    source_ip = str(raw_event.get("source_ip") or "127.0.0.1")
    source_mode = str(raw_event.get("source_mode") or "live")

    ids_res = ids_engine.analyze(raw_event)
    ml_res = ml_engine.predict_event(ids_res["features"])
    ip_stats = storage.get_ip_event_stats(source_ip)
    is_blocked = storage.is_ip_blocked(source_ip)
    ip_info = analyze_ip(source_ip, db_stats=ip_stats, is_blocked=is_blocked)

    # Combine IDS rule signal + ML classifier + anomaly detector + IP intel
    rule_score = ids_res["rule_score"]
    ml_threat_prob = ml_res["threat_probability"]
    anomaly_score = ml_res["anomaly_score"]
    history_penalty = min(20.0, ip_stats["threat_events"] * 2.5)

    risk = compute_composite_risk(
        rule_score=rule_score,
        ml_confidence=ml_threat_prob,
        anomaly_score=anomaly_score,
        ip_reputation=ip_info["risk_score"],
        history_penalty=history_penalty,
        is_blocked=is_blocked,
    )

    category = ids_res["category"]
    if category == "Normal" and ml_res["predicted_class"] != "Normal" and ml_threat_prob >= 55:
        category = ml_res["predicted_class"]
    elif category == "Normal" and ml_res["is_anomaly"] and risk["risk_score"] >= 35:
        category = "Behavioral Anomaly"

    is_threat = bool(risk["risk_score"] >= 35.0 or len(ids_res["matches"]) > 0 or is_blocked)

    reasons = [m["detail"] for m in ids_res["matches"]]
    if ml_res["predicted_class"] != "Normal" and ml_threat_prob >= 50:
        reasons.append(f"ML classifier flagged '{ml_res['predicted_class']}' ({ml_res['class_confidence']}% confidence).")
    if ml_res["is_anomaly"]:
        reasons.append(f"IsolationForest anomaly detected (score {anomaly_score}/100).")
    if is_blocked:
        reasons.append("Source IP is actively blocked by SOC policy.")
    if not reasons:
        reasons.append("Activity matches normal baseline profile.")

    event_doc: dict[str, Any] = {
        "timestamp": utc_now_iso(),
        "source_ip": source_ip,
        "dest_ip": str(raw_event.get("dest_ip") or "10.0.0.10"),
        "dest_port": int(raw_event.get("dest_port") or 443),
        "method": ids_res["method"],
        "path": str(raw_event.get("path") or "/"),
        "payload": str(raw_event.get("payload") or "")[:300],
        "user_agent": str(raw_event.get("user_agent") or "")[:120],
        "status_code": int(raw_event.get("status_code") or 200),
        "bytes_out": float(raw_event.get("bytes_out") or 0),
        "event_type": str(raw_event.get("event_type") or "http_request"),
        "category": category,
        "mitre_id": ids_res["mitre_id"],
        "is_threat": is_threat,
        "risk_score": risk["risk_score"],
        "severity": risk["severity"],
        "risk_factors": risk["factors"],
        "ids_matches": ids_res["matches"],
        "ml_analysis": ml_res,
        "ip_country": ip_info.get("country", "UNKNOWN"),
        "reasons": reasons,
        "source_mode": source_mode,
    }
    saved_event = storage.save_event(event_doc)

    alert_doc = None
    if is_threat and risk["risk_score"] >= 45.0:
        alert_doc = storage.save_alert(
            {
                "event_id": saved_event["id"],
                "timestamp": saved_event["timestamp"],
                "title": f"{category} detected on {saved_event['path'][:48]}",
                "category": category,
                "severity": risk["severity"],
                "risk_score": risk["risk_score"],
                "source_ip": source_ip,
                "mitre_id": ids_res["mitre_id"],
                "source_mode": source_mode,
                "reasons": reasons,
                "top_features": ml_res["top_features"],
                "risk_factors": risk["factors"],
                "status": "open",
            }
        )
        if risk["severity"] in ("High", "Critical") and source_mode == "live":
            asyncio.get_running_loop().run_in_executor(None, _send_webhook_alert, alert_doc)

    await ws_manager.broadcast({"type": "event", "data": saved_event})
    if alert_doc:
        await ws_manager.broadcast({"type": "alert", "data": alert_doc})

    return {"event": saved_event, "alert": alert_doc}


async def _simulation_loop() -> None:
    try:
        while runtime.simulation_running:
            ev = generate_simulated_event(threat_probability=0.45)
            await process_and_record_event(ev)
            await asyncio.sleep(runtime.simulation_interval)
    except asyncio.CancelledError:
        pass


async def _telemetry_loop() -> None:
    try:
        while True:
            if ws_manager.active:
                await ws_manager.broadcast({"type": "telemetry", "data": collect_host_telemetry()})
            await asyncio.sleep(3.5)
    except asyncio.CancelledError:
        pass


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Seed a small initial batch of clearly labeled RFC 5737 demo telemetry if DB is empty
    if not storage.list_events(limit=1):
        for _ in range(14):
            ev = generate_simulated_event(threat_probability=0.5)
            await process_and_record_event(ev)

    runtime.telemetry_task = asyncio.create_task(_telemetry_loop())
    try:
        yield
    finally:
        runtime.simulation_running = False
        if runtime.sim_task:
            runtime.sim_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await runtime.sim_task
        if runtime.telemetry_task:
            runtime.telemetry_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await runtime.telemetry_task


app = FastAPI(title=f"{APP_NAME} Threat Detection API", version=APP_VERSION, lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS + ["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------- Auth Helpers ----------------
def get_optional_user(authorization: Optional[str] = Header(default=None)) -> Optional[dict[str, Any]]:
    if not authorization or not authorization.lower().startswith("bearer "):
        return None
    token = authorization.split(" ", 1)[1].strip()
    return decode_access_token(token)


def require_user(user: Optional[dict[str, Any]] = Depends(get_optional_user)) -> dict[str, Any]:
    if not user:
        raise HTTPException(status_code=401, detail="Authentication required.")
    return user


# ---------------- Schemas ----------------
class LoginRequest(BaseModel):
    email: str
    password: str


class RegisterRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=80)
    email: str
    password: str = Field(..., min_length=6)


class IngestEventRequest(BaseModel):
    source_ip: str = "127.0.0.1"
    dest_ip: str = "10.0.0.10"
    dest_port: int = 443
    method: str = "GET"
    path: str = "/"
    payload: str = ""
    user_agent: str = "SentinelSensor/1.0"
    status_code: int = 200
    bytes_out: float = 512.0
    event_type: str = "http_request"
    req_rate_10s: Optional[int] = None
    failed_logins_60s: Optional[int] = None
    unique_ports_60s: Optional[int] = None
    source_mode: str = "live"


class AlertUpdateRequest(BaseModel):
    status: Optional[str] = None
    note: Optional[str] = None


class BlockIPRequest(BaseModel):
    ip: str
    reason: str = "Flagged by SOC analyst"


class IPScanRequest(BaseModel):
    ip: str


class PhishingScanRequest(BaseModel):
    url: str = ""
    sender: str = ""
    email_subject: str = ""
    email_body: str = ""


class SimulationControlRequest(BaseModel):
    enabled: bool
    interval_seconds: float = Field(default=2.8, ge=0.8, le=15.0)


class CopilotRequest(BaseModel):
    question: str = Field(..., min_length=2, max_length=800)


# ---------------- Health & Auth ----------------
@app.get("/api/health")
def health():
    return {
        "status": "online",
        "service": APP_NAME,
        "version": APP_VERSION,
        "storage_engine": storage.engine,
        "simulation_running": runtime.simulation_running,
        "ws_clients": len(ws_manager.active),
        "timestamp": utc_now_iso(),
    }


@app.post("/api/auth/login")
def login(req: LoginRequest):
    user = storage.get_user_by_email(req.email)
    if not user or not verify_password(req.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid email or password.")
    public_user = {k: v for k, v in user.items() if k != "password_hash"}
    token = create_access_token(public_user)
    return {"token": token, "user": public_user}


@app.post("/api/auth/register")
def register(req: RegisterRequest):
    if storage.get_user_by_email(req.email):
        raise HTTPException(status_code=409, detail="Email is already registered.")
    user = storage.create_user(name=req.name, email=req.email, password=req.password, role="analyst")
    token = create_access_token(user)
    return {"token": token, "user": user}


@app.get("/api/auth/me")
def me(user: dict[str, Any] = Depends(require_user)):
    return {"user": user}


# ---------------- Dashboard & Telemetry ----------------
@app.get("/api/dashboard/summary")
def dashboard_summary():
    summary = storage.get_summary_metrics()
    summary["host_telemetry"] = collect_host_telemetry()
    summary["simulation_running"] = runtime.simulation_running
    summary["model_metrics"] = ml_engine.metrics
    return summary


@app.get("/api/telemetry")
def telemetry():
    return collect_host_telemetry()


@app.get("/api/ml/metrics")
def ml_metrics():
    return ml_engine.metrics


@app.post("/api/ml/retrain")
def retrain_models(user: dict[str, Any] = Depends(require_user)):
    return {"status": "retrained", "metrics": ml_engine.train()}


# ---------------- Events & Simulator ----------------
@app.get("/api/events")
def list_events(limit: int = Query(default=80, le=500), threats_only: bool = False, source_mode: Optional[str] = None):
    return {"events": storage.list_events(limit=limit, threats_only=threats_only, source_mode=source_mode)}


@app.post("/api/events/ingest")
async def ingest_event(req: IngestEventRequest):
    result = await process_and_record_event(req.model_dump())
    return result


@app.post("/api/simulation")
async def control_simulation(req: SimulationControlRequest):
    runtime.simulation_interval = req.interval_seconds
    if req.enabled and not runtime.simulation_running:
        runtime.simulation_running = True
        runtime.sim_task = asyncio.create_task(_simulation_loop())
    elif not req.enabled and runtime.simulation_running:
        runtime.simulation_running = False
        if runtime.sim_task:
            runtime.sim_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await runtime.sim_task
            runtime.sim_task = None
    await ws_manager.broadcast({"type": "simulation_status", "data": {"running": runtime.simulation_running}})
    return {"simulation_running": runtime.simulation_running, "interval_seconds": runtime.simulation_interval}


# ---------------- Alerts & Blocklist ----------------
@app.get("/api/alerts")
def list_alerts(limit: int = Query(default=100, le=500), severity: Optional[str] = None, status: Optional[str] = None):
    return {"alerts": storage.list_alerts(limit=limit, severity=severity, status=status)}


@app.patch("/api/alerts/{alert_id}")
async def update_alert(alert_id: str, req: AlertUpdateRequest, user: Optional[dict[str, Any]] = Depends(get_optional_user)):
    actor = (user or {}).get("name", "SOC Analyst")
    updated = storage.update_alert(alert_id, status=req.status, note=req.note, actor=actor)
    if not updated:
        raise HTTPException(status_code=404, detail="Alert not found.")
    await ws_manager.broadcast({"type": "alert_updated", "data": updated})
    return {"alert": updated}


@app.get("/api/blocklist")
def list_blocklist():
    return {"blocklist": storage.list_blocklist()}


@app.post("/api/blocklist")
async def add_blocklist(req: BlockIPRequest, user: Optional[dict[str, Any]] = Depends(get_optional_user)):
    actor = (user or {}).get("email", "soc-analyst")
    entry = storage.block_ip(req.ip, req.reason, added_by=actor)
    await ws_manager.broadcast({"type": "blocklist_updated", "data": storage.list_blocklist()})
    return {"entry": entry}


@app.delete("/api/blocklist/{ip}")
async def remove_blocklist(ip: str):
    removed = storage.unblock_ip(ip)
    if not removed:
        raise HTTPException(status_code=404, detail="IP not found in blocklist.")
    await ws_manager.broadcast({"type": "blocklist_updated", "data": storage.list_blocklist()})
    return {"removed": True, "ip": ip}


# ---------------- Scanners: Malware, IP Intel, Phishing ----------------
@app.post("/api/scan/file")
async def scan_file(file: UploadFile = File(...)):
    content = await file.read()
    if len(content) > 10 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Max file size is 10 MB.")
    result = scan_file_bytes(file.filename or "uploaded_file.bin", content)
    saved = storage.save_scan(result)
    if saved["risk_score"] >= 50:
        alert = storage.save_alert(
            {
                "timestamp": saved["timestamp"],
                "title": f"Malware scan flagged {saved['target']} ({saved['verdict']})",
                "category": "Malware Artifact",
                "severity": saved["severity"],
                "risk_score": saved["risk_score"],
                "source_ip": "local-upload",
                "mitre_id": saved["findings"][0]["mitre"] if saved.get("findings") else "T1204",
                "source_mode": "live",
                "reasons": [f["detail"] for f in saved.get("findings", [])],
                "status": "open",
            }
        )
        await ws_manager.broadcast({"type": "alert", "data": alert})
    return saved


@app.post("/api/scan/ip")
def scan_ip(req: IPScanRequest):
    stats = storage.get_ip_event_stats(req.ip.strip())
    is_blocked = storage.is_ip_blocked(req.ip.strip())
    result = analyze_ip(req.ip, db_stats=stats, is_blocked=is_blocked)
    if result.get("valid"):
        return storage.save_scan(result)
    raise HTTPException(status_code=400, detail=result.get("error", "Invalid IP address."))


@app.post("/api/scan/phishing")
async def scan_phishing(req: PhishingScanRequest):
    if not any([req.url.strip(), req.email_body.strip(), req.email_subject.strip()]):
        raise HTTPException(status_code=400, detail="Provide a URL or email content to analyze.")
    result = analyze_phishing(
        ml_engine=ml_engine,
        url=req.url,
        email_subject=req.email_subject,
        email_body=req.email_body,
        sender=req.sender,
    )
    saved = storage.save_scan(result)
    if saved["risk_score"] >= 65:
        alert = storage.save_alert(
            {
                "timestamp": saved["timestamp"],
                "title": f"Phishing detected: {saved['target'][:45]}",
                "category": "Phishing",
                "severity": saved["severity"],
                "risk_score": saved["risk_score"],
                "source_ip": "email-url-scanner",
                "mitre_id": "T1566",
                "source_mode": "live",
                "reasons": saved.get("reasons", []),
                "status": "open",
            }
        )
        await ws_manager.broadcast({"type": "alert", "data": alert})
    return saved


@app.get("/api/scans")
def list_scans(scan_type: Optional[str] = None, limit: int = Query(default=30, le=100)):
    return {"scans": storage.list_scans(scan_type=scan_type, limit=limit)}


# ---------------- Reports ----------------
@app.get("/api/reports/generate")
def generate_report(period: str = Query(default="daily"), format: str = Query(default="json")):
    report = build_report_data(storage, period=period)
    fmt = format.lower()
    if fmt == "csv":
        csv_text = render_report_csv(report)
        return Response(
            content=csv_text,
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="sentinelai_{period}_report.csv"'},
        )
    if fmt == "pdf":
        pdf_bytes = render_report_pdf(report)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="sentinelai_{period}_report.pdf"'},
        )
    return JSONResponse(report)


# ---------------- AI Security Copilot ----------------
@app.post("/api/copilot/ask")
def copilot_ask(req: CopilotRequest):
    return answer_copilot(req.question, storage)


# ---------------- WebSocket Live Stream ----------------
@app.websocket("/ws/live")
async def websocket_live(ws: WebSocket):
    await ws_manager.connect(ws)
    try:
        await ws.send_text(
            json.dumps(
                {
                    "type": "connected",
                    "data": {
                        "message": "Connected to SentinelAI real-time stream",
                        "storage_engine": storage.engine,
                        "simulation_running": runtime.simulation_running,
                    },
                }
            )
        )
        await ws.send_text(json.dumps({"type": "telemetry", "data": collect_host_telemetry()}))
        while True:
            msg = await ws.receive_text()
            if msg == "ping":
                await ws.send_text(json.dumps({"type": "pong"}))
    except WebSocketDisconnect:
        ws_manager.disconnect(ws)
    except Exception:
        ws_manager.disconnect(ws)


# ---------------- Optional Single-URL Frontend Serving (Production / Render) ----------------
_FRONTEND_DIST = Path(__file__).resolve().parent.parent.parent / "frontend" / "dist"
if _FRONTEND_DIST.is_dir():
    _assets_dir = _FRONTEND_DIST / "assets"
    if _assets_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=str(_assets_dir)), name="assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    def serve_spa(full_path: str):
        if full_path.startswith(("api/", "ws/", "docs", "redoc", "openapi.json")):
            raise HTTPException(status_code=404, detail="Not found")
        candidate = _FRONTEND_DIST / full_path
        if full_path and candidate.is_file():
            return FileResponse(str(candidate))
        return FileResponse(str(_FRONTEND_DIST / "index.html"))
