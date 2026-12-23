"""Hybrid storage layer: MongoDB primary via pymongo, automatic SQLite fallback."""
from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from .auth import hash_password
from .config import MONGO_DB_NAME, MONGO_FORCE, MONGO_URI, SQLITE_PATH


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class SentinelStorage:
    """Thread-safe repository supporting MongoDB or local SQLite seamlessly."""

    def __init__(self) -> None:
        self.engine = "sqlite"
        self._lock = threading.RLock()
        self._mongo_client = None
        self._mongo_db = None
        self._sqlite_conn: Optional[sqlite3.Connection] = None
        self._init_backend()
        self._seed_default_users()

    def _init_backend(self) -> None:
        # Try MongoDB first when pymongo is available
        try:
            from pymongo import MongoClient  # type: ignore

            client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=1200)
            client.admin.command("ping")
            self._mongo_client = client
            self._mongo_db = client[MONGO_DB_NAME]
            self.engine = "mongodb"
            self._ensure_mongo_indexes()
            return
        except Exception as exc:
            if MONGO_FORCE:
                raise RuntimeError(f"MongoDB required (MONGO_FORCE=true) but unreachable: {exc}") from exc

        # Graceful local SQLite fallback so platform works out of the box
        self.engine = "sqlite"
        self._sqlite_conn = sqlite3.connect(str(SQLITE_PATH), check_same_thread=False)
        self._sqlite_conn.row_factory = sqlite3.Row
        self._init_sqlite_schema()

    def _ensure_mongo_indexes(self) -> None:
        assert self._mongo_db is not None
        self._mongo_db.users.create_index("email", unique=True)
        self._mongo_db.events.create_index([("timestamp", -1)])
        self._mongo_db.events.create_index("source_ip")
        self._mongo_db.alerts.create_index([("timestamp", -1)])
        self._mongo_db.alerts.create_index("status")
        self._mongo_db.blocklist.create_index("ip", unique=True)
        self._mongo_db.scans.create_index([("timestamp", -1)])

    def _init_sqlite_schema(self) -> None:
        assert self._sqlite_conn is not None
        with self._lock:
            cur = self._sqlite_conn.cursor()
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    email TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'analyst',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS events (
                    id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    source_ip TEXT,
                    dest_ip TEXT,
                    method TEXT,
                    path TEXT,
                    status_code INTEGER,
                    event_type TEXT,
                    category TEXT,
                    severity TEXT,
                    risk_score REAL,
                    is_threat INTEGER,
                    source_mode TEXT,
                    payload_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp DESC);
                CREATE INDEX IF NOT EXISTS idx_events_ip ON events(source_ip);

                CREATE TABLE IF NOT EXISTS alerts (
                    id TEXT PRIMARY KEY,
                    event_id TEXT,
                    timestamp TEXT NOT NULL,
                    title TEXT NOT NULL,
                    category TEXT,
                    severity TEXT,
                    risk_score REAL,
                    source_ip TEXT,
                    status TEXT DEFAULT 'open',
                    mitre_id TEXT,
                    source_mode TEXT,
                    payload_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(timestamp DESC);
                CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);

                CREATE TABLE IF NOT EXISTS blocklist (
                    ip TEXT PRIMARY KEY,
                    reason TEXT,
                    added_by TEXT,
                    added_at TEXT NOT NULL,
                    active INTEGER DEFAULT 1
                );

                CREATE TABLE IF NOT EXISTS scans (
                    id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    scan_type TEXT NOT NULL,
                    target TEXT,
                    severity TEXT,
                    risk_score REAL,
                    payload_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_scans_ts ON scans(timestamp DESC);
                """
            )
            self._sqlite_conn.commit()

    def _seed_default_users(self) -> None:
        defaults = [
            ("SOC Admin", "admin@sentinel.ai", "Admin@123", "admin"),
            ("Lead Analyst", "analyst@sentinel.ai", "Analyst@123", "analyst"),
        ]
        for name, email, password, role in defaults:
            if not self.get_user_by_email(email):
                self.create_user(name=name, email=email, password=password, role=role)

    # ---------------- Users ----------------
    def get_user_by_email(self, email: str) -> Optional[dict[str, Any]]:
        email_norm = email.strip().lower()
        if self.engine == "mongodb":
            assert self._mongo_db is not None
            doc = self._mongo_db.users.find_one({"email": email_norm}, {"_id": 0})
            return dict(doc) if doc else None
        assert self._sqlite_conn is not None
        with self._lock:
            row = self._sqlite_conn.execute(
                "SELECT id, name, email, password_hash, role, created_at FROM users WHERE email = ?",
                (email_norm,),
            ).fetchone()
            return dict(row) if row else None

    def create_user(self, name: str, email: str, password: str, role: str = "analyst") -> dict[str, Any]:
        user = {
            "id": str(uuid.uuid4()),
            "name": name.strip(),
            "email": email.strip().lower(),
            "password_hash": hash_password(password),
            "role": role,
            "created_at": utc_now_iso(),
        }
        if self.engine == "mongodb":
            assert self._mongo_db is not None
            self._mongo_db.users.insert_one(dict(user))
            return {k: v for k, v in user.items() if k != "password_hash"}
        assert self._sqlite_conn is not None
        with self._lock:
            self._sqlite_conn.execute(
                "INSERT INTO users (id, name, email, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (user["id"], user["name"], user["email"], user["password_hash"], user["role"], user["created_at"]),
            )
            self._sqlite_conn.commit()
        return {k: v for k, v in user.items() if k != "password_hash"}

    # ---------------- Events ----------------
    def save_event(self, event: dict[str, Any]) -> dict[str, Any]:
        event = dict(event)
        event.setdefault("id", str(uuid.uuid4()))
        event.setdefault("timestamp", utc_now_iso())
        if self.engine == "mongodb":
            assert self._mongo_db is not None
            self._mongo_db.events.insert_one(dict(event))
            return event
        assert self._sqlite_conn is not None
        with self._lock:
            self._sqlite_conn.execute(
                """
                INSERT INTO events (
                    id, timestamp, source_ip, dest_ip, method, path, status_code,
                    event_type, category, severity, risk_score, is_threat, source_mode, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event["id"],
                    event["timestamp"],
                    event.get("source_ip"),
                    event.get("dest_ip"),
                    event.get("method"),
                    event.get("path"),
                    int(event.get("status_code") or 200),
                    event.get("event_type"),
                    event.get("category"),
                    event.get("severity"),
                    float(event.get("risk_score") or 0.0),
                    1 if event.get("is_threat") else 0,
                    event.get("source_mode", "live"),
                    json.dumps(event),
                ),
            )
            self._sqlite_conn.commit()
        return event

    def list_events(self, limit: int = 100, threats_only: bool = False, source_mode: Optional[str] = None) -> list[dict[str, Any]]:
        limit = max(1, min(500, limit))
        if self.engine == "mongodb":
            assert self._mongo_db is not None
            query: dict[str, Any] = {}
            if threats_only:
                query["is_threat"] = True
            if source_mode:
                query["source_mode"] = source_mode
            return list(self._mongo_db.events.find(query, {"_id": 0}).sort("timestamp", -1).limit(limit))
        assert self._sqlite_conn is not None
        clauses = []
        params: list[Any] = []
        if threats_only:
            clauses.append("is_threat = 1")
        if source_mode:
            clauses.append("source_mode = ?")
            params.append(source_mode)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        with self._lock:
            rows = self._sqlite_conn.execute(
                f"SELECT payload_json FROM events {where} ORDER BY timestamp DESC LIMIT ?",
                params,
            ).fetchall()
        return [json.loads(r["payload_json"]) for r in rows]

    def get_ip_event_stats(self, ip: str) -> dict[str, Any]:
        if self.engine == "mongodb":
            assert self._mongo_db is not None
            total = self._mongo_db.events.count_documents({"source_ip": ip})
            threats = self._mongo_db.events.count_documents({"source_ip": ip, "is_threat": True})
            critical = self._mongo_db.events.count_documents({"source_ip": ip, "severity": "Critical"})
            last = self._mongo_db.events.find_one({"source_ip": ip}, {"_id": 0, "timestamp": 1, "category": 1}, sort=[("timestamp", -1)])
            return {
                "total_events": total,
                "threat_events": threats,
                "critical_events": critical,
                "last_seen": last.get("timestamp") if last else None,
                "last_category": last.get("category") if last else None,
            }
        assert self._sqlite_conn is not None
        with self._lock:
            total = self._sqlite_conn.execute("SELECT COUNT(*) FROM events WHERE source_ip = ?", (ip,)).fetchone()[0]
            threats = self._sqlite_conn.execute(
                "SELECT COUNT(*) FROM events WHERE source_ip = ? AND is_threat = 1", (ip,)
            ).fetchone()[0]
            critical = self._sqlite_conn.execute(
                "SELECT COUNT(*) FROM events WHERE source_ip = ? AND severity = 'Critical'", (ip,)
            ).fetchone()[0]
            last = self._sqlite_conn.execute(
                "SELECT timestamp, category FROM events WHERE source_ip = ? ORDER BY timestamp DESC LIMIT 1",
                (ip,),
            ).fetchone()
        return {
            "total_events": total,
            "threat_events": threats,
            "critical_events": critical,
            "last_seen": last["timestamp"] if last else None,
            "last_category": last["category"] if last else None,
        }

    # ---------------- Alerts ----------------
    def save_alert(self, alert: dict[str, Any]) -> dict[str, Any]:
        alert = dict(alert)
        alert.setdefault("id", str(uuid.uuid4()))
        alert.setdefault("timestamp", utc_now_iso())
        alert.setdefault("status", "open")
        alert.setdefault("notes", [])
        if self.engine == "mongodb":
            assert self._mongo_db is not None
            self._mongo_db.alerts.insert_one(dict(alert))
            return alert
        assert self._sqlite_conn is not None
        with self._lock:
            self._sqlite_conn.execute(
                """
                INSERT INTO alerts (
                    id, event_id, timestamp, title, category, severity, risk_score,
                    source_ip, status, mitre_id, source_mode, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert["id"],
                    alert.get("event_id"),
                    alert["timestamp"],
                    alert.get("title", "Security Alert"),
                    alert.get("category"),
                    alert.get("severity"),
                    float(alert.get("risk_score") or 0.0),
                    alert.get("source_ip"),
                    alert.get("status", "open"),
                    alert.get("mitre_id"),
                    alert.get("source_mode", "live"),
                    json.dumps(alert),
                ),
            )
            self._sqlite_conn.commit()
        return alert

    def list_alerts(
        self,
        limit: int = 100,
        severity: Optional[str] = None,
        status: Optional[str] = None,
    ) -> list[dict[str, Any]]:
        limit = max(1, min(500, limit))
        if self.engine == "mongodb":
            assert self._mongo_db is not None
            query: dict[str, Any] = {}
            if severity and severity.lower() != "all":
                query["severity"] = severity
            if status and status.lower() != "all":
                query["status"] = status
            return list(self._mongo_db.alerts.find(query, {"_id": 0}).sort("timestamp", -1).limit(limit))
        assert self._sqlite_conn is not None
        clauses = []
        params: list[Any] = []
        if severity and severity.lower() != "all":
            clauses.append("severity = ?")
            params.append(severity)
        if status and status.lower() != "all":
            clauses.append("status = ?")
            params.append(status)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        with self._lock:
            rows = self._sqlite_conn.execute(
                f"SELECT payload_json FROM alerts {where} ORDER BY timestamp DESC LIMIT ?",
                params,
            ).fetchall()
        return [json.loads(r["payload_json"]) for r in rows]

    def update_alert(self, alert_id: str, status: Optional[str] = None, note: Optional[str] = None, actor: str = "analyst") -> Optional[dict[str, Any]]:
        if self.engine == "mongodb":
            assert self._mongo_db is not None
            alert = self._mongo_db.alerts.find_one({"id": alert_id}, {"_id": 0})
            if not alert:
                return None
            if status:
                alert["status"] = status
            if note:
                alert.setdefault("notes", []).append({"author": actor, "text": note, "timestamp": utc_now_iso()})
            alert["updated_at"] = utc_now_iso()
            self._mongo_db.alerts.replace_one({"id": alert_id}, dict(alert))
            return alert
        assert self._sqlite_conn is not None
        with self._lock:
            row = self._sqlite_conn.execute("SELECT payload_json FROM alerts WHERE id = ?", (alert_id,)).fetchone()
            if not row:
                return None
            alert = json.loads(row["payload_json"])
            if status:
                alert["status"] = status
            if note:
                alert.setdefault("notes", []).append({"author": actor, "text": note, "timestamp": utc_now_iso()})
            alert["updated_at"] = utc_now_iso()
            self._sqlite_conn.execute(
                "UPDATE alerts SET status = ?, payload_json = ? WHERE id = ?",
                (alert["status"], json.dumps(alert), alert_id),
            )
            self._sqlite_conn.commit()
            return alert

    # ---------------- Blocklist ----------------
    def is_ip_blocked(self, ip: str) -> bool:
        if self.engine == "mongodb":
            assert self._mongo_db is not None
            return self._mongo_db.blocklist.count_documents({"ip": ip, "active": True}) > 0
        assert self._sqlite_conn is not None
        with self._lock:
            row = self._sqlite_conn.execute(
                "SELECT active FROM blocklist WHERE ip = ? AND active = 1", (ip,)
            ).fetchone()
            return row is not None

    def block_ip(self, ip: str, reason: str, added_by: str = "system") -> dict[str, Any]:
        entry = {
            "ip": ip.strip(),
            "reason": reason.strip(),
            "added_by": added_by,
            "added_at": utc_now_iso(),
            "active": True,
        }
        if self.engine == "mongodb":
            assert self._mongo_db is not None
            self._mongo_db.blocklist.replace_one({"ip": entry["ip"]}, dict(entry), upsert=True)
            return entry
        assert self._sqlite_conn is not None
        with self._lock:
            self._sqlite_conn.execute(
                """
                INSERT INTO blocklist (ip, reason, added_by, added_at, active)
                VALUES (?, ?, ?, ?, 1)
                ON CONFLICT(ip) DO UPDATE SET reason = excluded.reason, added_by = excluded.added_by,
                added_at = excluded.added_at, active = 1
                """,
                (entry["ip"], entry["reason"], entry["added_by"], entry["added_at"]),
            )
            self._sqlite_conn.commit()
        return entry

    def unblock_ip(self, ip: str) -> bool:
        if self.engine == "mongodb":
            assert self._mongo_db is not None
            res = self._mongo_db.blocklist.delete_one({"ip": ip})
            return res.deleted_count > 0
        assert self._sqlite_conn is not None
        with self._lock:
            cur = self._sqlite_conn.execute("DELETE FROM blocklist WHERE ip = ?", (ip,))
            self._sqlite_conn.commit()
            return cur.rowcount > 0

    def list_blocklist(self) -> list[dict[str, Any]]:
        if self.engine == "mongodb":
            assert self._mongo_db is not None
            return list(self._mongo_db.blocklist.find({"active": True}, {"_id": 0}).sort("added_at", -1))
        assert self._sqlite_conn is not None
        with self._lock:
            rows = self._sqlite_conn.execute(
                "SELECT ip, reason, added_by, added_at, active FROM blocklist WHERE active = 1 ORDER BY added_at DESC"
            ).fetchall()
        return [{**dict(r), "active": bool(r["active"])} for r in rows]

    # ---------------- Scans ----------------
    def save_scan(self, scan: dict[str, Any]) -> dict[str, Any]:
        scan = dict(scan)
        scan.setdefault("id", str(uuid.uuid4()))
        scan.setdefault("timestamp", utc_now_iso())
        if self.engine == "mongodb":
            assert self._mongo_db is not None
            self._mongo_db.scans.insert_one(dict(scan))
            return scan
        assert self._sqlite_conn is not None
        with self._lock:
            self._sqlite_conn.execute(
                """
                INSERT INTO scans (id, timestamp, scan_type, target, severity, risk_score, payload_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan["id"],
                    scan["timestamp"],
                    scan["scan_type"],
                    scan.get("target"),
                    scan.get("severity"),
                    float(scan.get("risk_score") or 0.0),
                    json.dumps(scan),
                ),
            )
            self._sqlite_conn.commit()
        return scan

    def list_scans(self, scan_type: Optional[str] = None, limit: int = 40) -> list[dict[str, Any]]:
        if self.engine == "mongodb":
            assert self._mongo_db is not None
            query = {"scan_type": scan_type} if scan_type else {}
            return list(self._mongo_db.scans.find(query, {"_id": 0}).sort("timestamp", -1).limit(limit))
        assert self._sqlite_conn is not None
        with self._lock:
            if scan_type:
                rows = self._sqlite_conn.execute(
                    "SELECT payload_json FROM scans WHERE scan_type = ? ORDER BY timestamp DESC LIMIT ?",
                    (scan_type, limit),
                ).fetchall()
            else:
                rows = self._sqlite_conn.execute(
                    "SELECT payload_json FROM scans ORDER BY timestamp DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [json.loads(r["payload_json"]) for r in rows]

    # ---------------- Analytics & Reports ----------------
    def get_events_since(self, days: int = 1) -> list[dict[str, Any]]:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
        if self.engine == "mongodb":
            assert self._mongo_db is not None
            return list(self._mongo_db.events.find({"timestamp": {"$gte": cutoff}}, {"_id": 0}).sort("timestamp", -1))
        assert self._sqlite_conn is not None
        with self._lock:
            rows = self._sqlite_conn.execute(
                "SELECT payload_json FROM events WHERE timestamp >= ? ORDER BY timestamp DESC",
                (cutoff,),
            ).fetchall()
        return [json.loads(r["payload_json"]) for r in rows]

    def get_alerts_since(self, days: int = 1) -> list[dict[str, Any]]:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
        if self.engine == "mongodb":
            assert self._mongo_db is not None
            return list(self._mongo_db.alerts.find({"timestamp": {"$gte": cutoff}}, {"_id": 0}).sort("timestamp", -1))
        assert self._sqlite_conn is not None
        with self._lock:
            rows = self._sqlite_conn.execute(
                "SELECT payload_json FROM alerts WHERE timestamp >= ? ORDER BY timestamp DESC",
                (cutoff,),
            ).fetchall()
        return [json.loads(r["payload_json"]) for r in rows]

    def get_summary_metrics(self) -> dict[str, Any]:
        events = self.list_events(limit=500)
        alerts = self.list_alerts(limit=500)
        blocked = self.list_blocklist()
        scans = self.list_scans(limit=100)

        threats = [e for e in events if e.get("is_threat")]
        critical_alerts = [a for a in alerts if a.get("severity") == "Critical" and a.get("status") != "resolved"]
        open_alerts = [a for a in alerts if a.get("status") == "open"]

        severity_counts = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
        category_counts: dict[str, int] = {}
        ip_counts: dict[str, int] = {}
        mitre_counts: dict[str, int] = {}

        for e in events:
            sev = e.get("severity", "Low")
            if sev in severity_counts:
                severity_counts[sev] += 1
            if e.get("is_threat"):
                cat = e.get("category") or "Suspicious"
                category_counts[cat] = category_counts.get(cat, 0) + 1
                ip = e.get("source_ip") or "unknown"
                ip_counts[ip] = ip_counts.get(ip, 0) + 1
                mitre = e.get("mitre_id")
                if mitre:
                    mitre_counts[mitre] = mitre_counts.get(mitre, 0) + 1

        # Build 12-bucket timeline from recent events
        now = datetime.now(timezone.utc)
        buckets = []
        for i in range(11, -1, -1):
            t_start = now - timedelta(minutes=(i + 1) * 5)
            t_end = now - timedelta(minutes=i * 5)
            ev_count = 0
            th_count = 0
            for e in events:
                try:
                    ts = datetime.fromisoformat(e["timestamp"].replace("Z", "+00:00"))
                    if t_start <= ts <= t_end:
                        ev_count += 1
                        if e.get("is_threat"):
                            th_count += 1
                except Exception:
                    continue
            buckets.append(
                {
                    "label": t_end.strftime("%H:%M"),
                    "events": ev_count,
                    "threats": th_count,
                }
            )

        top_ips = sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)[:8]
        avg_risk = round(sum(float(e.get("risk_score") or 0) for e in threats) / len(threats), 1) if threats else 0.0

        return {
            "total_events": len(events),
            "threats_detected": len(threats),
            "critical_alerts": len(critical_alerts),
            "open_alerts": len(open_alerts),
            "blocked_ips": len(blocked),
            "scans_completed": len(scans),
            "avg_threat_risk": avg_risk,
            "severity_breakdown": severity_counts,
            "category_breakdown": dict(sorted(category_counts.items(), key=lambda x: x[1], reverse=True)),
            "top_ips": [{"ip": ip, "count": c} for ip, c in top_ips],
            "mitre_tactics": dict(sorted(mitre_counts.items(), key=lambda x: x[1], reverse=True)),
            "timeline": buckets,
            "storage_engine": self.engine,
        }
