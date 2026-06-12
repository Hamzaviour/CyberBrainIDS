import json
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.config import settings


class BrokerStore:
    def __init__(self, db_path: str | None = None):
        self.db_path = db_path or settings.database_path
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_db()

    @contextmanager
    def _conn(self):
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _init_db(self):
        with self._conn() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS alerts (
                    id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    src_ip TEXT,
                    dst_ip TEXT,
                    dst_port INTEGER,
                    features TEXT NOT NULL,
                    score REAL NOT NULL,
                    severity TEXT NOT NULL,
                    is_anomaly INTEGER NOT NULL DEFAULT 1
                );
                CREATE TABLE IF NOT EXISTS llm_reports (
                    alert_id TEXT PRIMARY KEY,
                    content TEXT NOT NULL,
                    rag_context TEXT,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (alert_id) REFERENCES alerts(id)
                );
                CREATE TABLE IF NOT EXISTS metrics_windows (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    packet_rate REAL,
                    bandwidth_bps REAL,
                    syn_ratio REAL,
                    risk_score REAL,
                    tcp_count INTEGER,
                    udp_count INTEGER,
                    icmp_count INTEGER,
                    other_count INTEGER
                );
                CREATE TABLE IF NOT EXISTS capture_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    message TEXT
                );
                """
            )

    def create_alert(self, payload: dict[str, Any]) -> dict[str, Any]:
        alert_id = payload.get("id") or str(uuid.uuid4())
        record = {
            "id": alert_id,
            "timestamp": payload.get("timestamp")
            or datetime.now(timezone.utc).isoformat(),
            "src_ip": payload.get("src_ip", ""),
            "dst_ip": payload.get("dst_ip", ""),
            "dst_port": payload.get("dst_port"),
            "features": json.dumps(payload.get("features", {})),
            "score": float(payload.get("score", 0)),
            "severity": payload.get("severity", "medium"),
            "is_anomaly": 1 if payload.get("is_anomaly", True) else 0,
        }
        with self._lock, self._conn() as conn:
            conn.execute(
                """
                INSERT INTO alerts (id, timestamp, src_ip, dst_ip, dst_port, features, score, severity, is_anomaly)
                VALUES (:id, :timestamp, :src_ip, :dst_ip, :dst_port, :features, :score, :severity, :is_anomaly)
                """,
                record,
            )
        return {**record, "features": payload.get("features", {})}

    def save_llm_report(
        self, alert_id: str, content: str | None, rag_context: str = ""
    ) -> None:
        safe_content = (content or "").strip()
        if not safe_content:
            safe_content = (
                "### Analysis Unavailable\n"
                "The LLM returned an empty response. "
                "Review the alert features and try exporting again later."
            )
        safe_context = (rag_context or "")[:50000]
        with self._lock, self._conn() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO llm_reports (alert_id, content, rag_context, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (
                    alert_id,
                    safe_content,
                    safe_context,
                    datetime.now(timezone.utc).isoformat(),
                ),
            )

    def save_metrics(self, metrics: dict[str, Any]) -> dict[str, Any]:
        record = {
            "timestamp": metrics.get("timestamp")
            or datetime.now(timezone.utc).isoformat(),
            "packet_rate": metrics.get("packet_rate", 0),
            "bandwidth_bps": metrics.get("bandwidth_bps", 0),
            "syn_ratio": metrics.get("syn_ratio", 0),
            "risk_score": metrics.get("risk_score", 0),
            "tcp_count": metrics.get("tcp_count", 0),
            "udp_count": metrics.get("udp_count", 0),
            "icmp_count": metrics.get("icmp_count", 0),
            "other_count": metrics.get("other_count", 0),
        }
        with self._lock, self._conn() as conn:
            cur = conn.execute(
                """
                INSERT INTO metrics_windows
                (timestamp, packet_rate, bandwidth_bps, syn_ratio, risk_score, tcp_count, udp_count, icmp_count, other_count)
                VALUES (:timestamp, :packet_rate, :bandwidth_bps, :syn_ratio, :risk_score, :tcp_count, :udp_count, :icmp_count, :other_count)
                """,
                record,
            )
            record["id"] = cur.lastrowid
        return record

    def log_capture_event(self, event_type: str, message: str) -> None:
        with self._lock, self._conn() as conn:
            conn.execute(
                "INSERT INTO capture_events (timestamp, event_type, message) VALUES (?, ?, ?)",
                (datetime.now(timezone.utc).isoformat(), event_type, message),
            )

    def get_alerts(self, limit: int = 50, offset: int = 0) -> list[dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM alerts ORDER BY timestamp DESC LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
        return [self._row_to_alert(r) for r in rows]

    def get_alert(self, alert_id: str) -> dict[str, Any] | None:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM alerts WHERE id = ?", (alert_id,)
            ).fetchone()
            if not row:
                return None
            alert = self._row_to_alert(row)
            report = conn.execute(
                "SELECT content, rag_context, created_at FROM llm_reports WHERE alert_id = ?",
                (alert_id,),
            ).fetchone()
            if report:
                alert["llm_report"] = {
                    "content": report["content"],
                    "rag_context": report["rag_context"],
                    "created_at": report["created_at"],
                }
            return alert

    def get_metrics(self, limit: int = 60) -> list[dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM metrics_windows ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in reversed(rows)]

    def export_alerts_json(self, path: str) -> None:
        alerts = self.get_alerts(limit=1000)
        Path(path).write_text(json.dumps(alerts, indent=2), encoding="utf-8")

    @staticmethod
    def _row_to_alert(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "timestamp": row["timestamp"],
            "src_ip": row["src_ip"],
            "dst_ip": row["dst_ip"],
            "dst_port": row["dst_port"],
            "features": json.loads(row["features"]),
            "score": row["score"],
            "severity": row["severity"],
            "is_anomaly": bool(row["is_anomaly"]),
        }


broker = BrokerStore()
