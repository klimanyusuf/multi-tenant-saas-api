"""Data access. Every function takes tenant_id, and there is no unscoped query.

Tenant isolation is enforced here, not in the route handlers, so a new endpoint cannot forget it.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time


class Database:
    def __init__(self, path: str = ":memory:") -> None:
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS projects (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT NOT NULL,
                name TEXT NOT NULL,
                created_at REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS projects_tenant ON projects(tenant_id, id);
            CREATE TABLE IF NOT EXISTS webhook_events (
                event_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                payload TEXT NOT NULL,
                received_at REAL NOT NULL
            );
            """
        )

    def create_project(self, tenant_id: str, name: str) -> dict:
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO projects (tenant_id, name, created_at) VALUES (?, ?, ?)",
                (tenant_id, name, time.time()))
            return self._project(tenant_id, cur.lastrowid)

    def get_project(self, tenant_id: str, project_id: int) -> dict | None:
        with self._lock:
            return self._project(tenant_id, project_id)

    def _project(self, tenant_id: str, project_id: int) -> dict | None:
        row = self._conn.execute(
            "SELECT id, name, created_at FROM projects WHERE tenant_id = ? AND id = ?",
            (tenant_id, project_id)).fetchone()
        return dict(row) if row else None

    def list_projects(self, tenant_id: str, after_id: int, limit: int) -> list[dict]:
        """Keyset pagination: stable under concurrent inserts, unlike OFFSET."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, name, created_at FROM projects WHERE tenant_id = ? AND id > ? ORDER BY id LIMIT ?",
                (tenant_id, after_id, limit)).fetchall()
        return [dict(r) for r in rows]

    def record_webhook(self, event_id: str, tenant_id: str, payload: dict) -> bool:
        """Returns False if this event was already processed (idempotent receiver)."""
        with self._lock:
            cur = self._conn.execute(
                "INSERT OR IGNORE INTO webhook_events (event_id, tenant_id, payload, received_at) VALUES (?,?,?,?)",
                (event_id, tenant_id, json.dumps(payload), time.time()))
            return cur.rowcount == 1
