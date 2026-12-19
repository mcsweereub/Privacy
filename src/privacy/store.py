"""SQLite storage: settings, found files and notifications."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .settings import DEFAULTS

SCHEMA = """
CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS found (
  id INTEGER PRIMARY KEY, path TEXT NOT NULL UNIQUE, name TEXT NOT NULL, size INTEGER, mtime REAL,
  score INTEGER NOT NULL, kinds TEXT NOT NULL, samples TEXT NOT NULL, places TEXT NOT NULL,
  first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open');
CREATE TABLE IF NOT EXISTS notifications (
  id INTEGER PRIMARY KEY, kind TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL, link TEXT,
  created_at TEXT NOT NULL, read INTEGER NOT NULL DEFAULT 0);
"""


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


class Store:
    def __init__(self, path: Path | str):
        self.db = sqlite3.connect(str(path), check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        with self.lock:
            self.db.executescript(SCHEMA)
            self.db.commit()

    def close(self) -> None:
        with self.lock:
            self.db.close()

    def rows(self, sql: str, args: tuple = ()) -> list[dict[str, Any]]:
        with self.lock:
            return [dict(r) for r in self.db.execute(sql, args).fetchall()]

    def exec(self, sql: str, args: tuple = ()) -> int:
        with self.lock:
            cur = self.db.execute(sql, args)
            self.db.commit()
            return cur.lastrowid or cur.rowcount

    def get(self, key: str, default: Any = None) -> Any:
        r = self.rows("SELECT value FROM kv WHERE key=?", (key,))
        return json.loads(r[0]["value"]) if r else default

    def put(self, key: str, value: Any) -> None:
        self.exec("INSERT INTO kv (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                  (key, json.dumps(value)))

    def settings(self) -> dict[str, Any]:
        return {**DEFAULTS, **(self.get("settings") or {})}

    def save_settings(self, patch: dict[str, Any]) -> dict[str, Any]:
        s = self.settings()
        s.update({k: v for k, v in patch.items() if k in DEFAULTS})
        self.put("settings", s)
        return s

    def notify(self, kind: str, title: str, body: str, link: str | None = None) -> None:
        with self.lock:
            self.db.execute("INSERT INTO notifications (kind, title, body, link, created_at) VALUES (?,?,?,?,?)",
                            (kind, title[:200], body[:1000], link, now()))
            self.db.execute("DELETE FROM notifications WHERE id NOT IN (SELECT id FROM notifications ORDER BY id DESC LIMIT 500)")
            self.db.commit()

    def notifications(self, after: int = 0, limit: int = 50) -> list[dict[str, Any]]:
        return self.rows("SELECT * FROM notifications WHERE id>? ORDER BY id DESC LIMIT ?", (after, limit))

    # -- found files ------------------------------------------------------------------------------
    def found(self, include_closed: bool = False) -> list[dict[str, Any]]:
        where = "" if include_closed else "WHERE status='open'"
        return [_found(r) for r in self.rows(f"SELECT * FROM found {where} ORDER BY score DESC, name")]

    def found_one(self, fid: int) -> dict[str, Any] | None:
        r = self.rows("SELECT * FROM found WHERE id=?", (fid,))
        return _found(r[0]) if r else None


def _found(r: dict[str, Any]) -> dict[str, Any]:
    for k in ("kinds", "samples", "places"):
        r[k] = json.loads(r[k])
    return r
