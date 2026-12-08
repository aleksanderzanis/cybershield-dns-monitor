"""Small SQLite storage layer for DNS checks and the watchlist."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path(__file__).with_name("dns_monitor.db")


def _connect():
    connection = sqlite3.connect(DB_PATH, timeout=10)
    connection.row_factory = sqlite3.Row
    return connection


def init_db():
    with _connect() as connection:
        connection.execute(
            """CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL,
                checked_at TEXT NOT NULL,
                summary TEXT NOT NULL,
                warning_count INTEGER NOT NULL,
                result_json TEXT NOT NULL
            )"""
        )
        connection.execute(
            """CREATE TABLE IF NOT EXISTS watchlist (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL UNIQUE,
                added_at TEXT NOT NULL
            )"""
        )


def save_scan(result: dict):
    with _connect() as connection:
        connection.execute(
            "INSERT INTO scans (domain, checked_at, summary, warning_count, result_json) VALUES (?, ?, ?, ?, ?)",
            (
                result["domain"],
                result["checked_at"],
                result["summary"],
                int(result.get("warning_count", 0)),
                json.dumps(result),
            ),
        )


def get_history(limit: int = 30) -> list[dict]:
    limit = max(1, min(int(limit), 100))
    with _connect() as connection:
        rows = connection.execute(
            "SELECT id, domain, checked_at, summary, warning_count FROM scans ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]


def get_watchlist() -> list[dict]:
    with _connect() as connection:
        rows = connection.execute(
            "SELECT id, domain, added_at FROM watchlist ORDER BY domain COLLATE NOCASE"
        ).fetchall()
    return [dict(row) for row in rows]


def add_watch_domain(domain: str) -> dict:
    with _connect() as connection:
        count = connection.execute("SELECT COUNT(*) FROM watchlist").fetchone()[0]
        existing = connection.execute(
            "SELECT id, domain, added_at FROM watchlist WHERE domain = ? COLLATE NOCASE",
            (domain,),
        ).fetchone()
        if existing:
            return dict(existing)
        if count >= 25:
            raise RuntimeError("The watchlist is limited to 25 domains in this beginner version.")
        added_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        cursor = connection.execute(
            "INSERT INTO watchlist (domain, added_at) VALUES (?, ?)",
            (domain, added_at),
        )
        return {"id": cursor.lastrowid, "domain": domain, "added_at": added_at}


def delete_watch_domain(item_id: int) -> bool:
    with _connect() as connection:
        cursor = connection.execute("DELETE FROM watchlist WHERE id = ?", (item_id,))
        return cursor.rowcount > 0
