import os
import sqlite3
from pathlib import Path
from datetime import datetime, timezone

DB_PATH = Path(os.getenv("PHISHING_GUARD_DB", Path(__file__).resolve().parents[1] / "data" / "phishing_guard.db"))

def connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con

def init_db():
    with connect() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS verdicts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            verdict TEXT NOT NULL,
            confidence REAL NOT NULL,
            reasons TEXT NOT NULL,
            source TEXT DEFAULT 'dashboard',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS lists (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT NOT NULL UNIQUE,
            list_type TEXT NOT NULL CHECK(list_type IN ('allow','block')),
            note TEXT DEFAULT '',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            reason TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS model_versions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            version TEXT NOT NULL,
            metrics TEXT NOT NULL,
            activated_at TEXT NOT NULL
        );
        """)
        con.execute("INSERT OR IGNORE INTO lists(domain,list_type,note,created_at) VALUES(?,?,?,?)",
                    ("example.org", "allow", "Safe demonstration domain", now()))
        con.execute("INSERT OR IGNORE INTO lists(domain,list_type,note,created_at) VALUES(?,?,?,?)",
                    ("blocked-demo.invalid", "block", "Reserved demonstration domain", now()))

def now():
    return datetime.now(timezone.utc).isoformat()

def rows(sql, args=()):
    with connect() as con:
        return [dict(r) for r in con.execute(sql, args).fetchall()]

def execute(sql, args=()):
    with connect() as con:
        cur = con.execute(sql, args)
        con.commit()
        return cur.lastrowid
