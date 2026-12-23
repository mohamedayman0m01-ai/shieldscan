import os
import json
import sqlite3
from datetime import datetime

DB_PATH = "/tmp/shieldscan.db" if os.getenv("VERCEL") else "shieldscan.db"



def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_conn() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_type TEXT NOT NULL,
                target TEXT NOT NULL,
                security_score INTEGER NOT NULL,
                total_issues INTEGER NOT NULL,
                report_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)


def save_scan(scan_type: str, report: dict) -> int:
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO scans (scan_type, target, security_score, total_issues, report_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                scan_type,
                report.get("target", "unknown"),
                int(report.get("security_score", 0)),
                int(report.get("total_issues", 0)),
                json.dumps(report, ensure_ascii=False),
                now,
            ),
        )
        return cur.lastrowid


def list_scans(limit: int = 30):
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT id, scan_type, target, security_score, total_issues, created_at
            FROM scans
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]


def get_scan(scan_id: int):
    with get_conn() as conn:
        row = conn.execute(
            "SELECT report_json FROM scans WHERE id = ?",
            (scan_id,),
        ).fetchone()
        return json.loads(row["report_json"]) if row else None


def delete_scan(scan_id: int) -> bool:
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        return cur.rowcount > 0
