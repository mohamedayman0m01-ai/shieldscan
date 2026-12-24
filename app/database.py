import os
import json
import sqlite3
from datetime import datetime, date
import httpx

DB_PATH = "/tmp/shieldscan.db" if os.getenv("VERCEL") else "shieldscan.db"
SUPABASE_URL = os.getenv("SUPABASE_URL", "").rstrip("/")
SUPABASE_KEY = os.getenv("SUPABASE_SERVICE_ROLE_KEY", "").strip()
USE_SUPABASE = bool(SUPABASE_URL and SUPABASE_KEY)


def _supabase_headers(prefer: str | None = None) -> dict:
    headers = {
        "apikey": SUPABASE_KEY,
        "Content-Type": "application/json",
    }
    if SUPABASE_KEY.startswith("eyJ"):
        headers["Authorization"] = f"Bearer {SUPABASE_KEY}"
    if prefer:
        headers["Prefer"] = prefer
    return headers


def _sb_url(table: str) -> str:
    return f"{SUPABASE_URL}/rest/v1/{table}"


def _format_ts(ts: str) -> str:
    if not ts:
        return ""
    return ts[:19].replace("T", " ")


def init_db():
    if USE_SUPABASE:
        return
    conn = sqlite3.connect(DB_PATH)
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
    conn.commit()
    conn.close()


def save_scan(scan_type: str, report: dict, user_id: str | None = None) -> int:
    target = report.get("target", "unknown")
    score = int(report.get("security_score", 100))
    total = int(report.get("total_issues", len(report.get("findings", []))))

    if USE_SUPABASE:
        payload = {
            "scan_type": scan_type,
            "target": target,
            "security_score": score,
            "total_issues": total,
            "report_json": report,
        }
        if user_id:
            payload["user_id"] = user_id
        try:
            resp = httpx.post(
                _sb_url("scans"),
                headers=_supabase_headers(prefer="return=representation"),
                json=payload,
                timeout=10.0,
            )
            if resp.status_code in (200, 201):
                rows = resp.json()
                if rows and isinstance(rows, list):
                    return int(rows[0]["id"])
        except Exception:
            pass
        return 0

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO scans (scan_type, target, security_score, total_issues, report_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (scan_type, target, score, total, json.dumps(report), datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")),
    )
    scan_id = cur.lastrowid
    conn.commit()
    conn.close()
    return int(scan_id)


def list_scans(limit: int = 30, user_id: str | None = None) -> list[dict]:
    if USE_SUPABASE:
        params = {
            "select": "id,scan_type,target,security_score,total_issues,created_at",
            "order": "id.desc",
            "limit": str(limit),
        }
        if user_id:
            params["user_id"] = f"eq.{user_id}"
        try:
            resp = httpx.get(
                _sb_url("scans"),
                headers=_supabase_headers(),
                params=params,
                timeout=10.0,
            )
            if resp.status_code == 200:
                rows = resp.json()
                for row in rows:
                    row["created_at"] = _format_ts(row.get("created_at", ""))
                return rows
        except Exception:
            pass
        return []

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT id, scan_type, target, security_score, total_issues, created_at FROM scans ORDER BY id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_scan(scan_id: int, user_id: str | None = None) -> dict | None:
    if USE_SUPABASE:
        params = {
            "select": "id,report_json",
            "id": f"eq.{scan_id}",
            "limit": "1",
        }
        if user_id:
            params["user_id"] = f"eq.{user_id}"
        try:
            resp = httpx.get(
                _sb_url("scans"),
                headers=_supabase_headers(),
                params=params,
                timeout=10.0,
            )
            if resp.status_code == 200:
                rows = resp.json()
                if rows:
                    rep = rows[0].get("report_json")
                    if isinstance(rep, str):
                        rep = json.loads(rep)
                    if isinstance(rep, dict):
                        rep["scan_id"] = rows[0]["id"]
                        return rep
        except Exception:
            pass
        return None

    conn = sqlite3.connect(DB_PATH)
    row = conn.execute("SELECT report_json FROM scans WHERE id = ?", (scan_id,)).fetchone()
    conn.close()
    if not row:
        return None
    rep = json.loads(row[0])
    rep["scan_id"] = scan_id
    return rep


def delete_scan(scan_id: int, user_id: str | None = None) -> bool:
    if USE_SUPABASE:
        params = {"id": f"eq.{scan_id}"}
        if user_id:
            params["user_id"] = f"eq.{user_id}"
        try:
            resp = httpx.delete(
                _sb_url("scans"),
                headers=_supabase_headers(prefer="return=representation"),
                params=params,
                timeout=10.0,
            )
            if resp.status_code in (200, 204):
                return True
        except Exception:
            pass
        return False

    conn = sqlite3.connect(DB_PATH)
    cur = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
    deleted = cur.rowcount > 0
    conn.commit()
    conn.close()
    return deleted


# --- SaaS Profiles & Daily Quota Helpers (Ready for GitHub OAuth) ---

def get_or_create_profile(user_id: str, email: str = "") -> dict:
    default_profile = {
        "id": user_id,
        "email": email,
        "plan": "free",
        "daily_scans_used": 0,
        "last_scan_date": date.today().isoformat(),
    }
    if not USE_SUPABASE or not user_id:
        return default_profile

    try:
        resp = httpx.get(
            _sb_url("profiles"),
            headers=_supabase_headers(),
            params={"id": f"eq.{user_id}", "limit": "1"},
            timeout=10.0,
        )
        if resp.status_code == 200 and resp.json():
            return resp.json()[0]

        create_resp = httpx.post(
            _sb_url("profiles"),
            headers=_supabase_headers(prefer="return=representation"),
            json=default_profile,
            timeout=10.0,
        )
        if create_resp.status_code in (200, 201) and create_resp.json():
            return create_resp.json()[0]
    except Exception:
        pass
    return default_profile


def check_and_increment_quota(user_id: str, email: str = "", free_daily_limit: int = 5) -> tuple[bool, dict]:
    """Checks daily scan quota for free users and increments usage if allowed."""
    profile = get_or_create_profile(user_id, email)
    plan = (profile.get("plan") or "free").lower()
    today_str = date.today().isoformat()

    if plan == "pro":
        return True, profile

    last_date = str(profile.get("last_scan_date") or "")[:10]
    used = int(profile.get("daily_scans_used") or 0)
    if last_date != today_str:
        used = 0

    if used >= free_daily_limit:
        return False, profile

    new_used = used + 1
    profile["daily_scans_used"] = new_used
    profile["last_scan_date"] = today_str

    if USE_SUPABASE and user_id:
        try:
            httpx.patch(
                _sb_url("profiles"),
                headers=_supabase_headers(),
                params={"id": f"eq.{user_id}"},
                json={"daily_scans_used": new_used, "last_scan_date": today_str},
                timeout=10.0,
            )
        except Exception:
            pass

    return True, profile
