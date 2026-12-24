import os
import re
import zipfile
import tempfile
import httpx
from fastapi import FastAPI, HTTPException, UploadFile, File, Header
from fastapi.responses import FileResponse
from pydantic import BaseModel
from app.scanner import RULES, scan_directory, calculate_score, get_file_type, scan_python_ast
from app.domain_scanner import scan_domain
from app.database import (
    init_db,
    save_scan,
    list_scans,
    get_scan,
    delete_scan,
    get_or_create_profile,
    check_and_increment_quota,
)

app = FastAPI(title="ShieldScan API")
MAX_ZIP_SIZE = 500 * 1024 * 1024
MAX_UNCOMPRESSED_SIZE = 2 * 1024 * 1024 * 1024
FREE_DAILY_LIMIT = 5

SUPABASE_URL = os.getenv("SUPABASE_URL", "").rstrip("/")
SUPABASE_ANON_KEY = os.getenv("SUPABASE_ANON_KEY", "").strip()
AUTH_ENABLED = bool(SUPABASE_URL and SUPABASE_ANON_KEY)

init_db()


class CodeRequest(BaseModel):
    filename: str = "snippet.py"
    code: str


class FolderRequest(BaseModel):
    path: str = "test_samples"


class DomainRequest(BaseModel):
    url: str


class FixRequest(BaseModel):
    rule_id: str
    title: str
    file: str
    snippet: str


def redact_secrets(text: str) -> str:
    text = re.sub(
        r'(?i)((?:api_key|secret_key|master_key|admin_key|jwt_secret|password|passwd|token|private_key)\s*[:=]\s*["\'])[^"\']+(["\'])',
        r'\1[REDACTED_SECRET]\2',
        text
    )
    text = re.sub(r'\bAKIA[0-9A-Z]{16}\b', '[REDACTED_AWS_KEY]', text)
    text = re.sub(r'\b(ghp_[A-Za-z0-9]{20,}|gsk_[A-Za-z0-9]{20,}|sk_live_[A-Za-z0-9]{16,})\b', '[REDACTED_TOKEN]', text)
    return text


def verify_user_token(authorization: str | None) -> dict | None:
    """Verifies a Supabase Bearer JWT and returns {'id', 'email'} or None."""
    if not AUTH_ENABLED:
        return None
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="يرجى تسجيل الدخول بحساب GitHub لاستخدام هذه الميزة (رفع ZIP، السجل، أو الإصلاح بالذكاء الاصطناعي).")

    token = authorization.split(" ", 1)[1].strip()
    if not token:
        raise HTTPException(status_code=401, detail="جلسة الدخول غير صالحة، يرجى تسجيل الدخول مجدداً.")

    try:
        resp = httpx.get(
            f"{SUPABASE_URL}/auth/v1/user",
            headers={
                "apikey": SUPABASE_ANON_KEY,
                "Authorization": f"Bearer {token}",
            },
            timeout=10.0,
        )
        if resp.status_code != 200:
            raise HTTPException(status_code=401, detail="انتهت جلسة الدخول، يرجى تسجيل الدخول بحساب GitHub مجدداً.")
        data = resp.json()
        return {
            "id": data.get("id"),
            "email": data.get("email") or data.get("user_metadata", {}).get("user_name") or "",
        }
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=503, detail="تعذر التحقق من جلسة الدخول حالياً.")


def enforce_user_quota(authorization: str | None) -> tuple[str | None, dict | None]:
    """Requires login (when AUTH_ENABLED) and enforces daily quota."""
    user = verify_user_token(authorization)
    if not user:
        return None, None
    allowed, profile = check_and_increment_quota(
        user["id"], user["email"], free_daily_limit=FREE_DAILY_LIMIT
    )
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail=f"استهلكت الحد اليومي للباقة المجانية ({FREE_DAILY_LIMIT} فحوصات يومياً). قم بالترقية لباقة Pro للحصول على فحوصات غير محدودة."
        )
    quota_info = {
        "plan": profile.get("plan", "free"),
        "daily_scans_used": profile.get("daily_scans_used", 0),
        "daily_limit": None if profile.get("plan") == "pro" else FREE_DAILY_LIMIT,
    }
    return user["id"], quota_info


def optional_user_quota(authorization: str | None) -> tuple[str | None, dict | None]:
    """Allows instant Guest Trial without login; tracks quota & history if logged in."""
    if not AUTH_ENABLED or not authorization or not authorization.lower().startswith("bearer "):
        return None, None
    return enforce_user_quota(authorization)


@app.get("/")
def serve_dashboard():
    return FileResponse("app/index.html")


@app.get("/api/auth-config")
def api_auth_config():
    return {
        "auth_enabled": AUTH_ENABLED,
        "supabase_url": SUPABASE_URL if AUTH_ENABLED else "",
        "supabase_anon_key": SUPABASE_ANON_KEY if AUTH_ENABLED else "",
        "free_daily_limit": FREE_DAILY_LIMIT,
    }


@app.get("/api/me")
def api_me(authorization: str | None = Header(default=None)):
    if not AUTH_ENABLED:
        return {"auth_enabled": False, "plan": "pro", "daily_scans_used": 0, "daily_limit": None}
    user = verify_user_token(authorization)
    profile = get_or_create_profile(user["id"], user["email"])
    plan = (profile.get("plan") or "free").lower()
    return {
        "auth_enabled": True,
        "id": user["id"],
        "email": profile.get("email") or user["email"],
        "plan": plan,
        "daily_scans_used": int(profile.get("daily_scans_used") or 0),
        "daily_limit": None if plan == "pro" else FREE_DAILY_LIMIT,
    }


@app.post("/api/scan-code")
def api_scan_code(req: CodeRequest, authorization: str | None = Header(default=None)):
    user_id, quota_info = optional_user_quota(authorization)
    findings = []
    ftype = get_file_type(req.filename)
    for line_num, line in enumerate(req.code.splitlines(), start=1):
        for rule in RULES:
            if rule["types"] is not None and ftype not in rule["types"]:
                continue
            if re.search(rule["pattern"], line):
                findings.append({
                    "category": "DOCKER" if ftype == "dockerfile" else "SAST",
                    "file": req.filename,
                    "line": line_num,
                    "rule_id": rule["id"],
                    "title": rule["title"],
                    "severity": rule["severity"],
                    "snippet": line.strip()[:95],
                    "fix": rule["fix"]
                })

    if ftype == ".py":
        findings.extend(scan_python_ast(req.code, req.filename))

    report = {
        "target": req.filename,
        "security_score": calculate_score(findings),
        "total_issues": len(findings),
        "findings": findings
    }
    if user_id or not AUTH_ENABLED:
        report["scan_id"] = save_scan("CODE", report, user_id=user_id)
    if quota_info:
        report["quota"] = quota_info
    return report


@app.post("/api/scan-folder")
def api_scan_folder(req: FolderRequest, authorization: str | None = Header(default=None)):
    user_id, quota_info = enforce_user_quota(authorization)
    if not os.path.isdir(req.path):
        raise HTTPException(status_code=400, detail="Folder path not found.")
    report = scan_directory(req.path)
    report["scan_id"] = save_scan("FOLDER", report, user_id=user_id)
    if quota_info:
        report["quota"] = quota_info
    return report


@app.post("/api/scan-domain")
def api_scan_domain(req: DomainRequest, authorization: str | None = Header(default=None)):
    user_id, quota_info = optional_user_quota(authorization)
    try:
        report = scan_domain(req.url)
        if user_id or not AUTH_ENABLED:
            report["scan_id"] = save_scan("DOMAIN", report, user_id=user_id)
        if quota_info:
            report["quota"] = quota_info
        return report
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/api/scan-zip")
async def api_scan_zip(file: UploadFile = File(...), authorization: str | None = Header(default=None)):
    user_id, quota_info = enforce_user_quota(authorization)
    if not file.filename.lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="Only .zip files are allowed.")

    with tempfile.TemporaryDirectory() as tmp_dir:
        zip_path = os.path.join(tmp_dir, "upload.zip")
        extract_dir = os.path.join(tmp_dir, "extracted")
        os.makedirs(extract_dir, exist_ok=True)

        total_bytes = 0
        with open(zip_path, "wb") as out_file:
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > MAX_ZIP_SIZE:
                    raise HTTPException(status_code=400, detail="File exceeds 500MB limit.")
                out_file.write(chunk)

        try:
            with zipfile.ZipFile(zip_path, "r") as zf:
                real_extract = os.path.realpath(extract_dir)
                total_uncompressed = 0
                for info in zf.infolist():
                    total_uncompressed += info.file_size
                    if total_uncompressed > MAX_UNCOMPRESSED_SIZE:
                        raise HTTPException(status_code=400, detail="Archive too large after extraction (Zip Bomb protection).")
                    dest_path = os.path.realpath(os.path.join(extract_dir, info.filename))
                    if not dest_path.startswith(real_extract + os.sep) and dest_path != real_extract:
                        raise HTTPException(status_code=400, detail="Unsafe ZIP archive detected (Zip Slip).")
                zf.extractall(extract_dir)
        except zipfile.BadZipFile:
            raise HTTPException(status_code=400, detail="Invalid or corrupted ZIP file.")

        report = scan_directory(extract_dir)
        report["target"] = file.filename
        report["scan_id"] = save_scan("ZIP", report, user_id=user_id)
        if quota_info:
            report["quota"] = quota_info
        return report


@app.get("/api/history")
def api_history(authorization: str | None = Header(default=None)):
    user = verify_user_token(authorization)
    user_id = user["id"] if user else None
    return {"scans": list_scans(user_id=user_id)}


@app.get("/api/history/{scan_id}")
def api_history_detail(scan_id: int, authorization: str | None = Header(default=None)):
    user = verify_user_token(authorization)
    user_id = user["id"] if user else None
    report = get_scan(scan_id, user_id=user_id)
    if not report:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return report


@app.delete("/api/history/{scan_id}")
def api_history_delete(scan_id: int, authorization: str | None = Header(default=None)):
    user = verify_user_token(authorization)
    user_id = user["id"] if user else None
    if not delete_scan(scan_id, user_id=user_id):
        raise HTTPException(status_code=404, detail="Scan not found.")
    return {"deleted": True}


@app.post("/api/ai-fix")
async def api_ai_fix(req: FixRequest, authorization: str | None = Header(default=None)):
    verify_user_token(authorization)
    api_key = os.getenv("GROQ_API_KEY")
    if not api_key:
        raise HTTPException(
            status_code=400,
            detail="GROQ_API_KEY is not set. Run: $env:GROQ_API_KEY='gsk_...' before starting the server."
        )

    safe_snippet = redact_secrets(req.snippet)
    prompt = (
        "Provide a concise fix for this security finding:\n"
        f"- Rule: {req.rule_id} ({req.title})\n"
        f"- Target/File: {req.file}\n"
        f"- Finding detail: {safe_snippet}\n\n"
        "Respond with:\n"
        "1) A 2-line explanation in clear Arabic of why it is risky.\n"
        "2) The corrected, secure code or server config snippet."
    )

    url = "https://api.groq.com/openai/v1/chat/completions"
    headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
    payload = {
        "model": "openai/gpt-oss-20b",
        "messages": [
            {"role": "system", "content": "You are a senior Application Security engineer."},
            {"role": "user", "content": prompt}
        ],
        "temperature": 0.2
    }

    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.post(url, headers=headers, json=payload)
        if resp.status_code != 200:
            raise HTTPException(status_code=502, detail=f"Groq API error: {resp.status_code}")
        data = resp.json()
        ai_text = data["choices"][0]["message"]["content"]
        return {"ai_fix": ai_text, "redacted_snippet": safe_snippet}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to contact AI service: {str(e)}")
