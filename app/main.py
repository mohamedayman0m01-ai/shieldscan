import os
import re
import zipfile
import tempfile
import httpx
from fastapi import FastAPI, HTTPException, UploadFile, File
from fastapi.responses import FileResponse
from pydantic import BaseModel
from app.scanner import RULES, scan_directory, calculate_score, get_file_type, scan_python_ast
from app.domain_scanner import scan_domain
from app.database import init_db, save_scan, list_scans, get_scan, delete_scan

app = FastAPI(title="ShieldScan API")
MAX_ZIP_SIZE = 500 * 1024 * 1024
MAX_UNCOMPRESSED_SIZE = 2 * 1024 * 1024 * 1024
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


@app.get("/")
def serve_dashboard():
    return FileResponse("app/index.html")


@app.post("/api/scan-code")
def api_scan_code(req: CodeRequest):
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
    report["scan_id"] = save_scan("CODE", report)
    return report


@app.post("/api/scan-folder")
def api_scan_folder(req: FolderRequest):
    if not os.path.isdir(req.path):
        raise HTTPException(status_code=400, detail="Folder path not found.")
    report = scan_directory(req.path)
    report["scan_id"] = save_scan("FOLDER", report)
    return report


@app.post("/api/scan-domain")
def api_scan_domain(req: DomainRequest):
    try:
        report = scan_domain(req.url)
        report["scan_id"] = save_scan("DOMAIN", report)
        return report
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/api/scan-zip")
async def api_scan_zip(file: UploadFile = File(...)):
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
        report["scan_id"] = save_scan("ZIP", report)
        return report


@app.get("/api/history")
def api_history():
    return {"scans": list_scans()}


@app.get("/api/history/{scan_id}")
def api_history_detail(scan_id: int):
    report = get_scan(scan_id)
    if not report:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return report


@app.delete("/api/history/{scan_id}")
def api_history_delete(scan_id: int):
    if not delete_scan(scan_id):
        raise HTTPException(status_code=404, detail="Scan not found.")
    return {"deleted": True}


@app.post("/api/ai-fix")
async def api_ai_fix(req: FixRequest):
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
