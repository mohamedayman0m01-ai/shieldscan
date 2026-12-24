import ast
import os
import re
import json
import httpx

RULES = [
    # --- Secrets (All files) ---
    {
        "id": "SECRET-001",
        "title": "Hardcoded API Key, Master Key, or Password",
        "severity": "HIGH",
        "types": None,
        "pattern": r'(?i)(?:^|[\s,{])(?:self\.)?[a-z0-9_]*(?:api_key|secret_key|master_key|admin_key|jwt_secret|backdoor|password|passwd|auth_token|access_token|token|private_key)[a-z0-9_]*\s*[:=]\s*["\'][^"\'{}\n]{4,}["\']',
        "fix": "Move the secret to an Environment Variable (.env) and rotate the exposed key."
    },
    {
        "id": "SECRET-002",
        "title": "Exposed AWS Access Key",
        "severity": "HIGH",
        "types": None,
        "pattern": r'\bAKIA[0-9A-Z]{16}\b',
        "fix": "Revoke this AWS key immediately in IAM and use IAM Roles or environment variables."
    },
    {
        "id": "SECRET-003",
        "title": "Exposed Private Key Material",
        "severity": "HIGH",
        "types": None,
        "pattern": r'-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----',
        "fix": "Remove private keys from source control immediately and regenerate new key pairs."
    },
    {
        "id": "SECRET-004",
        "title": "Exposed Provider API Token (GitHub / Groq / Stripe)",
        "severity": "HIGH",
        "types": None,
        "pattern": r'\b(ghp_[A-Za-z0-9]{20,}|gsk_[A-Za-z0-9]{20,}|sk_live_[A-Za-z0-9]{16,})\b',
        "fix": "Revoke the exposed token immediately and store secrets in a vault or env vars."
    },

    # --- Python ---
    {
        "id": "PY-001",
        "title": "Dangerous eval() or exec() Usage",
        "severity": "HIGH",
        "types": {".py"},
        "pattern": r'\b(eval|exec)\s*\(',
        "fix": "Avoid eval/exec on untrusted input; use json.loads or ast.literal_eval."
    },
    {
        "id": "PY-002",
        "title": "Command Injection Risk (shell=True)",
        "severity": "HIGH",
        "types": {".py"},
        "pattern": r'subprocess\.[a-zA-Z_]+\([^)]*shell\s*=\s*True',
        "fix": "Pass command arguments as a list with shell=False."
    },
    {
        "id": "PY-003",
        "title": "Insecure Deserialization (pickle / yaml.load)",
        "severity": "HIGH",
        "types": {".py"},
        "pattern": r'\b(pickle\.loads?|yaml\.load\s*\([^)]*(?!SafeLoader))',
        "fix": "Use json or yaml.safe_load() instead of pickle or unsafe yaml.load."
    },
    {
        "id": "PY-004",
        "title": "Hardcoded Credentials in SQL Statement",
        "severity": "HIGH",
        "types": {".py"},
        "pattern": r'(?i)INSERT\s+(?:OR\s+\w+\s+)?INTO\s+\w+\s*\([^)]*password[^)]*\)\s*VALUES\s*\([^)]*["\'][a-zA-Z0-9_@.!#$%^&*-]{3,}["\']',
        "fix": "Avoid seeding plaintext passwords in SQL statements; store salted hashes using bcrypt or argon2."
    },
    {
        "id": "PY-005",
        "title": "Sensitive Data Logged in Plaintext",
        "severity": "HIGH",
        "types": {".py"},
        "pattern": r'(?i)\b(?:write|print|logging\.(?:debug|info|warning|error|critical)|logger\.(?:debug|info|warning|error|critical))\s*\([^)]*(?:\{[^}]*(?:pass(?:word|wd)?|secret|token|api_key|master_key)[^}]*\}|(?:,|\+)\s*[a-z0-9_]*(?:pass(?:word|wd)?|secret|token|api_key|master_key)\b)',
        "fix": "Never log or print passwords, tokens, or secrets; log only non-sensitive metadata like username and status."
    },
    {
        "id": "PY-006",
        "title": "Verbose Database / SQL Error Exposure",
        "severity": "MEDIUM",
        "types": {".py"},
        "pattern": r'(?i)\b(?:print|return)\b[^\n]*(?:sql\s*error|database\s*error|db\s*error|traceback|query\s*:\s*\{)[^\n]*',
        "fix": "Show a generic error message to users and record technical error details internally in secure logs."
    },
    {
        "id": "PY-007",
        "title": "Insecure Plaintext Password / Backdoor Comparison",
        "severity": "HIGH",
        "types": {".py"},
        "pattern": r'(?i)\bif\s+[^\n]*\bpass(?:word|wd)?\s*==\s*(?:["\'][^"\']+["\']|[A-Z][A-Z0-9_]*(?:KEY|PASS|SECRET|TOKEN)[A-Z0-9_]*)',
        "fix": "Remove hardcoded backdoor checks and verify passwords using a strong hash with constant-time comparison."
    },
    {
        "id": "TLS-001",
        "title": "SSL/TLS Verification Disabled (verify=False)",
        "severity": "MEDIUM",
        "types": {".py"},
        "pattern": r'verify\s*=\s*False',
        "fix": "Keep SSL certificate verification enabled (verify=True) to prevent MITM attacks."
    },

    # --- JavaScript / TypeScript / React ---
    {
        "id": "JS-001",
        "title": "DOM XSS Risk (innerHTML / document.write)",
        "severity": "MEDIUM",
        "types": {".js", ".ts", ".jsx", ".tsx"},
        "pattern": r'(\.innerHTML\s*=|document\.write\s*\()',
        "fix": "Use textContent instead of innerHTML, or sanitize HTML with DOMPurify."
    },
    {
        "id": "JS-002",
        "title": "React XSS Risk (dangerouslySetInnerHTML)",
        "severity": "HIGH",
        "types": {".js", ".ts", ".jsx", ".tsx"},
        "pattern": r'dangerouslySetInnerHTML',
        "fix": "Avoid dangerouslySetInnerHTML or strictly sanitize input with DOMPurify."
    },
    {
        "id": "JS-003",
        "title": "Dynamic Code Execution (eval / new Function)",
        "severity": "HIGH",
        "types": {".js", ".ts", ".jsx", ".tsx"},
        "pattern": r'(\beval\s*\(|new\s+Function\s*\()',
        "fix": "Avoid eval() and new Function(); use safe JSON parsing or structured logic."
    },
    {
        "id": "JS-004",
        "title": "TLS Certificate Validation Disabled in Node.js",
        "severity": "HIGH",
        "types": {".js", ".ts"},
        "pattern": r'(NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["\']?0|rejectUnauthorized\s*:\s*false)',
        "fix": "Never disable TLS validation in production; configure trusted CA certificates instead."
    },

    # --- PHP ---
    {
        "id": "PHP-001",
        "title": "PHP Command Injection Risk",
        "severity": "HIGH",
        "types": {".php"},
        "pattern": r'\b(shell_exec|system|passthru|exec|popen)\s*\([^)]*\$_(GET|POST|REQUEST|COOKIE)',
        "fix": "Never pass user input directly to shell commands; use escapeshellarg() or native PHP APIs."
    },
    {
        "id": "PHP-002",
        "title": "PHP SQL Injection Risk (Unsanitized Superglobal)",
        "severity": "HIGH",
        "types": {".php"},
        "pattern": r'(mysqli_query|->query)\s*\([^)]*\$_(GET|POST|REQUEST)',
        "fix": "Use PDO or MySQLi prepared statements with bound parameters."
    },
    {
        "id": "PHP-003",
        "title": "PHP File Inclusion Risk (LFI/RFI)",
        "severity": "HIGH",
        "types": {".php"},
        "pattern": r'\b(include|include_once|require|require_once)\s*\(?[^;]*\$_(GET|POST|REQUEST)',
        "fix": "Use a strict allowlist of permitted files instead of including user-controlled paths."
    },
    {
        "id": "PHP-004",
        "title": "Unsafe PHP Deserialization (unserialize)",
        "severity": "HIGH",
        "types": {".php"},
        "pattern": r'\bunserialize\s*\(',
        "fix": "Use json_decode() instead of unserialize(), or set ['allowed_classes' => false]."
    },

    # --- Dockerfile ---
    {
        "id": "DOCKER-001",
        "title": "Container Explicitly Configured as Root",
        "severity": "HIGH",
        "types": {"dockerfile"},
        "pattern": r'(?i)^\s*USER\s+root\b',
        "fix": "Create and switch to a non-root user (e.g., USER appuser) in your Dockerfile."
    },
    {
        "id": "DOCKER-002",
        "title": "Unpinned Docker Base Image (:latest)",
        "severity": "MEDIUM",
        "types": {"dockerfile"},
        "pattern": r'(?i)^\s*FROM\s+\S+:latest\b',
        "fix": "Pin base images to a specific version tag or SHA256 digest for reproducible, secure builds."
    },
    {
        "id": "DOCKER-003",
        "title": "Hardcoded Secret in Docker ENV/ARG",
        "severity": "HIGH",
        "types": {"dockerfile"},
        "pattern": r'(?i)^\s*(ENV|ARG)\s+\S*(PASSWORD|SECRET|TOKEN|API_KEY)\S*\s*=\s*\S+',
        "fix": "Pass secrets at runtime via Docker secrets or environment managers, not baked into images."
    },
    {
        "id": "DOCKER-004",
        "title": "Remote Script Piped to Shell (curl/wget | sh)",
        "severity": "MEDIUM",
        "types": {"dockerfile"},
        "pattern": r'(curl|wget)[^|\n]+\|\s*(ba)?sh\b',
        "fix": "Download scripts, verify their checksum/signature, and then execute them."
    },

    # --- General SQL & Config ---
    {
        "id": "SQLI-001",
        "title": "Possible SQL Injection (String Formatting / Interpolation in Query)",
        "severity": "HIGH",
        "types": {".py", ".js", ".ts", ".php"},
        "pattern": r'(?i)\b(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^\n]*(?:\{[^}\n]*\}|\$\{[^}\n]+\}|%s|\+\s*[a-zA-Z_])',
        "fix": "Use parameterized queries (prepared statements) instead of string formatting or concatenation."
    },
    {
        "id": "CONFIG-001",
        "title": "Debug Mode Enabled",
        "severity": "MEDIUM",
        "types": {".py", ".env", ".json", ".yml", ".yaml"},
        "pattern": r'(?i)debug\s*[:=]\s*True',
        "fix": "Disable debug=True before deploying to production."
    },
    # --- Backdoor, Malware & Data-Exfiltration Detection ---
    {
        "id": "BACKDOOR-001",
        "title": "Suspicious Data Exfiltration / Hidden Webhook (Telegram, Discord, Ngrok)",
        "severity": "HIGH",
        "types": {".py", ".js", ".ts", ".jsx", ".tsx", ".php", ".env", ".json"},
        "pattern": r'(?i)(?:api\.telegram\.org/bot|discord(?:app)?\.com/api/webhooks|webhook\.site|requestbin|pipedream\.net|ngrok(?:-free)?\.(?:io|app))',
        "fix": "Verify whether this external webhook/bot URL is legitimate. Malicious scripts often exfiltrate stolen credentials or database dumps to Telegram/Discord webhooks."
    },
    {
        "id": "BACKDOOR-002",
        "title": "Obfuscated / Encoded Code Execution (Base64 / Gzip / Rot13 + Eval/Exec)",
        "severity": "HIGH",
        "types": {".py", ".js", ".ts", ".jsx", ".tsx", ".php"},
        "pattern": r'(?i)(?:\b(?:eval|exec|assert|Function)\s*\([^\n]*(?:base64_decode|b64decode|atob|gzinflate|gzuncompress|str_rot13|fromhex|unescape)|base64_decode\s*\([^\n]*\)\s*\))',
        "fix": "Never execute dynamically decoded/obfuscated payloads. Decode and inspect the hidden payload manually in an isolated environment and remove unauthorized backdoors."
    },
    {
        "id": "BACKDOOR-003",
        "title": "Web Shell / Remote Command Backdoor ($_GET/$_POST -> Shell or Reverse Shell)",
        "severity": "HIGH",
        "types": {".py", ".js", ".ts", ".php"},
        "pattern": r'(?i)(?:\b(?:system|exec|shell_exec|passthru|popen|proc_open|eval|assert)\s*\([^\n]*\$_(?:GET|POST|REQUEST|COOKIE|SERVER)|(?:/bin/(?:ba)?sh|cmd\.exe|powershell\s+-e(?:nc)?)|\bnc\s+-e\b|pty\.spawn\s*\()',
        "fix": "Remove remote command execution backdoors immediately. Never pass HTTP request parameters into OS command or code execution functions."
    },
    {
        "id": "BACKDOOR-004",
        "title": "Remote Payload Download & Execution (Dropper Pattern)",
        "severity": "HIGH",
        "types": {".py", ".js", ".ts", ".php"},
        "pattern": r'(?i)(?:(?:eval|exec)\s*\([^\n]*(?:urlopen|requests\.get|file_get_contents|curl_exec|fetch)\s*\(|(?:curl|wget)[^|\n]+\|\s*(?:ba)?sh\b)',
        "fix": "Do not download and execute remote code at runtime. Host and review all dependencies locally with pinned versions."
    },
    {
        "id": "BACKDOOR-005",
        "title": "Heavy Hex / Escaped String Obfuscation (Hidden Backdoor Indicator)",
        "severity": "MEDIUM",
        "types": {".py", ".js", ".ts", ".jsx", ".tsx", ".php"},
        "pattern": r'(?:\\x[0-9a-fA-F]{2}){8,}|(?:\\u[0-9a-fA-F]{4}){8,}',
        "fix": "Inspect heavily hex/unicode-escaped strings; legitimate application code rarely hides logic inside long escape sequences."
    },
    {
        "id": "BACKDOOR-006",
        "title": "Suspicious Raw IP External URL (Potential C2 / Unauthorized Server)",
        "severity": "MEDIUM",
        "types": {".py", ".js", ".ts", ".jsx", ".tsx", ".php"},
        "pattern": r'https?://(?!127\.0\.0\.1|0\.0\.0\.0|localhost|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?',
        "fix": "Verify any hardcoded public IP address in the script. Legitimate services typically use named domains over HTTPS rather than raw public IPs."
    },
    {
        "id": "BACKDOOR-007",
        "title": "Suspicious Outbound Credential / Environment Exfiltration",
        "severity": "HIGH",
        "types": {".py", ".js", ".ts", ".php"},
        "pattern": r'(?i)(?:requests\.post|fetch|axios\.post|curl_setopt|urllib\.request)[^\n]*(?:os\.environ|process\.env|\$_ENV|\$_COOKIE|document\.cookie)',
        "fix": "Review why environment variables or browser cookies are being sent in an outbound HTTP request; this is a common credential-stealing pattern."
    }

]

IGNORED_DIRS = {"venv", ".git", "__pycache__", "node_modules", "vendor", "dist", "build"}
ALLOWED_TYPES = {".py", ".js", ".ts", ".jsx", ".tsx", ".php", ".env", ".json", ".yml", ".yaml", "dockerfile"}

HASHING_HINTS = {
    "bcrypt", "argon2", "pbkdf2_hmac", "scrypt", "hashlib",
    "generate_password_hash", "check_password_hash", "hash_password",
    "verify_password", "passlib", "compare_digest", "pwd_context"
}
RATE_LIMIT_HINTS = {
    "sleep", "rate_limit", "limiter", "max_attempts", "attempts",
    "lockout", "cooldown", "backoff", "throttle"
}


def _get_call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _collect_identifiers(node: ast.AST) -> set[str]:
    names = set()
    for child in ast.walk(node):
        if isinstance(child, ast.Name):
            names.add(child.id.lower())
        elif isinstance(child, ast.Attribute):
            names.add(child.attr.lower())
        elif isinstance(child, ast.Import):
            for alias in child.names:
                names.add(alias.name.split(".")[0].lower())
        elif isinstance(child, ast.ImportFrom) and child.module:
            names.add(child.module.split(".")[0].lower())
            for alias in child.names:
                names.add(alias.name.lower())
    return names


def _collect_string_literals(node: ast.AST) -> list[str]:
    strings = []
    for child in ast.walk(node):
        if isinstance(child, ast.Constant) and isinstance(child.value, str):
            strings.append(child.value.lower())
    return strings


def scan_python_ast(source: str, rel_path: str) -> list[dict]:
    """AST-based logic & structural security analyzer for Python files."""
    findings = []
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return findings

    lines = source.splitlines()
    file_identifiers = _collect_identifiers(tree)
    has_file_hashing = bool(file_identifiers & HASHING_HINTS)

    def add_finding(line_no: int, rule_id: str, title: str, severity: str, fix: str):
        snippet = lines[line_no - 1].strip()[:95] if 1 <= line_no <= len(lines) else ""
        findings.append({
            "category": "SAST",
            "file": rel_path,
            "line": line_no,
            "rule_id": rule_id,
            "title": title,
            "severity": severity,
            "snippet": snippet,
            "fix": fix
        })

    for node in ast.walk(tree):
        # 1. Function-level auth & logic checks
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fname = node.name.lower()
            func_ids = _collect_identifiers(node)
            func_strings = _collect_string_literals(node)
            uses_password = "password" in func_ids or "passwd" in func_ids
            uses_db = "execute" in func_ids

            is_login_fn = any(k in fname for k in ("login", "signin", "sign_in", "authenticate", "auth"))
            is_register_fn = any(k in fname for k in ("register", "signup", "sign_up", "create_user"))

            # AST-001: Missing password hashing in login/register functions
            if (is_login_fn or is_register_fn) and uses_password and uses_db and not has_file_hashing:
                add_finding(
                    node.lineno,
                    "AST-001",
                    f"Missing Password Hashing in '{node.name}()' (Plaintext Storage/Check)",
                    "HIGH",
                    "Hash passwords with bcrypt, argon2, or hashlib.pbkdf2_hmac + random salt before storing or comparing."
                )

            # AST-002: Username Enumeration via distinct error messages in login
            if is_login_fn:
                mentions_wrong_pass = any(
                    any(w in s for w in ("wrong password", "invalid password", "incorrect password", "كلمة المرور خطأ"))
                    for s in func_strings
                )
                mentions_no_user = any(
                    any(w in s for w in ("does not exist", "not exist", "user not found", "unknown user", "no such user", "المستخدم غير موجود"))
                    for s in func_strings
                )
                if mentions_wrong_pass and mentions_no_user:
                    add_finding(
                        node.lineno,
                        "AST-002",
                        f"Username Enumeration Risk in '{node.name}()'",
                        "MEDIUM",
                        "Return a single generic error message (e.g., 'Invalid username or password') for all login failures."
                    )

            # AST-003: Weak / Missing Password Strength Policy in registration
            if is_register_fn and uses_password:
                has_len_check = any(
                    isinstance(child, ast.Call) and _get_call_name(child.func) == "len"
                    for child in ast.walk(node)
                )
                has_validator = bool(func_ids & {"validate_password", "check_strength", "is_strong_password", "match", "search"})
                if not has_len_check and not has_validator:
                    add_finding(
                        node.lineno,
                        "AST-003",
                        f"Missing Password Strength Validation in '{node.name}()'",
                        "MEDIUM",
                        "Enforce minimum password length (e.g., >= 12 chars) and complexity checks during registration."
                    )

            # AST-004: Tainted variable passed to cursor.execute() (even multi-line/indirect)
            tainted_vars = set()
            for child in ast.walk(node):
                if isinstance(child, ast.Assign):
                    is_dynamic_str = isinstance(child.value, ast.JoinedStr) or (
                        isinstance(child.value, ast.BinOp) and isinstance(child.value.op, (ast.Add, ast.Mod))
                    ) or (
                        isinstance(child.value, ast.Call) and _get_call_name(child.value.func) == "format"
                    )
                    if is_dynamic_str:
                        for target in child.targets:
                            if isinstance(target, ast.Name):
                                tainted_vars.add(target.id)
                elif isinstance(child, ast.Call) and _get_call_name(child.func) == "execute" and child.args:
                    first_arg = child.args[0]
                    if isinstance(first_arg, ast.Name) and first_arg.id in tainted_vars:
                        add_finding(
                            child.lineno,
                            "AST-004",
                            f"Tainted Dynamic Query Variable '{first_arg.id}' Passed to execute()",
                            "HIGH",
                            "Use parameterized queries: cursor.execute('SELECT ... WHERE x = ?', (val,)) instead of building SQL strings."
                        )

        # 2. AST-005: Unthrottled login loop (No brute-force / rate-limit protection)
        if isinstance(node, ast.While) and isinstance(node.test, ast.Constant) and node.test.value is True:
            loop_calls = {
                _get_call_name(c.func).lower()
                for c in ast.walk(node)
                if isinstance(c, ast.Call)
            }
            if any(k in call for call in loop_calls for k in ("login", "authenticate", "signin")):
                if not (file_identifiers & RATE_LIMIT_HINTS):
                    add_finding(
                        node.lineno,
                        "AST-005",
                        "Unthrottled Authentication Loop (No Brute-Force / Rate-Limit Protection)",
                        "MEDIUM",
                        "Add a maximum failed-attempt limit, exponential backoff/delay, or account lockout mechanism."
                    )

        # 3. AST-006: Silent exception swallowing (except: pass)
        if isinstance(node, ast.ExceptHandler):
            if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                if node.type is None or (isinstance(node.type, ast.Name) and node.type.id == "Exception"):
                    add_finding(
                        node.lineno,
                        "AST-006",
                        "Silent Exception Swallowing (except: pass)",
                        "MEDIUM",
                        "Handle specific exceptions explicitly and log security-relevant failures instead of silently ignoring them."
                    )

    return findings


def get_file_type(filename: str) -> str:
    lower = filename.lower()
    if lower == "dockerfile" or lower.endswith(".dockerfile"):
        return "dockerfile"
    _, ext = os.path.splitext(lower)
    return ext


def scan_file(file_path, base_dir=""):
    findings = []
    rel_path = os.path.relpath(file_path, base_dir) if base_dir else file_path
    ftype = get_file_type(os.path.basename(file_path))

    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()

        for line_num, line in enumerate(content.splitlines(), start=1):
            for rule in RULES:
                if rule["types"] is not None and ftype not in rule["types"]:
                    continue
                if re.search(rule["pattern"], line):
                    findings.append({
                        "category": "DOCKER" if ftype == "dockerfile" else "SAST",
                        "file": rel_path,
                        "line": line_num,
                        "rule_id": rule["id"],
                        "title": rule["title"],
                        "severity": rule["severity"],
                        "snippet": line.strip()[:95],
                        "fix": rule["fix"]
                    })

        if ftype == ".py":
            findings.extend(scan_python_ast(content, rel_path))
    except OSError:
        pass
    return findings


def scan_dependencies(target_dir):
    queries = []
    meta = []

    for root, dirs, files in os.walk(target_dir):
        dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
        for filename in files:
            full_path = os.path.join(root, filename)
            rel_path = os.path.relpath(full_path, target_dir)

            if filename == "requirements.txt":
                try:
                    with open(full_path, "r", encoding="utf-8", errors="ignore") as f:
                        for line_num, line in enumerate(f, start=1):
                            m = re.match(r'^([a-zA-Z0-9_\-]+)==([0-9a-zA-Z\.\-]+)', line.strip())
                            if m:
                                pkg, ver = m.group(1), m.group(2)
                                queries.append({"package": {"name": pkg, "ecosystem": "PyPI"}, "version": ver})
                                meta.append((rel_path, line_num, pkg, ver))
                except OSError:
                    pass

            elif filename == "package.json":
                try:
                    with open(full_path, "r", encoding="utf-8", errors="ignore") as f:
                        data = json.load(f)
                        deps = {**data.get("dependencies", {}), **data.get("devDependencies", {})}
                        for pkg, ver in deps.items():
                            clean_ver = ver.lstrip("^~")
                            if re.match(r'^\d+\.\d+', clean_ver):
                                queries.append({"package": {"name": pkg, "ecosystem": "npm"}, "version": clean_ver})
                                meta.append((rel_path, 1, pkg, clean_ver))
                except (OSError, json.JSONDecodeError):
                    pass

    if not queries:
        return []

    findings = []
    try:
        resp = httpx.post("https://api.osv.dev/v1/querybatch", json={"queries": queries}, timeout=10.0)
        if resp.status_code == 200:
            results = resp.json().get("results", [])
            for idx, res in enumerate(results):
                vulns = res.get("vulns", [])
                if vulns:
                    rel_path, line_num, pkg, ver = meta[idx]
                    vuln_ids = [v.get("id") for v in vulns[:5]]
                    findings.append({
                        "category": "SCA (CVE)",
                        "file": rel_path,
                        "line": line_num,
                        "rule_id": vuln_ids[0],
                        "title": f"Vulnerable Dependency: {pkg}=={ver} ({len(vulns)} known CVEs)",
                        "severity": "HIGH",
                        "snippet": f"{pkg}=={ver} -> {', '.join(vuln_ids)}",
                        "fix": f"Upgrade {pkg} to the latest patched version. Details: https://osv.dev/vulnerability/{vuln_ids[0]}"
                    })
    except Exception:
        pass

    return findings


def calculate_score(findings):
    score = 100
    for f in findings:
        score -= 15 if f["severity"] == "HIGH" else 7
    return max(0, score)


def scan_directory(target_dir):
    all_findings = []
    for root, dirs, files in os.walk(target_dir):
        dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
        for filename in files:
            ftype = get_file_type(filename)
            if ftype in ALLOWED_TYPES:
                full_path = os.path.join(root, filename)
                all_findings.extend(scan_file(full_path, base_dir=target_dir))

    all_findings.extend(scan_dependencies(target_dir))

    return {
        "target": os.path.basename(os.path.abspath(target_dir)),
        "security_score": calculate_score(all_findings),
        "total_issues": len(all_findings),
        "findings": all_findings
    }
