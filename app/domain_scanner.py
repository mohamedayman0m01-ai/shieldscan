import ssl
import socket
import ipaddress
from datetime import datetime, timezone
from urllib.parse import urlparse
import httpx

REQUIRED_HEADERS = [
    (
        "HDR-001",
        "Strict-Transport-Security",
        "Missing HSTS Header",
        "HIGH",
        "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' to enforce HTTPS."
    ),
    (
        "HDR-002",
        "Content-Security-Policy",
        "Missing Content-Security-Policy (CSP)",
        "HIGH",
        "Define a strict Content-Security-Policy header to mitigate XSS and data injection."
    ),
    (
        "HDR-003",
        "X-Frame-Options",
        "Missing X-Frame-Options (Clickjacking Risk)",
        "MEDIUM",
        "Add 'X-Frame-Options: DENY' or 'SAMEORIGIN' to prevent clickjacking."
    ),
    (
        "HDR-004",
        "X-Content-Type-Options",
        "Missing X-Content-Type-Options",
        "MEDIUM",
        "Add 'X-Content-Type-Options: nosniff' to prevent MIME-type sniffing."
    ),
    (
        "HDR-005",
        "Referrer-Policy",
        "Missing Referrer-Policy",
        "MEDIUM",
        "Add 'Referrer-Policy: strict-origin-when-cross-origin' to protect URL data."
    ),
    (
        "HDR-006",
        "Permissions-Policy",
        "Missing Permissions-Policy",
        "MEDIUM",
        "Add a Permissions-Policy header to restrict sensitive browser features (camera, mic, geolocation)."
    ),
]


def validate_public_host(hostname: str):
    try:
        infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror:
        raise ValueError("Could not resolve domain name.")

    for info in infos:
        ip_str = info[4][0]
        ip_obj = ipaddress.ip_address(ip_str)
        if not ip_obj.is_global:
            raise ValueError("Blocked non-public IP address (SSRF protection).")


def check_tls(hostname: str):
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, 443), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                tls_ver = ssock.version()
                not_after = cert.get("notAfter")
                days_left = None
                if not_after:
                    exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    days_left = (exp - datetime.now(timezone.utc)).days
                return {"valid": True, "tls_version": tls_ver, "days_left": days_left}
    except Exception as e:
        return {"valid": False, "error": str(e)}


def scan_domain(raw_url: str):
    url = raw_url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Invalid domain or URL.")

    hostname = parsed.hostname
    validate_public_host(hostname)

    findings = []
    tls_info = check_tls(hostname)

    if not tls_info.get("valid"):
        findings.append({
            "category": "TLS",
            "file": hostname,
            "line": 443,
            "rule_id": "TLS-CERT-001",
            "title": "Invalid or Unavailable HTTPS/TLS Certificate",
            "severity": "HIGH",
            "snippet": tls_info.get("error", "TLS handshake failed"),
            "fix": "Install a valid TLS certificate (e.g., via Let's Encrypt) and enable HTTPS on port 443."
        })
    elif tls_info.get("days_left") is not None and tls_info["days_left"] < 14:
        findings.append({
            "category": "TLS",
            "file": hostname,
            "line": 443,
            "rule_id": "TLS-EXP-001",
            "title": f"TLS Certificate Expiring Soon ({tls_info['days_left']} days left)",
            "severity": "HIGH",
            "snippet": f"TLS {tls_info.get('tls_version')} — expires in {tls_info['days_left']} days",
            "fix": "Renew your SSL/TLS certificate and enable automated renewal."
        })

    try:
        resp = httpx.get(
            url,
            follow_redirects=True,
            timeout=8.0,
            headers={"User-Agent": "ShieldScan-PassiveAudit/0.4"}
        )
    except Exception as e:
        raise ValueError(f"Could not connect to target: {str(e)}")

    headers = resp.headers
    if str(resp.url).startswith("http://"):
        findings.append({
            "category": "WEB CONFIG",
            "file": str(resp.url),
            "line": 80,
            "rule_id": "HTTPS-001",
            "title": "Site Does Not Redirect to HTTPS",
            "severity": "HIGH",
            "snippet": f"Final URL remained HTTP: {resp.url}",
            "fix": "Configure a permanent 301 redirect from HTTP to HTTPS."
        })

    for rule_id, header_name, title, severity, fix in REQUIRED_HEADERS:
        if header_name not in headers:
            findings.append({
                "category": "WEB CONFIG",
                "file": hostname,
                "line": 0,
                "rule_id": rule_id,
                "title": title,
                "severity": severity,
                "snippet": f"Response missing header: {header_name}",
                "fix": fix
            })

    if "X-Powered-By" in headers:
        findings.append({
            "category": "WEB CONFIG",
            "file": hostname,
            "line": 0,
            "rule_id": "HDR-INFO-001",
            "title": "Server Technology Exposed (X-Powered-By)",
            "severity": "MEDIUM",
            "snippet": f"X-Powered-By: {headers['X-Powered-By']}",
            "fix": "Remove the X-Powered-By header in your server/framework configuration."
        })

    score = 100
    for f in findings:
        score -= 15 if f["severity"] == "HIGH" else 7
    score = max(0, score)

    return {
        "target": hostname,
        "tls_info": tls_info,
        "security_score": score,
        "total_issues": len(findings),
        "findings": findings
    }
