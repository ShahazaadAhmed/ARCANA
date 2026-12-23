import asyncio
from datetime import datetime, timezone
import socket
import ssl
import httpx

HEADERS = {"User-Agent": "ARCANA-OSINT/1.0"}

SECURITY_HEADERS = {
    "strict-transport-security": {
        "label": "HSTS",
        "risk": "Allows SSL stripping and HTTP downgrade attacks",
    },
    "content-security-policy": {
        "label": "CSP",
        "risk": "Increases exposure to XSS and unauthorized script injection",
    },
    "x-frame-options": {
        "label": "X-Frame-Options",
        "risk": "Allows page to be framed (clickjacking risk)",
    },
    "x-content-type-options": {
        "label": "X-Content-Type-Options",
        "risk": "Permits browser MIME-type sniffing",
    },
    "referrer-policy": {
        "label": "Referrer-Policy",
        "risk": "May leak sensitive URL paths in Referer headers",
    },
    "permissions-policy": {
        "label": "Permissions-Policy",
        "risk": "Does not restrict browser APIs (camera, mic, geolocation)",
    },
}


def _inspect_tls_sync(domain: str, ip: str) -> dict:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((ip, 443), timeout=8.0) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                protocol = ssock.version()
    except ssl.SSLCertVerificationError as exc:
        return {
            "available": True,
            "trusted": False,
            "error": exc.verify_message or "Certificate verification failed",
            "sans": [],
        }
    except Exception:
        return {"available": False, "trusted": False, "sans": []}

    subject = dict(x[0] for x in cert.get("subject", ()))
    issuer = dict(x[0] for x in cert.get("issuer", ()))
    sans = sorted(
        {
            val.lower().lstrip("*.")
            for kind, val in cert.get("subjectAltName", ())
            if kind == "DNS"
        }
    )

    days_left = None
    not_after = cert.get("notAfter")
    if not_after:
        try:
            exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=timezone.utc
            )
            days_left = (exp - datetime.now(timezone.utc)).days
        except ValueError:
            pass

    return {
        "available": True,
        "trusted": True,
        "protocol": protocol,
        "common_name": subject.get("commonName", domain),
        "issuer": issuer.get("organizationName") or issuer.get("commonName", "Unknown"),
        "expires": not_after,
        "days_left": days_left,
        "sans": sans,
    }


def _grade_posture(https_ok: bool, trusted: bool, present_count: int, total: int) -> str:
    if not https_ok:
        return "F"
    if not trusted:
        return "D"
    ratio = present_count / total if total else 0
    if ratio >= 0.85:
        return "A"
    if ratio >= 0.65:
        return "B"
    if ratio >= 0.40:
        return "C"
    return "D"


async def fetch_web_posture(domain: str, ip: str | None) -> dict:
    if not ip:
        return {"available": False}

    tls_info = await asyncio.to_thread(_inspect_tls_sync, domain, ip)

    # Disable blind redirect following to prevent SSRF via malicious 302 Location headers
    https_ok = False
    status_code = None
    server_banner = None
    powered_by = None
    raw_headers = {}

    async with httpx.AsyncClient(
        timeout=10.0,
        headers=HEADERS,
        follow_redirects=False,
        verify=False,
    ) as client:
        for scheme in ("https", "http"):
            try:
                resp = await client.get(f"{scheme}://{domain}")
                status_code = resp.status_code
                https_ok = scheme == "https"
                raw_headers = {k.lower(): v for k, v in resp.headers.items()}
                server_banner = raw_headers.get("server")
                powered_by = raw_headers.get("x-powered-by")
                break
            except Exception:
                continue

    if status_code is None and not tls_info.get("available"):
        return {"available": False}

    present = []
    missing = []
    for key, meta in SECURITY_HEADERS.items():
        if key in raw_headers:
            present.append({"name": meta["label"], "value": raw_headers[key]})
        else:
            missing.append({"name": meta["label"], "risk": meta["risk"]})

    grade = _grade_posture(
        https_ok=https_ok,
        trusted=tls_info.get("trusted", False),
        present_count=len(present),
        total=len(SECURITY_HEADERS),
    )

    return {
        "available": True,
        "grade": grade,
        "status_code": status_code,
        "https": https_ok,
        "server": server_banner,
        "powered_by": powered_by,
        "tls": tls_info,
        "present_headers": present,
        "missing_headers": missing,
    }
