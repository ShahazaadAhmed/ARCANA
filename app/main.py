import asyncio
import ipaddress
import re
import socket
from contextlib import asynccontextmanager

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.templating import Jinja2Templates

from app.collectors.crtsh import fetch_subdomains
from app.collectors.dns_records import fetch_dns_records
from app.collectors.shodan_intel import fetch_host_intel
from app.collectors.web_posture import fetch_web_posture
from app.collectors.whois_lookup import fetch_whois
from app.database import (
     get_conn,
    get_recent_cached_scan,
    get_scan_by_id,
    get_scan_diff,
    init_db,
    save_scan,
)

DOMAIN_REGEX = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z]{2,})+$")


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(title="ARCANA OSINT", lifespan=lifespan)
templates = Jinja2Templates(directory="app/templates")


def clean_and_validate_domain(raw: str) -> tuple[str | None, str | None, str | None]:
    domain = raw.strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0]
    if not DOMAIN_REGEX.match(domain):
        return None, None, "Invalid domain format. Enter a valid root domain (e.g., example.com)."

    try:
        ip = socket.gethostbyname(domain)
        ip_obj = ipaddress.ip_address(ip)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved or ip_obj.is_link_local:
            return None, None, "Target resolves to a restricted/internal IP address."
        return domain, ip, None
    except socket.gaierror:
        return domain, None, None


def get_recent_scans(limit: int = 10) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT id, domain, resolved_ip, created_at FROM scans ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]


def build_markdown_report(scan: dict) -> str:
    host_intel = scan.get("host_intel") or scan.get("intel") or {}
    posture = host_intel.get("posture") or scan.get("posture") or {}
    subdomains = scan.get("subdomains", [])
    ports = host_intel.get("ports", [])
    vulns = host_intel.get("vulns", [])
    missing_headers = posture.get("missing_headers", [])
    scan_id = scan.get("id", scan.get("scan_id"))

    lines = [
        f"# ARCANA Intelligence Report — `{scan['domain']}`",
        f"- **Snapshot ID:** #{scan_id}",
        f"- **Timestamp:** {scan['created_at']} UTC",
        f"- **Web Posture Grade:** {posture.get('grade', 'N/A')}",
        "",
        f"## Subdomains ({len(subdomains)})",
        *([f"- `{s}`" for s in subdomains] or ["- None discovered"]),
        "",
        f"## Open Ports ({len(ports)})",
        *([f"- `{p}`" for p in ports] or ["- None detected"]),
        "",
        f"## Known Vulnerabilities ({len(vulns)})",
        *([f"- `{v}`" for v in vulns] or ["- None reported"]),
        "",
        "## Missing Security Headers",
        *([f"- **{h['name']}**: {h['risk']}" for h in missing_headers] or ["- All audited headers present"]),
    ]
    return "\n".join(lines) + "\n"


@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    return templates.TemplateResponse(
        "index.html",
        {"request": request, "recent_scans": get_recent_scans()},
    )


@app.post("/scan", response_class=HTMLResponse)
async def run_scan(
    request: Request,
    domain: str = Form(...),
    force: bool = Form(False),
):
    clean_domain, ip, error = clean_and_validate_domain(domain)
    if error:
        return templates.TemplateResponse(
            "partials/results.html",
            {"request": request, "error": error},
        )

    if not force:
        cached_scan = get_recent_cached_scan(clean_domain, ttl_seconds=300)
        if cached_scan:
            diff = get_scan_diff(clean_domain, cached_scan["scan_id"])
            scan = {
                "id": cached_scan["scan_id"],
                "domain": cached_scan["domain"],
                "created_at": cached_scan["created_at"],
            }
            return templates.TemplateResponse(
                "partials/results.html",
                {
                    "request": request,
                    **cached_scan,
                    "scan": scan,
                    "diff": diff,
                    "cached": True,
                    "recent_scans": get_recent_scans(),
                },
            )

    subs, whois_data, intel, dns_data, posture_data = await asyncio.gather(
        fetch_subdomains(clean_domain),
        fetch_whois(clean_domain),
        fetch_host_intel(ip),
        fetch_dns_records(clean_domain),
        fetch_web_posture(clean_domain, ip),
    )

    scan_id = save_scan(clean_domain, ip, whois_data, subs, intel, dns_data, posture_data)
    diff = get_scan_diff(clean_domain, scan_id)
    saved_scan = get_scan_by_id(scan_id)
    scan = {
        "id": scan_id,
        "domain": clean_domain,
        "created_at": saved_scan["created_at"],
    }

    return templates.TemplateResponse(
        "partials/results.html",
        {
            "request": request,
            "scan_id": scan_id,
            "domain": clean_domain,
            "ip": ip or "Unresolved",
            "whois": whois_data,
            "subdomains": subs,
            "intel": intel,
            "dns": dns_data,
            "posture": posture_data,
            "diff": diff,
            "error": None,
            "scan": scan,
            "recent_scans": get_recent_scans(),
        },
    )


@app.get("/snapshots/{scan_id}", response_class=HTMLResponse)
async def view_snapshot(request: Request, scan_id: int):
    snapshot = get_scan_by_id(scan_id)
    if not snapshot:
        return templates.TemplateResponse(
            "partials/results.html",
            {"request": request, "error": f"Snapshot #{scan_id} not found."},
            status_code=404,
        )

    return templates.TemplateResponse(
        "partials/results.html",
        {
            "request": request,
            **snapshot,
            "scan": {
                "id": snapshot["scan_id"],
                "domain": snapshot["domain"],
                "created_at": snapshot["created_at"],
            },
            "is_historical": True,
            "error": None,
        },
    )


@app.get("/export/{scan_id}")
def export_scan_json(scan_id: int):
    scan = get_scan_by_id(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Snapshot not found")
    return JSONResponse(
        content=scan,
        headers={"Content-Disposition": f'attachment; filename="arcana-{scan["domain"]}-{scan_id}.json"'},
    )


@app.get("/export/{scan_id}/md")
def export_scan_markdown(scan_id: int):
    scan = get_scan_by_id(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Snapshot not found")
    return PlainTextResponse(
        content=build_markdown_report(scan),
        media_type="text/markdown",
        headers={"Content-Disposition": f'attachment; filename="arcana-{scan["domain"]}-{scan_id}.md"'},
    )
