import asyncio
import ipaddress
import re
import socket
from contextlib import asynccontextmanager

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates

from app.collectors.crtsh import fetch_subdomains
from app.collectors.dns_records import fetch_dns_records
from app.collectors.shodan_intel import fetch_host_intel
from app.collectors.web_posture import fetch_web_posture
from app.collectors.whois_lookup import fetch_whois
from app.database import get_conn, get_scan_by_id, get_scan_diff, init_db, save_scan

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


@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    return templates.TemplateResponse(
        "index.html",
        {"request": request, "recent_scans": get_recent_scans()},
    )


@app.post("/scan", response_class=HTMLResponse)
async def run_scan(request: Request, target: str = Form(...)):
    domain, ip, error = clean_and_validate_domain(target)
    if error:
        return templates.TemplateResponse(
            "partials/results.html",
            {"request": request, "error": error},
        )

    subs, whois_data, intel, dns_data, posture_data = await asyncio.gather(
        fetch_subdomains(domain),
        fetch_whois(domain),
        fetch_host_intel(ip),
        fetch_dns_records(domain),
        fetch_web_posture(domain, ip),
    )

    scan_id = save_scan(domain, ip, whois_data, subs, intel, dns_data, posture_data)
    diff = get_scan_diff(domain, scan_id)

    return templates.TemplateResponse(
        "partials/results.html",
        {
            "request": request,
            "scan_id": scan_id,
            "domain": domain,
            "ip": ip or "Unresolved",
            "whois": whois_data,
            "subdomains": subs,
            "intel": intel,
            "dns": dns_data,
            "posture": posture_data,
            "diff": diff,
            "error": None,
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
            "is_historical": True,
            "error": None,
        },
    )


@app.get("/export/{scan_id}")
async def export_json(scan_id: int):
    with get_conn() as conn:
        scan = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if not scan:
            return JSONResponse({"error": "Scan not found"}, status_code=404)
        whois_row = conn.execute(
            "SELECT * FROM whois_records WHERE scan_id = ?", (scan_id,)
        ).fetchone()
        subs = [
            r["subdomain"]
            for r in conn.execute(
                "SELECT subdomain FROM subdomains WHERE scan_id = ?", (scan_id,)
            )
        ]
        intel = conn.execute(
            "SELECT * FROM host_intel WHERE scan_id = ?", (scan_id,)
        ).fetchone()

    return JSONResponse(
        {
            "tool": "ARCANA OSINT",
            "scan": dict(scan),
            "whois": dict(whois_row) if whois_row else {},
            "subdomains": subs,
            "host_intel": dict(intel) if intel else {},
        }
    )
