import asyncio
import logging
import os
import socket
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Coroutine

from app.collectors.crtsh import fetch_subdomains
from app.collectors.dns_records import fetch_dns_records
from app.collectors.shodan_intel import fetch_host_intel
from app.collectors.whois_lookup import fetch_whois
from app.database import init_db, save_scan
from app.history import (
    SCAN_FAILED,
    build_snapshot,
    compare_snapshots,
    determine_commit_message,
    find_previous_baseline,
    list_valid_snapshots,
    render_reports_md,
    save_change_report,
    save_snapshot,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("arcana.cli")


async def _safe_collect(
    name: str,
    coro_factory: Callable[[], Coroutine[Any, Any, Any]],
    fallback: Any,
) -> tuple[bool, Any]:
    try:
        result = await coro_factory()
        if isinstance(result, dict) and result.get("error"):
            logger.warning("Collector %s reported error: %s", name, result.get("error"))
            return False, fallback
        return True, result
    except Exception as exc:
        logger.error("Collector %s failed: %s", name, exc)
        return False, fallback


async def run_cli(
    domain: str,
    report_path: str = "REPORTS.md",
    history_dir: str = "history",
) -> dict[str, Any]:
    init_db()
    hist_path = Path(history_dir)

    try:
        ip = socket.gethostbyname(domain)
    except socket.gaierror as exc:
        logger.warning("DNS resolution failed for %s: %s", domain, exc)
        ip = None

    subs_res, whois_res, intel_res, dns_res = await asyncio.gather(
        _safe_collect("crtsh", lambda: fetch_subdomains(domain), []),
        _safe_collect("whois", lambda: fetch_whois(domain), {}),
        (
            _safe_collect("shodan", lambda: fetch_host_intel(ip), {"ports": [], "vulns": []})
            if ip
            else asyncio.sleep(0, result=(False, {"ports": [], "vulns": []}))
        ),
        _safe_collect("dns", lambda: fetch_dns_records(domain), {"A": [], "MX": [], "TXT": [], "NS": []}),
    )

    subs_ok, subs = subs_res
    whois_ok, whois_data = whois_res
    intel_ok, intel = intel_res
    dns_ok, dns_data = dns_res

    save_scan(domain, ip, whois_data, subs, intel, dns_data)

    now = datetime.now(timezone.utc)
    snapshot = build_snapshot(
        domain=domain,
        ip=ip,
        subs_res=(subs_ok, subs),
        dns_res=(dns_ok, dns_data),
        intel_res=(intel_ok, intel),
        whois_res=(whois_ok, whois_data),
        timestamp_utc=now,
    )

    saved_snap_path = save_snapshot(hist_path, snapshot)
    prev_baseline = find_previous_baseline(hist_path, domain, exclude_filename=saved_snap_path.name)
    prev_filename = prev_baseline[0] if prev_baseline else None
    prev_snapshot = prev_baseline[1] if prev_baseline else None

    change_report = compare_snapshots(
        current=snapshot,
        previous=prev_snapshot,
        current_filename=saved_snap_path.name,
        previous_filename=prev_filename,
    )
    save_change_report(hist_path, change_report, snapshot["scan_date"])

    total_snaps = len(list_valid_snapshots(hist_path, domain))
    report_md = render_reports_md(snapshot, prev_snapshot, change_report, total_snaps)
    Path(report_path).write_text(report_md, encoding="utf-8")

    commit_msg = determine_commit_message(snapshot, change_report)
    logger.info(
        "Completed scan for %s | status=%s | changes=%s | commit='%s'",
        domain,
        snapshot["scan_status"],
        change_report["changes_detected"],
        commit_msg,
    )

    github_output = os.environ.get("GITHUB_OUTPUT")
    if github_output:
        with open(github_output, "a", encoding="utf-8") as fh:
            fh.write(f"scan_status={snapshot['scan_status']}\n")
            fh.write(f"changes_detected={str(change_report['changes_detected']).lower()}\n")
            fh.write(f"commit_message={commit_msg}\n")

    return {"snapshot": snapshot, "change_report": change_report, "commit_message": commit_msg}


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "scanme.nmap.org"
    result = asyncio.run(run_cli(target))
    if result["snapshot"]["scan_status"] == SCAN_FAILED:
        sys.exit(1)