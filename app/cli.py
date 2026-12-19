import asyncio
import socket
import sys
from datetime import datetime, timezone
from pathlib import Path

from app.collectors.crtsh import fetch_subdomains
from app.collectors.dns_records import fetch_dns_records
from app.collectors.shodan_intel import fetch_host_intel
from app.collectors.whois_lookup import fetch_whois
from app.database import get_scan_diff, init_db, save_scan


async def run_cli(domain: str, report_path: str = "REPORTS.md") -> None:
    init_db()
    try:
        ip = socket.gethostbyname(domain)
    except socket.gaierror:
        ip = None

    subs, whois_data, intel, dns_data = await asyncio.gather(
        fetch_subdomains(domain),
        fetch_whois(domain),
        fetch_host_intel(ip),
        fetch_dns_records(domain),
    )

    scan_id = save_scan(domain, ip, whois_data, subs, intel, dns_data)
    diff = get_scan_diff(domain, scan_id)
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    report = (
        f"# ARCANA Daily Watchlist Snapshot\n\n"
        f"> *Uncover what lies beneath.* — Automated Passive Recon Brief\n\n"
        f"- **Target:** `{domain}` (`{ip or 'Unresolved'}`)\n"
        f"- **Last Updated:** {timestamp}\n"
        f"- **Subdomains Indexed:** {len(subs)}\n"
        f"- **Open Ports:** {', '.join(map(str, intel['ports'])) or 'None'}\n"
        f"- **Known CVEs:** {', '.join(intel['vulns']) or 'None'}\n"
        f"- **A Records:** {', '.join(dns_data['A']) or 'None'}\n"
        f"- **New Subdomains Since Last Scan:** {len(diff['new_subdomains'])}\n"
    )
    Path(report_path).write_text(report, encoding="utf-8")
    print(f"Updated {report_path} for {domain}")


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "scanme.nmap.org"
    asyncio.run(run_cli(target))
