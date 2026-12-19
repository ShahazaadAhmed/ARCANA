# ARCANA — Open Source Intelligence
> **Uncover what lies beneath.**

ARCANA is a lightweight passive OSINT aggregator and attack-surface monitoring dashboard built with **FastAPI**, **SQLite**, **HTMX**, and **Tailwind CSS**.

## Features
- **Concurrent OSINT Collection:** Aggregates Certificate Transparency logs (`crt.sh`), WHOIS registration metadata, DNS records (`A`, `MX`, `TXT`, `NS`), and Shodan InternetDB port/CVE intelligence asynchronously.
- **Snapshot Diffing:** Stores historical scans in SQLite and automatically highlights newly discovered subdomains or newly opened ports.
- **SSRF Guardrails:** Validates domain syntax and blocks loopback, private, and link-local IP resolutions.
- **Automated Daily Watchlist:** Includes a headless CLI runner (`app/cli.py`) paired with GitHub Actions to generate daily intelligence briefs (`REPORTS.md`).

## Quick Start
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
pytest
uvicorn app.main:app --reload
```

Open `http://127.0.0.1:8000` in your browser.

## Legal & Ethical Disclaimer
ARCANA queries publicly accessible passive data sources only. Use this tool strictly on domains and infrastructure you own or have explicit authorization to assess.
