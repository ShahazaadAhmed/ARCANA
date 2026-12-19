import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path("data/osint.db")


def get_conn(db_path: Path = DB_PATH) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: Path = DB_PATH) -> None:
    with get_conn(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL,
                resolved_ip TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS whois_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                registrar TEXT,
                creation_date TEXT,
                expiration_date TEXT,
                name_servers TEXT,
                FOREIGN KEY (scan_id) REFERENCES scans(id)
            );

            CREATE TABLE IF NOT EXISTS subdomains (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                subdomain TEXT NOT NULL,
                FOREIGN KEY (scan_id) REFERENCES scans(id)
            );

            CREATE TABLE IF NOT EXISTS host_intel (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                ip TEXT,
                ports_json TEXT,
                vulns_json TEXT,
                tags_json TEXT,
                dns_json TEXT,
                FOREIGN KEY (scan_id) REFERENCES scans(id)
            );
            """
        )


def save_scan(
    domain: str,
    ip: str | None,
    whois_data: dict,
    subs: list[str],
    intel: dict,
    dns_data: dict | None = None,
    db_path: Path = DB_PATH,
) -> int:
    now = datetime.now(timezone.utc).isoformat()
    with get_conn(db_path) as conn:
        cur = conn.execute(
            "INSERT INTO scans (domain, resolved_ip, created_at) VALUES (?, ?, ?)",
            (domain, ip, now),
        )
        scan_id = cur.lastrowid

        conn.execute(
            """INSERT INTO whois_records
               (scan_id, registrar, creation_date, expiration_date, name_servers)
               VALUES (?, ?, ?, ?, ?)""",
            (
                scan_id,
                whois_data.get("registrar"),
                whois_data.get("creation_date"),
                whois_data.get("expiration_date"),
                json.dumps(whois_data.get("name_servers", [])),
            ),
        )

        conn.executemany(
            "INSERT INTO subdomains (scan_id, subdomain) VALUES (?, ?)",
            [(scan_id, s) for s in subs],
        )

        conn.execute(
            """INSERT INTO host_intel (scan_id, ip, ports_json, vulns_json, tags_json, dns_json)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (
                scan_id,
                ip,
                json.dumps(intel.get("ports", [])),
                json.dumps(intel.get("vulns", [])),
                json.dumps(intel.get("tags", [])),
                json.dumps(dns_data or {}),
            ),
        )
        return scan_id


def get_scan_diff(domain: str, current_scan_id: int, db_path: Path = DB_PATH) -> dict:
    with get_conn(db_path) as conn:
        prev = conn.execute(
            "SELECT id FROM scans WHERE domain = ? AND id < ? ORDER BY id DESC LIMIT 1",
            (domain, current_scan_id),
        ).fetchone()

        if not prev:
            return {"has_previous": False, "new_subdomains": [], "new_ports": []}

        prev_id = prev["id"]
        curr_subs = {
            r["subdomain"]
            for r in conn.execute("SELECT subdomain FROM subdomains WHERE scan_id = ?", (current_scan_id,))
        }
        prev_subs = {
            r["subdomain"]
            for r in conn.execute("SELECT subdomain FROM subdomains WHERE scan_id = ?", (prev_id,))
        }

        curr_intel = conn.execute("SELECT ports_json FROM host_intel WHERE scan_id = ?", (current_scan_id,)).fetchone()
        prev_intel = conn.execute("SELECT ports_json FROM host_intel WHERE scan_id = ?", (prev_id,)).fetchone()

        curr_ports = set(json.loads(curr_intel["ports_json"])) if curr_intel else set()
        prev_ports = set(json.loads(prev_intel["ports_json"])) if prev_intel else set()

        return {
            "has_previous": True,
            "new_subdomains": sorted(curr_subs - prev_subs),
            "new_ports": sorted(curr_ports - prev_ports),
        }
