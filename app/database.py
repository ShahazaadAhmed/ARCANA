import json
import sqlite3
from datetime import datetime, timezone, timedelta
from pathlib import Path

DB_PATH = Path("data/osint.db")


def get_conn(db_path: Path = DB_PATH) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn

def get_recent_cached_scan(domain: str, ttl_seconds: int = 300) -> dict | None:
    cutoff = (datetime.now(timezone.utc) - timedelta(seconds=ttl_seconds)).isoformat()
    with get_conn() as conn:
        row = conn.execute(
            """
            SELECT id FROM scans
            WHERE domain = ? AND created_at >= ?
            ORDER BY id DESC LIMIT 1
            """,
            (domain, cutoff),
        ).fetchone()
    if not row:
        return None
    return get_scan_by_id(row["id"])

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
                posture_json TEXT,
                FOREIGN KEY (scan_id) REFERENCES scans(id)
            );
            """
        )
        cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(host_intel)").fetchall()
        }
        if "posture_json" not in cols:
            conn.execute("ALTER TABLE host_intel ADD COLUMN posture_json TEXT")


def save_scan(
    domain: str,
    ip: str | None,
    whois_data: dict,
    subs: list[str],
    intel: dict,
    dns_data: dict | None = None,
    posture_data: dict | None = None,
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
            """INSERT INTO host_intel
               (scan_id, ip, ports_json, vulns_json, tags_json, dns_json, posture_json)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                scan_id,
                ip,
                json.dumps(intel.get("ports", [])),
                json.dumps(intel.get("vulns", [])),
                json.dumps(intel.get("tags", [])),
                json.dumps(dns_data or {}),
                json.dumps(posture_data or {"available": False}),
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


def get_scan_by_id(scan_id: int, db_path: Path = DB_PATH) -> dict | None:
    with get_conn(db_path) as conn:
        scan = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if not scan:
            return None

        whois_row = conn.execute(
            "SELECT * FROM whois_records WHERE scan_id = ?", (scan_id,)
        ).fetchone()
        subs = [
            r["subdomain"]
            for r in conn.execute(
                "SELECT subdomain FROM subdomains WHERE scan_id = ?", (scan_id,)
            )
        ]
        intel_row = conn.execute(
            "SELECT * FROM host_intel WHERE scan_id = ?", (scan_id,)
        ).fetchone()

    whois_data = (
        {
            "registrar": whois_row["registrar"],
            "creation_date": whois_row["creation_date"],
            "expiration_date": whois_row["expiration_date"],
            "name_servers": json.loads(whois_row["name_servers"] or "[]"),
        }
        if whois_row
        else {}
    )

    intel_data = (
        {
            "ports": json.loads(intel_row["ports_json"] or "[]"),
            "vulns": json.loads(intel_row["vulns_json"] or "[]"),
            "tags": json.loads(intel_row["tags_json"] or "[]"),
        }
        if intel_row
        else {"ports": [], "vulns": [], "tags": []}
    )

    dns_data = json.loads(intel_row["dns_json"] or "{}") if intel_row else {}
    posture_data = (
        json.loads(intel_row["posture_json"])
        if intel_row and intel_row["posture_json"]
        else {"available": False}
    )
    diff = get_scan_diff(scan["domain"], scan_id, db_path)

    return {
        "scan_id": scan["id"],
        "domain": scan["domain"],
        "ip": scan["resolved_ip"] or "Unresolved",
        "created_at": scan["created_at"],
        "whois": whois_data,
        "subdomains": subs,
        "intel": intel_data,
        "dns": dns_data,
        "posture": posture_data,
        "diff": diff,
    }
