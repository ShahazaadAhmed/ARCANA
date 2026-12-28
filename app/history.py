from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger("arcana.history")

SCAN_SUCCESS = "SUCCESS"
SCAN_PARTIAL = "PARTIAL"
SCAN_FAILED = "FAILED"
SCAN_UNKNOWN = "UNKNOWN"

CAT_FOUND = "FOUND"
CAT_NONE_FOUND = "NONE_FOUND"
CAT_NOT_SCANNED = "NOT_SCANNED"
CAT_SCAN_FAILED = "SCAN_FAILED"
CAT_UNKNOWN = "UNKNOWN"

COMPARABLE_STATES = {CAT_FOUND, CAT_NONE_FOUND}


def _normalize_list(items: Any) -> list[Any]:
    if not isinstance(items, list):
        return []
    return sorted(set(items), key=lambda x: str(x))


def _normalize_dns(dns_data: Any) -> dict[str, list[str]]:
    if not isinstance(dns_data, dict):
        return {}
    normalized: dict[str, list[str]] = {}
    for rtype in sorted(dns_data.keys()):
        vals = dns_data.get(rtype)
        if isinstance(vals, list):
            normalized[str(rtype)] = sorted({str(v) for v in vals})
    return normalized


def _normalize_services(intel: Any) -> list[dict[str, Any]]:
    if not isinstance(intel, dict):
        return []
    raw_services = intel.get("services") or intel.get("data") or []
    if not isinstance(raw_services, list):
        return []
    services: list[dict[str, Any]] = []
    for svc in raw_services:
        if isinstance(svc, dict):
            services.append(
                {
                    "port": svc.get("port"),
                    "transport": svc.get("transport", "tcp"),
                    "product": svc.get("product") or svc.get("service") or "unknown",
                    "version": str(svc.get("version") or ""),
                }
            )
    return sorted(services, key=lambda s: (s.get("port") or 0, s.get("product") or ""))


def classify_category(
    collector_ok: bool,
    was_scanned: bool,
    has_findings: bool,
) -> str:
    if not was_scanned:
        return CAT_NOT_SCANNED
    if not collector_ok:
        return CAT_SCAN_FAILED
    return CAT_FOUND if has_findings else CAT_NONE_FOUND


def build_snapshot(
    domain: str,
    ip: str | None,
    subs_res: tuple[bool, list[str]],
    dns_res: tuple[bool, dict[str, list[str]]],
    intel_res: tuple[bool, dict[str, Any]],
    whois_res: tuple[bool, dict[str, Any]],
    timestamp_utc: datetime | None = None,
) -> dict[str, Any]:
    now = timestamp_utc or datetime.now(timezone.utc)
    subs_ok, subs = subs_res
    dns_ok, dns_data = dns_res
    intel_ok, intel = intel_res
    whois_ok, whois_data = whois_res

    clean_subs = _normalize_list(subs) if subs_ok else []
    clean_dns = _normalize_dns(dns_data) if dns_ok else {}
    a_records = clean_dns.get("A", [])
    resolved_ips = sorted({ip_val for ip_val in ([ip] if ip else []) + a_records})

    clean_ports = _normalize_list(intel.get("ports", [])) if intel_ok and isinstance(intel, dict) else []
    clean_vulns = _normalize_list(intel.get("vulns", [])) if intel_ok and isinstance(intel, dict) else []
    clean_services = _normalize_services(intel) if intel_ok else []

    host_scanned = ip is not None
    services_available = intel_ok and isinstance(intel, dict) and ("services" in intel or "data" in intel)
    vulns_available = intel_ok and isinstance(intel, dict) and "vulns" in intel

    category_status = {
        "dns": classify_category(dns_ok, True, any(bool(v) for v in clean_dns.values())),
        "subdomains": classify_category(subs_ok, True, len(clean_subs) > 0),
        "ports": classify_category(intel_ok, host_scanned, len(clean_ports) > 0),
        "services": (
            classify_category(intel_ok, host_scanned, len(clean_services) > 0)
            if (not host_scanned or not intel_ok or services_available)
            else CAT_UNKNOWN
        ),
        "cves": (
            classify_category(intel_ok, host_scanned, len(clean_vulns) > 0)
            if (not host_scanned or not intel_ok or vulns_available)
            else CAT_UNKNOWN
        ),
        "whois": classify_category(whois_ok, True, bool(whois_data)),
    }

    required_checks = [dns_ok, subs_ok, whois_ok, (intel_ok if host_scanned else False)]
    if all(required_checks):
        scan_status = SCAN_SUCCESS
    elif any(required_checks):
        scan_status = SCAN_PARTIAL
    else:
        scan_status = SCAN_FAILED

    return {
        "schema_version": "1.0",
        "target": domain,
        "resolved_ips": resolved_ips,
        "scan_timestamp": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "scan_date": now.strftime("%Y-%m-%d"),
        "scan_status": scan_status,
        "category_status": category_status,
        "intelligence": {
            "dns_a_records": a_records,
            "dns_records": clean_dns,
            "subdomains": clean_subs,
            "open_ports": clean_ports,
            "services": clean_services,
            "known_cves": clean_vulns,
        },
    }


def validate_snapshot(data: Any) -> bool:
    if not isinstance(data, dict):
        return False
    required_top = {"target", "scan_timestamp", "scan_status", "category_status", "intelligence"}
    if not required_top.issubset(data.keys()):
        return False
    if data.get("scan_status") not in {SCAN_SUCCESS, SCAN_PARTIAL, SCAN_FAILED, SCAN_UNKNOWN}:
        return False
    if not isinstance(data.get("category_status"), dict) or not isinstance(data.get("intelligence"), dict):
        return False
    return True


def load_snapshot_file(path: Path) -> dict[str, Any] | None:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not validate_snapshot(raw):
            logger.warning("Invalid snapshot schema in %s; skipping.", path)
            return None
        return raw
    except (OSError, json.JSONDecodeError) as exc:
        logger.warning("Corrupt or unreadable snapshot %s (%s); skipping.", path, exc)
        return None


def list_valid_snapshots(history_dir: Path, target: str) -> list[tuple[Path, dict[str, Any]]]:
    snap_dir = history_dir / "snapshots"
    if not snap_dir.exists():
        return []
    valid: list[tuple[Path, dict[str, Any]]] = []
    for path in sorted(snap_dir.glob("*.json")):
        snap = load_snapshot_file(path)
        if snap and snap.get("target") == target:
            valid.append((path, snap))
    valid.sort(key=lambda item: (item[1].get("scan_timestamp", ""), item[0].name))
    return valid


def find_previous_baseline(
    history_dir: Path,
    target: str,
    exclude_filename: str | None = None,
) -> tuple[str, dict[str, Any]] | None:
    snapshots = list_valid_snapshots(history_dir, target)
    for path, snap in reversed(snapshots):
        if exclude_filename and path.name == exclude_filename:
            continue
        if snap.get("scan_status") in {SCAN_SUCCESS, SCAN_PARTIAL}:
            return path.name, snap
    return None


def save_snapshot(
    history_dir: Path,
    snapshot: dict[str, Any],
    overwrite_same_day: bool = False,
) -> Path:
    snap_dir = history_dir / "snapshots"
    snap_dir.mkdir(parents=True, exist_ok=True)
    date_str = snapshot["scan_date"]
    candidate = snap_dir / f"{date_str}.json"

    if candidate.exists() and not overwrite_same_day:
        existing = load_snapshot_file(candidate)
        # Never overwrite a SUCCESS snapshot with a FAILED snapshot
        if existing and existing.get("scan_status") == SCAN_SUCCESS and snapshot.get("scan_status") == SCAN_FAILED:
            suffix = datetime.now(timezone.utc).strftime("%H%M%S")
            candidate = snap_dir / f"{date_str}_failed_{suffix}.json"
        elif existing and existing.get("scan_status") == SCAN_SUCCESS and snapshot.get("scan_status") == SCAN_SUCCESS:
            # Preserve prior same-day snapshot by archiving with timestamp suffix
            suffix = datetime.now(timezone.utc).strftime("%H%M%S")
            candidate = snap_dir / f"{date_str}_{suffix}.json"

    candidate.write_text(json.dumps(snapshot, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return candidate


def _diff_lists(curr: list[Any], prev: list[Any]) -> tuple[list[Any], list[Any]]:
    curr_set = set(curr)
    prev_set = set(prev)
    added = sorted(curr_set - prev_set, key=lambda x: str(x))
    removed = sorted(prev_set - curr_set, key=lambda x: str(x))
    return added, removed


def _diff_dns(curr_dns: dict[str, list[str]], prev_dns: dict[str, list[str]]) -> dict[str, dict[str, list[str]]]:
    added_records: dict[str, list[str]] = {}
    removed_records: dict[str, list[str]] = {}
    all_types = sorted(set(curr_dns.keys()) | set(prev_dns.keys()))
    for rtype in all_types:
        add_vals, rem_vals = _diff_lists(curr_dns.get(rtype, []), prev_dns.get(rtype, []))
        if add_vals:
            added_records[rtype] = add_vals
        if rem_vals:
            removed_records[rtype] = rem_vals
    return {"added": added_records, "removed": removed_records}


def _diff_services(
    curr_services: list[dict[str, Any]],
    prev_services: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    curr_map = {(s.get("port"), s.get("transport", "tcp")): s for s in curr_services}
    prev_map = {(s.get("port"), s.get("transport", "tcp")): s for s in prev_services}

    newly_identified = [curr_map[k] for k in sorted(set(curr_map) - set(prev_map))]
    removed = [prev_map[k] for k in sorted(set(prev_map) - set(curr_map))]
    changed: list[dict[str, Any]] = []
    for k in sorted(set(curr_map) & set(prev_map)):
        if curr_map[k] != prev_map[k]:
            changed.append({"port": k[0], "transport": k[1], "previous": prev_map[k], "current": curr_map[k]})
    return newly_identified, removed, changed


def compare_snapshots(
    current: dict[str, Any],
    previous: dict[str, Any] | None,
    current_filename: str,
    previous_filename: str | None,
) -> dict[str, Any]:
    curr_status = current.get("scan_status", SCAN_UNKNOWN)
    curr_cats = current.get("category_status", {})
    curr_intel = current.get("intelligence", {})

    base_report: dict[str, Any] = {
        "schema_version": "1.0",
        "target": current.get("target"),
        "current_snapshot": current_filename,
        "previous_snapshot": previous_filename,
        "scan_status": curr_status,
        "is_baseline": previous is None,
        "changes_detected": False,
        "summary_state": "NO_CHANGES",
        "comparable_categories": {},
        "changes": {
            "new_subdomains": [],
            "removed_subdomains": [],
            "new_dns_records": {},
            "removed_dns_records": {},
            "new_open_ports": [],
            "removed_open_ports": [],
            "new_services": [],
            "removed_services": [],
            "changed_services": [],
            "new_cves": [],
            "removed_cves": [],
        },
    }

    if curr_status == SCAN_FAILED:
        base_report["summary_state"] = "SCAN_FAILED"
        return base_report

    if previous is None:
        base_report["summary_state"] = "BASELINE_ESTABLISHED"
        return base_report

    prev_cats = previous.get("category_status", {})
    prev_intel = previous.get("intelligence", {})

    def is_comparable(cat: str) -> bool:
        comparable = (
            curr_cats.get(cat) in COMPARABLE_STATES
            and prev_cats.get(cat) in COMPARABLE_STATES
        )
        base_report["comparable_categories"][cat] = comparable
        return comparable

    if is_comparable("subdomains"):
        add_s, rem_s = _diff_lists(
            curr_intel.get("subdomains", []), prev_intel.get("subdomains", [])
        )
        base_report["changes"]["new_subdomains"] = add_s
        base_report["changes"]["removed_subdomains"] = rem_s

    if is_comparable("dns"):
        dns_diff = _diff_dns(
            curr_intel.get("dns_records", {}), prev_intel.get("dns_records", {})
        )
        base_report["changes"]["new_dns_records"] = dns_diff["added"]
        base_report["changes"]["removed_dns_records"] = dns_diff["removed"]

    if is_comparable("ports"):
        add_p, rem_p = _diff_lists(
            curr_intel.get("open_ports", []), prev_intel.get("open_ports", [])
        )
        base_report["changes"]["new_open_ports"] = add_p
        base_report["changes"]["removed_open_ports"] = rem_p

    if is_comparable("services"):
        new_svc, rem_svc, chg_svc = _diff_services(
            curr_intel.get("services", []), prev_intel.get("services", [])
        )
        base_report["changes"]["new_services"] = new_svc
        base_report["changes"]["removed_services"] = rem_svc
        base_report["changes"]["changed_services"] = chg_svc

    if is_comparable("cves"):
        add_c, rem_c = _diff_lists(
            curr_intel.get("known_cves", []), prev_intel.get("known_cves", [])
        )
        base_report["changes"]["new_cves"] = add_c
        base_report["changes"]["removed_cves"] = rem_c

    has_any_change = any(bool(v) for v in base_report["changes"].values())
    base_report["changes_detected"] = has_any_change

    if has_any_change:
        base_report["summary_state"] = "CHANGES_DETECTED"
    elif curr_status == SCAN_PARTIAL:
        base_report["summary_state"] = "SCAN_INCOMPLETE"
    else:
        base_report["summary_state"] = "NO_CHANGES"

    return base_report


def save_change_report(history_dir: Path, change_report: dict[str, Any], date_str: str) -> Path:
    changes_dir = history_dir / "changes"
    changes_dir.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(change_report, indent=2, sort_keys=True) + "\n"
    latest_path = changes_dir / "latest.json"
    dated_path = changes_dir / f"{date_str}.json"
    latest_path.write_text(payload, encoding="utf-8")
    dated_path.write_text(payload, encoding="utf-8")
    return latest_path


def _format_cell(status: str, count: int) -> str:
    if status == CAT_FOUND:
        return f"{count} (`FOUND`)"
    if status == CAT_NONE_FOUND:
        return "0 (`NONE_FOUND`)"
    if status == CAT_SCAN_FAILED:
        return "Unavailable (`SCAN_FAILED`)"
    if status == CAT_NOT_SCANNED:
        return "Skipped (`NOT_SCANNED`)"
    return "Unknown (`UNKNOWN`)"


def _format_delta(comparable: bool, is_baseline: bool, added: int, removed: int) -> str:
    if is_baseline:
        return "Baseline"
    if not comparable:
        return "Not comparable"
    if added == 0 and removed == 0:
        return "No change"
    parts = []
    if added:
        parts.append(f"+{added}")
    if removed:
        parts.append(f"-{removed}")
    return ", ".join(parts)


def render_reports_md(
    current: dict[str, Any],
    previous: dict[str, Any] | None,
    change_report: dict[str, Any],
    total_snapshots: int,
) -> str:
    curr_intel = current["intelligence"]
    curr_cats = current["category_status"]
    prev_intel = previous["intelligence"] if previous else {}
    prev_cats = previous["category_status"] if previous else {}
    changes = change_report["changes"]
    comp = change_report["comparable_categories"]
    is_base = change_report["is_baseline"]

    def prev_cell(cat: str, key: str) -> str:
        if not previous:
            return "N/A (First run)"
        val = prev_intel.get(key, [])
        cnt = sum(len(v) for v in val.values()) if isinstance(val, dict) else len(val)
        return _format_cell(prev_cats.get(cat, CAT_UNKNOWN), cnt)

    dns_curr_cnt = sum(len(v) for v in curr_intel.get("dns_records", {}).values())
    dns_add_cnt = sum(len(v) for v in changes["new_dns_records"].values())
    dns_rem_cnt = sum(len(v) for v in changes["removed_dns_records"].values())

    svc_add_cnt = len(changes["new_services"]) + len(changes["changed_services"])
    svc_rem_cnt = len(changes["removed_services"])

    rows = [
        (
            "Subdomains",
            _format_cell(curr_cats.get("subdomains", CAT_UNKNOWN), len(curr_intel["subdomains"])),
            prev_cell("subdomains", "subdomains"),
            _format_delta(
                comp.get("subdomains", False),
                is_base,
                len(changes["new_subdomains"]),
                len(changes["removed_subdomains"]),
            ),
        ),
        (
            "DNS records",
            _format_cell(curr_cats.get("dns", CAT_UNKNOWN), dns_curr_cnt),
            prev_cell("dns", "dns_records"),
            _format_delta(comp.get("dns", False), is_base, dns_add_cnt, dns_rem_cnt),
        ),
        (
            "Open ports",
            _format_cell(curr_cats.get("ports", CAT_UNKNOWN), len(curr_intel["open_ports"])),
            prev_cell("ports", "open_ports"),
            _format_delta(
                comp.get("ports", False),
                is_base,
                len(changes["new_open_ports"]),
                len(changes["removed_open_ports"]),
            ),
        ),
        (
            "Services",
            _format_cell(curr_cats.get("services", CAT_UNKNOWN), len(curr_intel["services"])),
            prev_cell("services", "services"),
            _format_delta(comp.get("services", False), is_base, svc_add_cnt, svc_rem_cnt),
        ),
        (
            "Known CVEs",
            _format_cell(curr_cats.get("cves", CAT_UNKNOWN), len(curr_intel["known_cves"])),
            prev_cell("cves", "known_cves"),
            _format_delta(
                comp.get("cves", False),
                is_base,
                len(changes["new_cves"]),
                len(changes["removed_cves"]),
            ),
        ),
    ]

    table_lines = [
        "| Category | Current | Previous | Change |",
        "| :--- | :--- | :--- | :--- |",
    ] + [f"| {c} | {cur} | {prv} | {chg} |" for c, cur, prv, chg in rows]

    def fmt_items(items: list[Any], cat: str) -> str:
        if current["scan_status"] == SCAN_FAILED:
            return "Scan failed — no comparison performed"
        if is_base:
            return "Baseline snapshot (no prior run)"
        if not comp.get(cat, False):
            return "No data available (category incomplete or failed)"
        return ", ".join(f"`{x}`" for x in items) if items else "None"

    dns_change_items = [
        f"+{k}:{v}" for k, vals in changes["new_dns_records"].items() for v in vals
    ] + [
        f"-{k}:{v}" for k, vals in changes["removed_dns_records"].items() for v in vals
    ]

    new_svc_items = [
        f"{s['port']}/{s['transport']} ({s['product']} {s['version']})".strip()
        for s in changes["new_services"]
    ] + [
        f"{c['port']}/{c['transport']} changed ({c['previous']['product']} {c['previous']['version']} -> {c['current']['product']} {c['current']['version']})"
        for c in changes["changed_services"]
    ]
    rem_svc_items = [
        f"{s['port']}/{s['transport']} ({s['product']} {s['version']})".strip()
        for s in changes["removed_services"]
    ]

    state = change_report["summary_state"]
    if state == "SCAN_FAILED":
        assessment = (
            "**Scan failed:** All intelligence collectors failed or target resolution failed. "
            "Previous successful baseline remains intact."
        )
    elif state == "BASELINE_ESTABLISHED":
        assessment = (
            "**Baseline established:** First valid historical snapshot recorded for this target. "
            "Future scans will detect changes against this baseline."
        )
    elif state == "CHANGES_DETECTED":
        assessment = (
            "**Intelligence changes detected:** One or more comparable attack-surface categories "
            "changed since the previous successful baseline. Review the detected changes below."
        )
    elif state == "SCAN_INCOMPLETE":
        assessment = (
            "**Scan incomplete:** No changes were detected among comparable categories, though "
            "one or more collectors failed or were unavailable."
        )
    else:
        assessment = (
            "**No changes detected:** All comparable intelligence categories match the previous "
            "successful baseline."
        )

    ips_display = ", ".join(f"`{ip}`" for ip in current["resolved_ips"]) or "`Unresolved`"
    prev_snap_display = (
        f"`history/snapshots/{change_report['previous_snapshot']}`"
        if change_report["previous_snapshot"]
        else "None (Initial Baseline)"
    )

    return "\n".join(
        [
            "# ARCANA Daily Watchlist Snapshot",
            "",
            "> *Uncover what lies beneath.*",
            "",
            "## Target Information",
            "",
            f"- **Target:** `{current['target']}`",
            f"- **IP addresses:** {ips_display}",
            f"- **Last updated:** {current['scan_timestamp']}",
            f"- **Scan status:** `{current['scan_status']}`",
            "",
            "## Intelligence Overview",
            "",
            *table_lines,
            "",
            "## Detected Changes",
            "",
            f"- **New subdomains:** {fmt_items(changes['new_subdomains'], 'subdomains')}",
            f"- **Removed subdomains:** {fmt_items(changes['removed_subdomains'], 'subdomains')}",
            f"- **DNS changes:** {fmt_items(dns_change_items, 'dns')}",
            f"- **Newly observed services:** {fmt_items(new_svc_items, 'services')}",
            f"- **Removed services:** {fmt_items(rem_svc_items, 'services')}",
            f"- **Newly identified CVEs:** {fmt_items(changes['new_cves'], 'cves')}",
            "",
            "## Intelligence Assessment",
            "",
            assessment,
            "",
            "## Historical Tracking",
            "",
            f"- **Current snapshot:** `history/snapshots/{change_report['current_snapshot']}`",
            f"- **Previous successful snapshot:** {prev_snap_display}",
            f"- **Number of snapshots:** {total_snapshots}",
            f"- **Intelligence changes detected:** {'Yes' if change_report['changes_detected'] else 'No'}",
            "",
        ]
    )


def determine_commit_message(snapshot: dict[str, Any], change_report: dict[str, Any]) -> str:
    date_str = snapshot["scan_date"]
    if change_report.get("changes_detected"):
        return f"feat(intelligence): detected changes {date_str}"
    if snapshot.get("scan_status") in {SCAN_FAILED, SCAN_PARTIAL}:
        return f"fix(osint): correct snapshot collection {date_str}"
    return f"chore(osint): daily snapshot {date_str}"
