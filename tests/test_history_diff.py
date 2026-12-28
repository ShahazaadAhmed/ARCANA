from datetime import datetime, timezone
from pathlib import Path

from app.history import (
    CAT_SCAN_FAILED,
    SCAN_FAILED,
    SCAN_PARTIAL,
    build_snapshot,
    compare_snapshots,
    find_previous_baseline,
    render_reports_md,
    save_snapshot,
)


def _make_snap(
    ts: str = "2026-12-27T11:00:00Z",
    subs: tuple[bool, list[str]] = (True, ["https://example.com"]),
    dns: tuple[bool, dict[str, list[str]]] = (True, {"A": ["93.184.216.34"]}),
    intel: tuple[bool, dict] = (
        True,
        {
            "ports": [80],
            "services": [{"port": 80, "transport": "tcp", "product": "nginx", "version": "1.24.0"}],
            "vulns": ["CVE-2023-44487"],
        },
    ),
    whois: tuple[bool, dict] = (True, {"registrar": "Example Registrar"}),
    ip: str | None = "93.184.216.34",
):
    dt = datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    return build_snapshot("example.com", ip, subs, dns, intel, whois, timestamp_utc=dt)


def test_01_first_ever_scan_baseline(tmp_path: Path):
    snap = _make_snap()
    saved = save_snapshot(tmp_path, snap)
    prev = find_previous_baseline(tmp_path, "example.com", exclude_filename=saved.name)
    assert prev is None
    diff = compare_snapshots(snap, None, saved.name, None)
    assert diff["is_baseline"] is True
    assert diff["changes_detected"] is False
    assert diff["summary_state"] == "BASELINE_ESTABLISHED"


def test_02_identical_consecutive_snapshots():
    s1 = _make_snap("2026-12-27T11:00:00Z")
    s2 = _make_snap("2026-12-28T11:00:00Z")
    diff = compare_snapshots(s2, s1, "2026-12-28.json", "2026-12-27.json")
    assert diff["changes_detected"] is False
    assert diff["summary_state"] == "NO_CHANGES"


def test_03_new_subdomain_detection():
    s1 = _make_snap(subs=(True, ["https://example.com"]))
    s2 = _make_snap(subs=(True, ["https://example.com", "https://www.example.com"]))
    diff = compare_snapshots(s2, s1, "2026-12-28.json", "2026-12-27.json")
    assert diff["changes_detected"] is True
    assert diff["changes"]["new_subdomains"] == ["https://www.example.com"]


def test_04_removed_subdomain_detection():
    s1 = _make_snap(subs=(True, ["https://example.com", "https://www.example.com"]))
    s2 = _make_snap(subs=(True, ["https://example.com"]))
    diff = compare_snapshots(s2, s1, "2026-12-28.json", "2026-12-27.json")
    assert diff["changes"]["removed_subdomains"] == ["https://www.example.com"]


def test_05_dns_record_changes():
    s1 = _make_snap(dns=(True, {"A": ["93.184.216.34"], "MX": ["https://example.com"]}))
    s2 = _make_snap(dns=(True, {"A": ["93.184.216.99"], "MX": ["https://example.com"]}))
    diff = compare_snapshots(s2, s1, "2026-12-28.json", "2026-12-27.json")
    assert diff["changes"]["new_dns_records"] == {"A": ["93.184.216.99"]}
    assert diff["changes"]["removed_dns_records"] == {"A": ["93.184.216.34"]}


def test_06_new_port_detection():
    s1 = _make_snap(intel=(True, {"ports": [80], "services": [], "vulns": []}))
    s2 = _make_snap(intel=(True, {"ports": [80, 443], "services": [], "vulns": []}))
    diff = compare_snapshots(s2, s1, "2026-12-28.json", "2026-12-27.json")
    assert diff["changes"]["new_open_ports"] == [443]


def test_07_service_changes():
    s1 = _make_snap(
        intel=(True, {"ports": [80], "services": [{"port": 80, "product": "nginx", "version": "1.22"}], "vulns": []})
    )
    s2 = _make_snap(
        intel=(True, {"ports": [80], "services": [{"port": 80, "product": "nginx", "version": "1.26"}], "vulns": []})
    )
    diff = compare_snapshots(s2, s1, "2026-12-28.json", "2026-12-27.json")
    assert len(diff["changes"]["changed_services"]) == 1
    assert diff["changes"]["changed_services"][0]["current"]["version"] == "1.26"


def test_08_new_cve_detection():
    s1 = _make_snap(intel=(True, {"ports": [80], "services": [], "vulns": ["CVE-2023-44487"]}))
    s2 = _make_snap(intel=(True, {"ports": [80], "services": [], "vulns": ["CVE-2023-44487", "CVE-2026-99999"]}))
    diff = compare_snapshots(s2, s1, "2026-12-28.json", "2026-12-27.json")
    assert diff["changes"]["new_cves"] == ["CVE-2026-99999"]


def test_09_failed_scan_handling(tmp_path: Path):
    good = _make_snap("2026-12-27T11:00:00Z")
    save_snapshot(tmp_path, good)

    failed = _make_snap(
        "2026-12-28T11:00:00Z",
        subs=(False, []),
        dns=(False, {}),
        intel=(False, {}),
        whois=(False, {}),
        ip=None,
    )
    assert failed["scan_status"] == SCAN_FAILED
    diff = compare_snapshots(failed, good, "2026-12-28.json", "2026-12-27.json")
    assert diff["changes_detected"] is False
    assert diff["changes"]["removed_subdomains"] == []
    assert diff["summary_state"] == "SCAN_FAILED"


def test_10_partial_scan_handling():
    good = _make_snap("2026-12-27T11:00:00Z")
    partial = _make_snap(
        "2026-12-28T11:00:00Z",
        subs=(True, ["https://example.com"]),
        intel=(False, {}),
    )
    assert partial["scan_status"] == SCAN_PARTIAL
    assert partial["category_status"]["ports"] == CAT_SCAN_FAILED
    diff = compare_snapshots(partial, good, "2026-12-28.json", "2026-12-27.json")
    assert diff["changes"]["removed_open_ports"] == []
    assert diff["changes"]["removed_cves"] == []
    assert diff["summary_state"] == "SCAN_INCOMPLETE"


def test_11_missing_intelligence_categories_reporting():
    snap = _make_snap(intel=(True, {"ports": [80]}))
    assert snap["category_status"]["services"] == "UNKNOWN"
    assert snap["category_status"]["cves"] == "UNKNOWN"
    md = render_reports_md(snap, None, compare_snapshots(snap, None, "2026-12-27.json", None), 1)
    assert "Unknown (`UNKNOWN`)" in md
    assert "No CVEs" not in md


def test_12_corrupted_historical_json_ignored(tmp_path: Path):
    good = _make_snap("2026-12-26T11:00:00Z")
    save_snapshot(tmp_path, good)
    corrupt_path = tmp_path / "snapshots" / "2026-12-27.json"
    corrupt_path.write_text("{corrupt json!!!", encoding="utf-8")

    baseline = find_previous_baseline(tmp_path, "example.com")
    assert baseline is not None
    assert baseline[0] == "2026-12-26.json"
