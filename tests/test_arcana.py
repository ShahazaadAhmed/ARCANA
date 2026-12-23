from app.database import get_scan_by_id, get_scan_diff, init_db, save_scan
from app.main import clean_and_validate_domain


def test_domain_validation():
    target = "https://" + "example.com" + "/path"
    domain, ip, err = clean_and_validate_domain(target)
    assert domain == "example.com"
    assert err is None

    _, _, err_local = clean_and_validate_domain("127.0.0.1")
    assert err_local is not None


def test_scan_diff_detection(tmp_path):
    db = tmp_path / "test.db"
    init_db(db)

    sub1 = "www." + "example.com"
    sub2 = "api." + "example.com"

    s1 = save_scan("example.com", "93.184.216.34", {}, [sub1], {"ports": [80]}, db_path=db)
    s2 = save_scan(
        "example.com",
        "93.184.216.34",
        {},
        [sub1, sub2],
        {"ports": [80, 443]},
        db_path=db,
    )

    diff = get_scan_diff("example.com", s2, db_path=db)
    assert diff["has_previous"] is True
    assert diff["new_subdomains"] == [sub2]
    assert diff["new_ports"] == [443]


def test_get_scan_by_id_reconstructs_snapshot(tmp_path):
    db = tmp_path / "test.db"
    init_db(db)

    scan_id = save_scan(
        "example.com",
        "93.184.216.34",
        {
            "registrar": "Example Registrar",
            "creation_date": "2020-01-01",
            "expiration_date": "2030-01-01",
            "name_servers": ["ns1.example.com"],
        },
        ["www.example.com"],
        {"ports": [80], "vulns": ["CVE-1"], "tags": ["http"]},
        {"A": ["93.184.216.34"]},
        db_path=db,
    )

    snapshot = get_scan_by_id(scan_id, db_path=db)

    assert snapshot is not None
    assert snapshot["scan_id"] == scan_id
    assert snapshot["domain"] == "example.com"
    assert snapshot["ip"] == "93.184.216.34"
    assert snapshot["whois"]["name_servers"] == ["ns1.example.com"]
    assert snapshot["subdomains"] == ["www.example.com"]
    assert snapshot["intel"] == {
        "ports": [80],
        "vulns": ["CVE-1"],
        "tags": ["http"],
    }
    assert snapshot["dns"] == {"A": ["93.184.216.34"]}
    assert snapshot["diff"] == {
        "has_previous": False,
        "new_subdomains": [],
        "new_ports": [],
    }
