from app.database import get_scan_diff, init_db, save_scan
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
