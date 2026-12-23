from datetime import datetime, timedelta, timezone

from watchtower import days_left, format_changes, parse_tls_expiry


def test_parse_tls_expiry_valid():
    result = parse_tls_expiry({"not_after": "2030-01-01T00:00:00Z"})
    assert result.startswith("2030-01-01")


def test_parse_tls_expiry_missing():
    assert parse_tls_expiry(None) is None
    assert parse_tls_expiry({}) is None


def test_parse_tls_expiry_invalid():
    assert parse_tls_expiry({"not_after": "garbage"}) is None


def test_days_left():
    future = (datetime.now(timezone.utc) + timedelta(days=10, hours=1)).isoformat()
    assert days_left(future) == 10


def test_format_changes():
    changes = [
        ("a.example.com", "new_subdomain", None, "200"),
        ("b.example.com", "status_changed", "200", "403"),
    ]
    msg = format_changes("example.com", changes)
    assert "NEW a.example.com" in msg
    assert "STATUS b.example.com: 200 -> 403" in msg
