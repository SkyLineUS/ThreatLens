from pathlib import Path

import pytest

from app.ingestion import InvalidLog, LogFormat, parse_import

FIXTURES = Path(__file__).parent / "fixtures"


def test_cross_format_fingerprint_and_linux_skips():
    linux, skipped = parse_import((FIXTURES / "linux-auth.log").read_bytes(), LogFormat.LINUX, 2026)
    json_events, _ = parse_import((FIXTURES / "events.json").read_bytes(), LogFormat.JSON)
    csv_events, _ = parse_import((FIXTURES / "events.csv").read_bytes(), LogFormat.CSV)
    assert len(linux) == 3
    assert skipped == 1
    assert linux[0] == json_events[0] == csv_events[0]
    assert linux[2].source_ip is None
    assert linux[2].category == "privilege_use"


def test_windows_normalizes_and_preserves_native_record_identity():
    text = (FIXTURES / "windows-security.xml").read_text()
    records, _ = parse_import(text.encode("utf-16"), LogFormat.WINDOWS)
    event = records[0]
    assert event.source_ref == "windows:4625:123"
    assert event.host == "demo-win.test"
    assert event.source_ip == "192.0.2.8"
    assert (event.category, event.outcome) == ("authentication", "failure")
    other, _ = parse_import(text.replace(">123<", ">124<").encode(), LogFormat.WINDOWS)
    assert event.fingerprint != other[0].fingerprint


@pytest.mark.parametrize(("format", "body", "error"), [
    (LogFormat.LINUX, b"Dec 10 18:00:00 demo.test sshd[1]: Failed password for x from 192.0.2.8", "year"),
    (LogFormat.JSON, b"[null]", "event object"),
    (LogFormat.JSON, b'{"host":"a","host":"b"}', "duplicate fields"),
    (LogFormat.JSON, b'{"occurred_at":"2026-12-10T18:00:00","host":"h","category":"auth","outcome":"success"}', "timezone"),
    (LogFormat.JSON, b'{"occurred_at":"2026-12-10T18:00:00Z","host":"h","category":"auth","outcome":"success","source_ip":"999.2.2.2"}', "IPv4"),
    (LogFormat.CSV, b"occurred_at,host,category,outcome\n2026-12-10T18:00:00Z,test,authentication", "column count"),
    (LogFormat.WINDOWS, b'<!DOCTYPE Event [<!ENTITY x "blocked">]><Event>&x;</Event>', "DTD"),
    (LogFormat.JSON, b"\xff", "encoding"),
])
def test_invalid_input(format, body, error):
    with pytest.raises(InvalidLog, match=error):
        parse_import(body, format)


def test_record_limit():
    header, row = (FIXTURES / "events.csv").read_bytes().splitlines()
    with pytest.raises(InvalidLog, match="5000 records"):
        parse_import(header + b"\n" + (row + b"\n") * 5001, LogFormat.CSV)
