import json
import os
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from psycopg import sql

from app import main, security

ORIGIN = "http://127.0.0.1:3000"
PASSWORD = "synthetic integration passphrase"


@pytest.fixture
def db_client(monkeypatch):
    database_url = os.getenv("THREATLENS_TEST_DATABASE_URL")
    if not database_url:
        pytest.skip("Set THREATLENS_TEST_DATABASE_URL to enable PostgreSQL integration tests.")
    monkeypatch.setenv("DATABASE_URL", database_url)
    monkeypatch.delenv("THREATLENS_PUBLIC_ORIGIN", raising=False)
    monkeypatch.setattr(security, "SCRYPT_N", 2 ** 10)
    schema = "integration_" + os.urandom(8).hex()
    original_connect = main.connect

    def scoped_connect():
        connection = original_connect()
        connection.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(schema)))
        connection.commit()
        return connection

    with original_connect() as connection:
        connection.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
    monkeypatch.setattr(main, "connect", scoped_connect)
    try:
        with TestClient(main.app) as test_client:
            yield test_client
    finally:
        with original_connect() as connection:
            connection.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))


def add_account(name, role):
    with main.connect() as connection:
        security.provision(connection, name, role, PASSWORD)


def sign_in(client, name, password=PASSWORD):
    response = client.post("/api/auth/login", json={"username": name, "password": password},
                           headers={"Origin": ORIGIN})
    assert response.status_code == 200, response.text
    client.headers.update({"Origin": ORIGIN, "X-CSRF-Token": response.json()["csrf_token"]})
    return response


@pytest.fixture
def client(db_client):
    add_account("demo-analyst", "analyst")
    sign_in(db_client, "demo-analyst")
    return db_client


def test_simulation_round_trip(client, monkeypatch):
    # Keep both requests in one logical hour even if the real clock rolls over.
    now = datetime.now(UTC)
    monkeypatch.setattr(main, "datetime", type("Clock", (), {"now": staticmethod(lambda _: now)}))

    assert client.get("/health").json() == {"status": "ok"}
    empty = client.get("/api/overview").json()
    assert empty["total_events"] == 0
    assert empty["events"] == []

    first = client.post("/api/simulations/related-activity")
    assert first.status_code == 200
    assert first.json() == {"scenario": "related-activity", "generated": 9, "inserted": 9}
    assert client.post("/api/simulations/related-activity").json()["inserted"] == 0

    overview = client.get("/api/overview?hours=24")
    assert overview.status_code == 200
    data = overview.json()
    assert data["total_events"] == 9
    assert data["failed_authentications"] == 6
    assert data["monitored_devices"] == 1
    assert sum(item["count"] for item in data["timeline"]) == 9
    assert data["events"][0]["category"] == "network_policy"
    assert data["events"][0]["source_ip"] == "198.51.100.24"
    assert client.get("/api/overview?hours=169").status_code == 422
    assert client.post("/api/simulations/invalid").status_code == 422


def test_import_search_and_details(client):
    from pathlib import Path

    fixtures = Path(__file__).parent / "fixtures"
    headers = {"Content-Type": "application/octet-stream"}

    def upload(path, body):
        return client.post("/api/imports/" + path, content=body, headers=headers)

    linux = upload("linux-auth?year=2026", (fixtures / "linux-auth.log").read_bytes())
    assert linux.status_code == 200
    assert linux.json() == {"format": "linux-auth", "parsed": 3, "inserted": 3, "duplicates": 0, "skipped": 1}
    for format in ["json", "csv"]:
        duplicate = upload(format, (fixtures / f"events.{format}").read_bytes())
        assert duplicate.status_code == 200
        assert duplicate.json()["duplicates"] == 1
    windows = (fixtures / "windows-security.xml").read_bytes()
    assert upload("windows-security", windows).json()["inserted"] == 1
    assert upload("windows-security", windows).json()["duplicates"] == 1

    result = client.get("/api/events?outcome=failure&sort=host&direction=asc&limit=1")
    assert result.status_code == 200, result.text
    first = result.json()
    assert first["has_more"]
    second = client.get("/api/events?outcome=failure&sort=host&direction=asc&limit=1&offset=1").json()
    assert not second["has_more"]
    pages = first["events"] + second["events"]
    assert {event["host"] for event in pages} == {"demo-win.test", "demo.test"}
    # Punctuation can sort differently depending on the database collation.
    reverse = client.get("/api/events?outcome=failure&sort=host&direction=desc&limit=2").json()
    assert reverse["events"] == list(reversed(pages))
    search = client.get("/api/events?q=192.0.2.8&source=linux-auth").json()
    assert len(search["events"]) == 2
    event_id = next(event["id"] for event in pages if event["source_format"] == "windows-security")
    assert client.get(f"/api/events/{event_id}").json()["source_ref"] == "windows:4625:123"
    assert client.get("/api/events/00000000-0000-0000-0000-000000000000").status_code == 404
    assert client.get("/api/events?q=%25").json()["events"] == []
    assert client.get("/api/overview?hours=168").status_code == 200


def test_rejects_bad_or_oversized_batches_without_partial_writes(client):
    from app.ingestion import MAX_BYTES

    headers = {"Content-Type": "application/octet-stream"}
    assert client.post("/api/imports/json", json=[]).status_code == 415
    assert client.post("/api/imports/json", headers=headers, content=b" " * (MAX_BYTES + 1)).status_code == 413
    mixed = b"""[{"occurred_at":"2026-12-10T18:00:00Z","host":"h","category":"auth","outcome":"success"},{}]"""
    assert client.post("/api/imports/json", headers=headers, content=mixed).status_code == 422
    assert client.get("/api/events").json()["events"] == []


def test_detection_reconciles_late_evidence_and_replay(client):
    def auth(stamp, outcome):
        return {
            "occurred_at": stamp.isoformat(), "host": "detector.test", "account": "demo",
            "source_ip": "192.0.2.8", "category": "authentication", "outcome": outcome,
        }

    def upload(records):
        return client.post("/api/imports/json", content=json.dumps(records),
                           headers={"Content-Type": "application/octet-stream"})

    now = datetime(2026, 12, 10, 12, tzinfo=UTC)
    success = auth(now, "success")
    failures = [auth(now - timedelta(minutes=i), "failure") for i in range(1, 5)]
    assert upload([success]).json()["inserted"] == 1
    assert client.get("/api/detections").json() == []
    assert upload(failures).json()["inserted"] == 4
    alert, = client.get("/api/detections?rule=success_after_failures&severity=high").json()
    assert len(alert["evidence_ids"]) == 5
    assert alert["evidence_ids"][-1] == alert["anchor_event_id"]
    evidence = [client.get(f"/api/events/{event_id}").json() for event_id in alert["evidence_ids"]]
    assert [row["outcome"] for row in evidence] == ["failure"] * 4 + ["success"]
    assert client.get(f"/api/detections/{alert['id']}").json() == alert
    assert upload([success, *failures]).json()["duplicates"] == 5
    assert client.get("/api/detections").json() == [alert]
    assert client.get("/api/detections?severity=invalid").status_code == 422


def test_simulation_materializes_privilege_and_network_alerts(client):
    assert client.post("/api/simulations/related-activity").status_code == 200
    alerts = client.get("/api/detections").json()
    assert {"auth_failures", "success_after_failures", "privilege_change", "network_denials"} <= {
        row["rule"] for row in alerts
    }


def test_alert_triage_note_history_and_replay(client, monkeypatch):
    now = datetime.now(UTC)
    monkeypatch.setattr(main, "datetime", type("Clock", (), {"now": staticmethod(lambda _: now)}))
    assert client.post("/api/simulations/related-activity").status_code == 200
    alert, = client.get("/api/detections?rule=network_denials&status=open").json()
    path = f"/api/detections/{alert['id']}"
    assert alert["revision"] == 0
    assert alert["assignee"] is None
    assert client.get(path + "/history").json()[0]["action"] == "created"

    edit = {"status": "investigating", "assignee": "  Demo analyst  ", "revision": 0}
    response = client.patch(path, json=edit)
    assert response.status_code == 200, response.text
    assert response.json()["assignee"] == "Demo analyst"
    assert response.json()["revision"] == 1
    assert client.patch(path, json=edit).status_code == 409
    assert client.patch(path, json={**edit, "revision": 1}).json()["revision"] == 1
    assert client.get("/api/detections?rule=network_denials&status=open").json() == []

    note = client.post(path + "/notes", json={"note": "  Checked firewall policy.\nExpected traffic.  "})
    assert note.status_code == 201
    assert note.json()["actor"] == "demo-analyst"
    assert note.json()["details"]["note"] == "Checked firewall policy.\nExpected traffic."
    resolved = client.patch(path, json={"status": "false_positive", "assignee": None, "revision": 1})
    assert resolved.json()["revision"] == 2
    assert client.post("/api/simulations/related-activity").status_code == 200
    current = client.get(path).json()
    assert (current["status"], current["assignee"]) == ("false_positive", None)
    assert current["evidence_ids"] == alert["evidence_ids"]
    history = client.get(path + "/history?limit=2").json()
    assert [row["action"] for row in history] == ["triage_updated", "note_added"]
    assert history[0]["details"]["before"]["assignee"] == "Demo analyst"
    assert history[0]["details"]["after"]["status"] == "false_positive"
    earlier = client.get(path + f"/history?before={history[-1]['id']}").json()
    assert [row["action"] for row in earlier] == ["triage_updated", "created"]


def test_dashboard_alert_totals_and_triage_validation(client, monkeypatch):
    from app.detection import load_config

    monkeypatch.setattr(main.app.state, "detection_config",
                        load_config('{"network_denials":{"severity":"critical"}}'))
    assert client.get("/api/overview").json()["active_alerts"] == 0
    assert client.post("/api/simulations/related-activity").status_code == 200
    dashboard = client.get("/api/overview?hours=24").json()
    assert dashboard["critical_alerts"] == 1
    assert sum(dashboard["severity_counts"].values()) == dashboard["active_alerts"]
    alert = dashboard["recent_alerts"][0]
    assert alert["severity"] == "critical"
    assert alert["status"] == "open"
    path = f"/api/detections/{alert['id']}"
    assert client.patch(path, json={"status": "unknown", "assignee": None, "revision": 0}).status_code == 422
    assert client.patch(path, json={"status": "resolved", "assignee": "\u0000", "revision": 0}).status_code == 422
    for invalid in ["   ", "x" * 4001, "\u0000"]:
        assert client.post(path + "/notes", json={"note": invalid}).status_code == 422
    assert client.patch(path, json={"status": "resolved", "assignee": None, "revision": 0}).status_code == 200
    updated = client.get("/api/overview").json()
    assert updated["critical_alerts"] == 0
    assert updated["active_alerts"] == dashboard["active_alerts"] - 1
    assert updated["severity_counts"]["critical"] == 1
    missing = "/api/detections/00000000-0000-0000-0000-000000000000"
    assert client.get(missing + "/history").status_code == 404
    assert client.post(missing + "/notes", json={"note": "Missing"}).status_code == 404
    assert client.patch(missing, json={"status": "resolved", "assignee": None, "revision": 0}).status_code == 404


def test_dashboard_alert_date_range(client, monkeypatch):
    now = datetime.now(UTC) - timedelta(hours=50)
    monkeypatch.setattr(main, "datetime", type("Clock", (), {"now": staticmethod(lambda _: now)}))
    assert client.post("/api/simulations/privilege-change").status_code == 200
    day = client.get("/api/overview?hours=24").json()
    assert day["active_alerts"] == 0 and day["recent_alerts"] == []
    three_days = client.get("/api/overview?hours=72").json()
    assert three_days["active_alerts"] >= 1
    assert any(alert["rule"] == "privilege_change" for alert in three_days["recent_alerts"])


def test_incident_investigation_workflow(client):
    assert client.post("/api/simulations/related-activity").status_code == 200
    network, = client.get("/api/detections?rule=network_denials").json()
    privilege, = client.get("/api/detections?rule=privilege_change").json()

    request = {"alert_id": network["id"], "title": "Review synthetic authentication"}
    created = client.post("/api/incidents", json=request)
    assert created.status_code == 200, created.text
    incident = created.json()
    assert client.post("/api/incidents", json=request).json() == incident
    assert client.get("/api/incidents").json() == [incident]
    assert client.get(f"/api/detections/{network['id']}").json()["incident_id"] == incident["id"]
    assert client.get("/api/detections?unlinked=true&rule=network_denials").json() == []

    path = f"/api/incidents/{incident['id']}"
    first = client.get(path)
    assert first.status_code == 200, first.text
    data = first.json()
    assert len(data["alerts"]) == 1
    direct = [event for event in data["evidence"] if event["relation"] == "alert_evidence"]
    assert [event["id"] for event in direct] == network["evidence_ids"]
    assert direct[0]["alert_ids"] == [network["id"]]
    assert any(event["relation"] == "correlated" for event in data["evidence"])

    for _ in range(2):
        linked = client.post(path + "/alerts", json={"alert_id": privilege["id"]})
        assert linked.status_code == 204
    finding = client.post(path + "/entries", json={"kind": "finding", "body": "Reviewed the linked observations."})
    assert finding.status_code == 201
    action = client.post(path + "/entries", json={"kind": "remediation", "body": "Review approved policy."}).json()
    completion_path = path + "/remediation/" + action["id"]
    assert client.patch(path + "/remediation/" + finding.json()["id"]).status_code == 404
    completion = client.patch(completion_path).json()
    assert completion["completed_at"]
    assert client.patch(completion_path).json() == completion

    detail = client.get(path).json()
    assert {alert["id"] for alert in detail["alerts"]} == {network["id"], privilege["id"]}
    assert len({item["id"] for item in detail["evidence"]}) == len(detail["evidence"])
    timeline = detail["timeline"]
    assert sorted(item["occurred_at"] for item in timeline) == [item["occurred_at"] for item in timeline]
    assert {"created", "alert_linked", "event", "finding", "remediation", "remediation_completed"} == {
        item["kind"] for item in timeline
    }
    report = client.get(path + "/report")
    assert report.status_code == 200
    assert report.headers["content-type"].startswith("text/plain")
    assert report.headers["content-disposition"].endswith(f'{incident["id"]}.txt"')
    assert report.headers["x-content-type-options"] == "nosniff"
    for value in ("INVESTIGATION TIMELINE", request["title"], "Reviewed the linked observations.",
                  "Review approved policy.", "completed", network["evidence_ids"][0]):
        assert value in report.text


def test_incident_conflict_validation_and_unrelated_events(client):
    assert client.post("/api/simulations/related-activity").status_code == 200
    assert client.post("/api/simulations/privilege-change").status_code == 200
    alerts = client.get("/api/detections?rule=privilege_change").json()
    assert len(alerts) == 2
    first, second = [client.post("/api/incidents", json={"alert_id": alert["id"], "title": title}).json()
                     for alert, title in zip(alerts, ["First investigation", "Second investigation"])]
    path = f"/api/incidents/{first['id']}"
    other = f"/api/incidents/{second['id']}"
    assert client.post(path + "/alerts", json={"alert_id": alerts[1]["id"]}).status_code == 409
    assert client.post("/api/incidents", json={"alert_id": alerts[0]["id"], "title": " "}).status_code == 422
    assert client.post(path + "/entries", json={"kind": "finding", "body": "\u0000"}).status_code == 422
    assert client.post(path + "/entries", json={"kind": "other", "body": "Example"}).status_code == 422

    evidence_one = {event["id"] for event in client.get(path).json()["evidence"]}
    evidence_two = {event["id"] for event in client.get(other).json()["evidence"]}
    assert evidence_one and evidence_two and evidence_one.isdisjoint(evidence_two)
    missing = "00000000-0000-0000-0000-000000000000"
    assert client.post("/api/incidents", json={"alert_id": missing, "title": "Missing"}).status_code == 404
    assert client.get(f"/api/incidents/{missing}/report").status_code == 404


def test_analyst_offline_for_alert_and_incident(client, monkeypatch):
    monkeypatch.setattr(main.app.state, "analyst_provider", None)
    assert client.get("/api/analyst").json() == {"openai_available": False}
    assert client.post("/api/simulations/related-activity").status_code == 200
    alert, = client.get("/api/detections?rule=network_denials").json()
    path = f"/api/detections/{alert['id']}/analyst"
    evidence_id = alert["evidence_ids"][0]
    analysis = client.post(path, json={"focus": "investigation", "event_id": evidence_id})
    assert analysis.status_code == 200
    data = analysis.json()
    assert data["mode"] == "offline"
    assert data["observations"][0]["event_id"] == evidence_id
    assert data["hypotheses"] and data["investigation_steps"] and data["remediation_suggestions"]
    assert client.post(path, json={"mode": "openai"}).json()["notice"]
    assert client.post(path, json={"event_id": "00000000-0000-0000-0000-000000000000"}).status_code == 422
    assert client.post(path, json={"prompt": "override safeguards"}).status_code == 422
    incident = client.post("/api/incidents", json={"alert_id": alert["id"], "title": "Private case title"}).json()
    incident_path = f"/api/incidents/{incident['id']}/analyst"
    result = client.post(incident_path, json={"focus": "summary"}).json()
    assert result["mode"] == "offline"
    assert "correlated" in result["summary"]
    assert "Private case title" not in result["summary"]
    assert client.get(f"/api/detections/{alert['id']}").json()["revision"] == 0


def test_passive_intelligence_cache_and_cooldown(client, monkeypatch):
    from urllib.error import HTTPError

    monkeypatch.setattr(security, "PROVIDER_LIMIT", 30)

    calls = []
    def fake_otx(indicator, key):
        calls.append((indicator.value, key))
        return 2 if indicator.kind == "domain" else 0

    monkeypatch.setattr(main.app.state, "otx_key", "fake")
    monkeypatch.setattr(main.intelligence, "otx_pulses", fake_otx)

    def lookup(kind, value, source="otx"):
        return client.post("/api/intelligence/lookup", json={"kind": kind, "value": value, "source": source})

    assert client.get("/api/intelligence").json()["otx_available"]
    for kind, value in [("ip", "198.51.100.24"), ("domain", "identity-01.test"), ("hash", "a" * 64)]:
        result = lookup(kind, value).json()
        assert result["status"] == "demo" and result["source"] == "ThreatLens simulation dataset"
    assert lookup("domain", "host.internal").json()["status"] == "unavailable"
    assert lookup("ip", "10.1.2.3").json()["status"] == "unavailable"
    assert lookup("domain", "https://example.net").status_code == 422
    assert calls == []
    cached = lookup("domain", "PUBLIC.THREATLENS.DE.").json()
    assert cached["pulse_count"] == 2 and cached["source"] == "AlienVault OTX"
    assert cached["fetched_at"] and cached["expires_at"]
    assert lookup("domain", "public.threatlens.de", "local").json() == cached
    assert lookup("hash", "b" * 64).json()["status"] == "unavailable"
    assert len(calls) == 1

    with main.connect() as connection:
        connection.execute("UPDATE intelligence_cache SET expires_at = now() - interval '1 hour'")
        connection.execute("UPDATE intelligence_quota SET next_request_at = now() - interval '1 second'")
    negative = lookup("hash", "b" * 64).json()
    assert negative["status"] == "no_match" and negative["pulse_count"] == 0

    def limited(indicator, key):
        raise HTTPError("https://otx.alienvault.com", 429, "slow down", {"Retry-After": "120"}, None)

    monkeypatch.setattr(main.intelligence, "otx_pulses", limited)
    with main.connect() as connection:
        connection.execute("UPDATE intelligence_quota SET next_request_at = now() - interval '1 second'")
    stale = lookup("domain", "public.threatlens.de").json()
    assert stale["pulse_count"] == 2 and stale["cache_state"] == "stale"
    with main.connect() as connection:
        quota = connection.execute("SELECT next_request_at - now() AS remaining FROM intelligence_quota").fetchone()
        assert quota["remaining"] > timedelta(seconds=110)


def test_reports_resolution_definition_and_csv_export(client):
    import csv
    import io

    empty = client.get("/api/reports/metrics?days=1")
    assert empty.status_code == 200, empty.text
    assert empty.json()["resolution_rate"] is None
    assert empty.json()["rules"] == []
    assert client.get("/api/reports/metrics?days=91").status_code == 422
    assert client.post("/api/simulations/related-activity").status_code == 200
    alert, = client.get("/api/detections?rule=network_denials").json()
    path = f"/api/detections/{alert['id']}"
    for revision, status in enumerate(["resolved", "open", "resolved", "open"]):
        assert client.patch(path, json={"status": status, "assignee": None, "revision": revision}).status_code == 200

    result = client.get("/api/reports/metrics?days=7")
    assert result.status_code == 200, result.text
    data = result.json()
    assert data["detections"] > 0
    assert data["resolved"] == 0 and data["resolution_rate"] == 0
    assert data["resolved_transitions"] == 2
    assert data["resolution_samples"] == 1
    assert data["mean_resolution_minutes"] >= 0
    network = next(rule for rule in data["rules"] if rule["rule"] == "network_denials")
    assert network["detections"] == network["active"] == 1
    assert network["detection_samples"] == 1
    assert network["mean_detection_minutes"] >= 0
    metric_csv = client.get("/api/reports/metrics.csv?days=7")
    assert "attachment" in metric_csv.headers["content-disposition"]
    assert metric_csv.headers["content-type"].startswith("text/csv")
    row = next(csv.DictReader(io.StringIO(metric_csv.text)))
    assert row["rule"] == "all" and int(row["detections"]) == data["detections"]

    payload = {"alert_id": alert["id"], "title": '=HYPERLINK("example")'}
    incident = client.post("/api/incidents", json=payload).json()
    endpoint = "/api/incidents/" + incident["id"]
    action = client.post(endpoint + "/entries", json={"kind": "remediation", "body": "Review policy"}).json()
    assert client.patch(endpoint + "/remediation/" + action["id"]).status_code == 200
    report = client.get("/api/reports/incidents.csv")
    row = next(csv.DictReader(io.StringIO(report.text)))
    assert row["title"] == "'" + payload["title"]
    assert row["linked_alerts"] == row["completed_actions"] == "1"


def test_sign_in_csrf_session_rotation_and_logout(db_client):
    assert db_client.get("/health").status_code == 200
    for path in ("/api/overview", "/api/reports/metrics.csv", "/api/auth/session"):
        assert db_client.get(path).status_code == 401
    add_account("demo-admin", "admin")
    login = {"username": "demo-admin", "password": PASSWORD}
    assert db_client.post("/api/auth/login", json=login).status_code == 403
    assert db_client.post("/api/auth/login", json=login, headers={"Origin": "https://other.test"}).status_code == 403
    fail = db_client.post("/api/auth/login", json={**login, "password": "wrong"}, headers={"Origin": ORIGIN})
    assert fail.status_code == 401 and PASSWORD not in fail.text
    first = sign_in(db_client, "demo-admin")
    cookie_name = main.app.state.origin_policy.cookie
    old_cookie = db_client.cookies[cookie_name]
    old_csrf = first.json()["csrf_token"]
    assert "HttpOnly" in first.headers["set-cookie"] and "SameSite=strict" in first.headers["set-cookie"]
    assert "Domain=" not in first.headers["set-cookie"]
    assert first.headers["cache-control"] == "no-store"
    with main.connect() as connection:
        row = connection.execute("SELECT token_hash FROM user_sessions").fetchone()
        assert row["token_hash"] == security.token_hash(old_cookie) and row["token_hash"] != old_cookie

    first_path = "/api/simulations/normal"
    assert db_client.post(first_path, headers={"X-CSRF-Token": ""}).status_code == 403
    assert db_client.post(first_path, headers={"Origin": "https://other.test"}).status_code == 403
    assert db_client.post(first_path).status_code == 200
    second = sign_in(db_client, "demo-admin")
    assert db_client.cookies[cookie_name] != old_cookie
    assert second.json()["csrf_token"] != old_csrf
    assert db_client.post(first_path, headers={"X-CSRF-Token": old_csrf}).status_code == 403
    assert db_client.get("/api/auth/session", headers={"Cookie": f"{cookie_name}={old_cookie}"}).status_code == 401
    assert db_client.post("/api/auth/logout").status_code == 204
    assert db_client.get("/api/auth/session").status_code == 401


def test_roles_and_security_audit(db_client):
    for username, role in (("viewer", "viewer"), ("analyst", "analyst"), ("admin", "admin")):
        add_account(username, role)
    sign_in(db_client, "viewer")
    for path in ("/api/events", "/api/incidents", "/api/reports/metrics.csv"):
        assert db_client.get(path).status_code == 200
    assert db_client.post("/api/simulations/normal").status_code == 403
    assert db_client.post("/api/intelligence/lookup", json={"kind": "ip", "value": "198.51.100.24"}).status_code == 403
    assert db_client.get("/api/auth/audit").status_code == 403
    assert db_client.post("/api/auth/logout").status_code == 204

    sign_in(db_client, "analyst")
    assert db_client.post("/api/simulations/related-activity").status_code == 200
    assert db_client.get("/api/auth/audit").status_code == 403
    alert, = db_client.get("/api/detections?rule=network_denials").json()
    path = f"/api/detections/{alert['id']}/notes"
    body = "synthetic private note kept out of access audit"
    assert db_client.post(path, json={"note": body}).json()["actor"] == "analyst"

    sign_in(db_client, "admin")
    records = db_client.get("/api/auth/audit?limit=100")
    assert records.status_code == 200
    entries = records.json()
    assert any(entry["actor"] == "analyst" and entry["status"] == 201 and entry["target"].endswith("/notes")
               for entry in entries)
    assert any(entry["actor"] == "viewer" and entry["status"] == 403 for entry in entries)
    assert any(entry["actor"] == "admin" and entry["target"] == "/api/auth/login" for entry in entries)
    assert body not in records.text and PASSWORD not in records.text


def test_idle_absolute_expiry_and_account_disabling(db_client):
    add_account("operator", "analyst")
    for clause in ("last_seen_at = now() - interval '31 minutes'", "expires_at = now() - interval '1 second'"):
        sign_in(db_client, "operator")
        with main.connect() as connection:
            connection.execute("UPDATE user_sessions SET " + clause)
        assert db_client.get("/api/overview").status_code == 401
    sign_in(db_client, "operator")
    with main.connect() as connection:
        security.disable(connection, "operator")
    assert db_client.get("/api/overview").status_code == 401
    assert db_client.post("/api/auth/login", json={"username": "operator", "password": PASSWORD}).status_code == 401


def test_rate_limits_persist_and_reset(db_client, monkeypatch):
    monkeypatch.setattr(security, "LOGIN_LIMIT", 2)
    credentials = {"username": "missing", "password": "bad-password"}
    for _ in range(2):
        assert db_client.post("/api/auth/login", json=credentials, headers={"Origin": ORIGIN}).status_code == 401
    limited = db_client.post("/api/auth/login", json=credentials, headers={"Origin": ORIGIN})
    assert limited.status_code == 429 and limited.headers["retry-after"] == "60"
    with main.connect() as connection:
        connection.execute("UPDATE security_rate_limits SET started_at = now() - interval '1 minute'")
    add_account("rate-viewer", "viewer")
    sign_in(db_client, "rate-viewer")
    monkeypatch.setattr(security, "READ_LIMIT", 1)
    assert db_client.get("/api/overview").status_code == 200
    assert db_client.get("/api/overview").status_code == 429


def test_write_and_provider_rate_limits_apply_per_user(db_client, monkeypatch):
    add_account("first-operator", "analyst")
    add_account("second-operator", "analyst")
    monkeypatch.setattr(security, "WRITE_LIMIT", 1)
    monkeypatch.setattr(security, "PROVIDER_LIMIT", 1)
    indicator = {"kind": "ip", "value": "198.51.100.24"}
    sign_in(db_client, "first-operator")
    assert db_client.post("/api/simulations/normal").status_code == 200
    assert db_client.post("/api/simulations/normal").status_code == 429
    assert db_client.post("/api/intelligence/lookup", json=indicator).status_code == 200
    assert db_client.post("/api/intelligence/lookup", json=indicator).status_code == 429
    sign_in(db_client, "second-operator")
    assert db_client.post("/api/simulations/normal").status_code == 200
    assert db_client.post("/api/intelligence/lookup", json=indicator).status_code == 200


def test_offline_portfolio_walkthrough(client, monkeypatch):
    def unexpected_provider(*args):
        pytest.fail("The offline walkthrough must not contact external providers.")

    monkeypatch.setattr(main.app.state, "analyst_provider", None)
    monkeypatch.setattr(main.app.state, "otx_key", "")
    monkeypatch.setattr(main.analyst, "provider_selection", unexpected_provider)
    monkeypatch.setattr(main.intelligence, "otx_pulses", unexpected_provider)
    now = datetime.now(UTC)
    monkeypatch.setattr(main, "datetime", type("Clock", (), {"now": staticmethod(lambda _: now)}))

    assert client.post("/api/simulations/normal").json()["inserted"] == 12
    assert client.post("/api/simulations/related-activity").json()["inserted"] == 9
    assert client.post("/api/simulations/related-activity").json()["inserted"] == 0
    overview = client.get("/api/overview").json()
    assert overview["total_events"] == 21
    assert sum(bucket["count"] for bucket in overview["timeline"]) == 21
    assert sum(bucket["auth_successes"] for bucket in overview["timeline"]) == 13
    assert sum(bucket["auth_failures"] for bucket in overview["timeline"]) == 6
    assert overview["recent_incidents"] == []

    alert, = client.get("/api/detections?rule=success_after_failures").json()
    alert_path = f"/api/detections/{alert['id']}"
    edit = {"status": "investigating", "assignee": "Demo analyst", "revision": alert["revision"]}
    assert client.patch(alert_path, json=edit).json()["status"] == "investigating"
    analysis = client.post(alert_path + "/analyst", json={"focus": "investigation"}).json()
    assert analysis["mode"] == "offline"
    assert {item["event_id"] for item in analysis["observations"]} <= set(alert["evidence_ids"])

    incident = client.post("/api/incidents", json={"alert_id": alert["id"], "title": "Offline case review"}).json()
    incident_path = f"/api/incidents/{incident['id']}"
    assert [row["id"] for row in client.get("/api/overview").json()["recent_incidents"]] == [incident["id"]]
    with main.connect() as connection:
        connection.execute("UPDATE incidents SET created_at = now() - interval '25 hours' WHERE id = %s",
                           (incident["id"],))
    assert client.get("/api/overview?hours=24").json()["recent_incidents"] == []
    assert len(client.get("/api/overview?hours=72").json()["recent_incidents"]) == 1
    privilege, = client.get("/api/detections?rule=privilege_change").json()
    assert client.post(incident_path + "/alerts", json={"alert_id": privilege["id"]}).status_code == 204
    finding = "Authorization remains unverified."
    assert client.post(incident_path + "/entries", json={"kind": "finding", "body": finding}).status_code == 201
    task = client.post(incident_path + "/entries", json={
        "kind": "remediation", "body": "Verify the login with the account owner.",
    }).json()
    assert client.patch(incident_path + f"/remediation/{task['id']}").json()["completed_at"]
    incident_report = client.get(incident_path + "/report").text
    assert finding in incident_report and "remediation_completed" in incident_report
    assert client.post("/api/intelligence/lookup", json={"kind": "ip", "value": "198.51.100.24"}).json()["status"] == "demo"
    assert "success_after_failures" in client.get("/api/reports/metrics.csv").text
    assert "Offline case review" in client.get("/api/reports/incidents.csv").text
