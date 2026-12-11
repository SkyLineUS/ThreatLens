from datetime import UTC, datetime, timedelta
from ipaddress import ip_address, ip_network

import pytest

from app.simulation import Scenario, generate_events

NOW = datetime(2026, 1, 1, 12, 10, tzinfo=UTC)
DEMO_NETWORKS = [ip_network("192.0.2.0/24"), ip_network("198.51.100.0/24")]


@pytest.mark.parametrize("scenario,count", [
    (Scenario.NORMAL, 12),
    (Scenario.FAILED_LOGINS, 8),
    (Scenario.ACCOUNT_ACCESS, 6),
    (Scenario.PRIVILEGE_CHANGE, 2),
    (Scenario.RELATED_ACTIVITY, 9),
])
def test_events_are_deterministic_and_synthetic(scenario, count):
    events = generate_events(scenario, NOW)
    assert len({event.id for event in events}) == count
    assert events == generate_events(scenario, NOW + timedelta(minutes=10))
    assert events[0].id != generate_events(scenario, NOW + timedelta(hours=1))[0].id
    assert all(event.host.endswith(".test") and event.account.startswith("demo-") for event in events)
    assert all(any(ip_address(event.source_ip) in net for net in DEMO_NETWORKS) for event in events)
    assert all(event.occurred_at < NOW for event in events)
    assert all(event.scenario == scenario for event in events)


def test_related_activity_preserves_evidence_order():
    events = generate_events(Scenario.RELATED_ACTIVITY, NOW)
    assert [event.outcome for event in events[:7]] == ["failure"] * 6 + ["success"]
    assert [event.category for event in events[-2:]] == ["privilege_change", "network_policy"]
    assert len({(event.host, event.account, event.source_ip) for event in events}) == 1
    assert [event.occurred_at for event in events] == sorted(event.occurred_at for event in events)
