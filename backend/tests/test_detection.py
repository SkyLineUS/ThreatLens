from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest

from app.detection import Observation, RuleId, detect, load_config

NOW = datetime(2026, 12, 10, 12, tzinfo=UTC)


def observation(number, minute, account="demo", source="192.0.2.8", category="authentication",
                outcome="failure", host="demo.test", scenario=None):
    return Observation(UUID(int=number), NOW + timedelta(minutes=minute), host, account,
                       source, category, outcome, scenario)


def matches(events, config="{}"):
    return list(detect(events, load_config(config)))


def test_repeated_auth_inclusive_window_and_evidence_order():
    events = [observation(3, 0), observation(2, -5), observation(1, -10)]
    config = '{"auth_failures":{"threshold":3,"severity":"critical"}}'
    alert, = matches(events, config)
    assert (alert.rule, alert.severity) == (RuleId.AUTH_FAILURES, "critical")
    assert alert.evidence_ids == tuple(event.id for event in reversed(events))
    assert alert.id == matches(list(reversed(events)), config)[0].id
    assert matches([*events[:2], observation(1, -11)], config) == []


def test_brute_force_requires_multiple_accounts_at_same_source_and_host():
    events = [observation(1, -4, "a"), observation(2, -3, "b"), observation(3, -2, "c"),
              observation(4, -1, "a"), observation(5, 0, "d")]
    alert, = matches(events)
    assert alert.rule == RuleId.BRUTE_FORCE
    assert alert.evidence_ids == tuple(event.id for event in events[1:])
    assert matches([*events[:-1], observation(5, 0, "d", source="192.0.2.9")]) == []
    assert matches([*events[:-1], observation(5, 0, "d", host="other.test")]) == []


def test_success_requires_earlier_failures_and_matching_source():
    prior = [observation(i, i - 5) for i in range(1, 5)]
    success = observation(11, 0, outcome="success")
    alert, = matches([success, *prior])
    assert alert.rule == RuleId.SUCCESS_AFTER_FAILURES
    assert alert.evidence_ids == tuple(item.id for item in [*prior, success])
    assert matches([*prior[:3], observation(10, 0), success]) == []
    assert matches([*prior, observation(11, 0, source=None, outcome="success")]) == []
    assert matches([*prior, observation(11, 0, scenario="simulation", outcome="success")]) == []


def test_off_hours_supports_overnight_allow_window():
    config = '{"off_hours_login":{"start_hour_utc":22,"end_hour_utc":6}}'
    at_open = observation(1, 600, outcome="success")
    before_close = observation(2, -361, outcome="success")
    at_close = observation(3, -360, outcome="success")
    assert [a.anchor.id for a in matches([at_open, at_close, before_close], config)] == [at_close.id]


def test_privilege_and_network_false_positive_conditions():
    events = [
        observation(1, 0, account="approved", category="privilege_change", outcome="observed"),
        observation(2, 1, category="privilege_change", outcome="failure"),
        observation(3, 2, category="privilege_change", outcome="observed"),
        observation(4, 3, category="privilege_assignment", outcome="observed"),
        observation(5, 4, category="network_policy", outcome="observed"),
        observation(6, 5, category="network_deny", outcome="observed"),
        observation(7, 6, category="network_policy", outcome="failure"),
    ]
    alerts = matches(events, '{"privilege_change":{"expected_accounts":["approved"]},"network_denials":{"threshold":2}}')
    assert [a.rule for a in alerts] == [RuleId.PRIVILEGE_CHANGE, RuleId.NETWORK_DENIALS]
    assert [a.anchor.id for a in alerts] == [events[2].id, events[6].id]
    assert all(alert.false_positive for alert in alerts)
    assert alerts[1].evidence_ids == (events[5].id, events[6].id)
    assert matches([events[2]], '{"privilege_change":{"enabled":false}}') == []


@pytest.mark.parametrize("config", [
    '{"auth_failures":{"threshold":"4"}}',
    '{"network_denials":{"threshold":0}}',
    '{"off_hours_login":{"start_hour_utc":22}}',
    '{"unknown":{"enabled":true}}',
    '{"brute_force":{"severity":"urgent"}}',
    '[]',
])
def test_invalid_config(config):
    with pytest.raises(ValueError):
        load_config(config)
