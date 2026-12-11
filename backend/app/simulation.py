from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from uuid import UUID, NAMESPACE_URL, uuid5


class Scenario(StrEnum):
    NORMAL = "normal"
    FAILED_LOGINS = "failed-logins"
    ACCOUNT_ACCESS = "account-access"
    PRIVILEGE_CHANGE = "privilege-change"
    RELATED_ACTIVITY = "related-activity"


@dataclass(frozen=True)
class Event:
    id: UUID
    occurred_at: datetime
    host: str
    account: str
    source_ip: str
    category: str
    outcome: str
    scenario: Scenario


# Each tuple describes a synthetic observation, with no network actions.
PATTERNS = {
    Scenario.NORMAL: [("authentication", "success")] * 12,
    Scenario.FAILED_LOGINS: [("authentication", "failure")] * 8,
    Scenario.ACCOUNT_ACCESS: [("authentication", "failure")] * 5
    + [("authentication", "success")],
    Scenario.PRIVILEGE_CHANGE: [
        ("authentication", "success"),
        ("privilege_change", "observed"),
    ],
    Scenario.RELATED_ACTIVITY: [("authentication", "failure")] * 6
    + [
        ("authentication", "success"),
        ("privilege_change", "observed"),
        ("network_policy", "failure"),
    ],
}


def generate_events(scenario: Scenario, now: datetime) -> list[Event]:
    hour = now.astimezone(UTC).replace(minute=0, second=0, microsecond=0)
    baseline = scenario == Scenario.NORMAL
    pattern = PATTERNS[scenario]
    return [
        Event(
            id=uuid5(NAMESPACE_URL, f"threatlens:{scenario}:{hour.isoformat()}:{index}"),
            occurred_at=hour - timedelta(minutes=(len(pattern) - index) * (75 if baseline else 1)),
            host=f"workstation-{index % 4 + 1:02}.test" if baseline else "identity-01.test",
            account=f"demo-user-{index % 4 + 1}" if baseline else "demo-operator",
            source_ip=f"192.0.2.{index % 4 + 11}" if baseline else "198.51.100.24",
            category=category,
            outcome=outcome,
            scenario=scenario,
        )
        for index, (category, outcome) in enumerate(pattern)
    ]
