"""Deterministic rules over recorded observations. This module performs no I/O."""

import json
from collections import OrderedDict, defaultdict, deque
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Annotated, Literal
from uuid import NAMESPACE_URL, UUID, uuid5

from pydantic import BaseModel, ConfigDict, Field, model_validator


class Severity(StrEnum):
    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class RuleId(StrEnum):
    AUTH_FAILURES = "auth_failures"
    BRUTE_FORCE = "brute_force"
    SUCCESS_AFTER_FAILURES = "success_after_failures"
    OFF_HOURS_LOGIN = "off_hours_login"
    PRIVILEGE_CHANGE = "privilege_change"
    NETWORK_DENIALS = "network_denials"


class RuleConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    enabled: bool = True
    severity: Literal["informational", "low", "medium", "high", "critical"]


class WindowRule(RuleConfig):
    threshold: Annotated[int, Field(ge=2, le=100)]
    window_minutes: Annotated[int, Field(ge=1, le=1440)]


class NetworkRule(RuleConfig):
    threshold: Annotated[int, Field(ge=1, le=100)] = 1
    window_minutes: Annotated[int, Field(ge=1, le=1440)] = 10


class OffHoursRule(RuleConfig):
    start_hour_utc: Annotated[int, Field(ge=0, le=23)] = 6
    end_hour_utc: Annotated[int, Field(ge=0, le=24)] = 22

    @model_validator(mode="after")
    def validate_hours(self):
        if self.start_hour_utc == self.end_hour_utc:
            raise ValueError("business hours must have different start and end hours")
        return self


class PrivilegeRule(RuleConfig):
    expected_accounts: list[Annotated[str, Field(min_length=1, max_length=256)]] = Field(
        default_factory=list, max_length=100,
    )


class DetectionConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    auth_failures: WindowRule = WindowRule(severity="medium", threshold=5, window_minutes=10)
    brute_force: WindowRule = WindowRule(severity="high", threshold=4, window_minutes=10)
    success_after_failures: WindowRule = WindowRule(severity="high", threshold=4, window_minutes=15)
    off_hours_login: OffHoursRule = OffHoursRule(severity="low")
    privilege_change: PrivilegeRule = PrivilegeRule(severity="high")
    network_denials: NetworkRule = NetworkRule(severity="medium")

    @property
    def lookaround(self):
        return timedelta(minutes=max(
            self.auth_failures.window_minutes, self.brute_force.window_minutes,
            self.success_after_failures.window_minutes, self.network_denials.window_minutes,
        ))


def load_config(raw: str) -> DetectionConfig:
    overrides = json.loads(raw)
    if not isinstance(overrides, dict):
        raise ValueError("THREATLENS_DETECTION_CONFIG must be a JSON object")
    defaults = DetectionConfig().model_dump()
    for rule, values in overrides.items():
        if rule in defaults and isinstance(values, dict):
            defaults[rule].update(values)
        else:
            defaults[rule] = values
    return DetectionConfig.model_validate(defaults)


@dataclass(frozen=True)
class Observation:
    id: UUID
    occurred_at: datetime
    host: str
    account: str | None
    source_ip: str | None
    category: str
    outcome: str
    scenario: str | None = None


@dataclass(frozen=True)
class Match:
    id: UUID
    rule: RuleId
    severity: Severity
    anchor: Observation
    evidence_ids: tuple[UUID, ...]
    explanation: str
    false_positive: str


FALSE_POSITIVES = {
    RuleId.AUTH_FAILURES: "Check for stale saved credentials, service retries or user typing errors.",
    RuleId.BRUTE_FORCE: "A shared gateway or misconfigured identity integration can aggregate unrelated failures.",
    RuleId.SUCCESS_AFTER_FAILURES: "A user may have corrected a password or retried after an outage.",
    RuleId.OFF_HOURS_LOGIN: "Check shift schedules, travel and scheduled service activity.",
    RuleId.PRIVILEGE_CHANGE: "Check approved administration, access provisioning and maintenance records.",
    RuleId.NETWORK_DENIALS: "Check expected traffic blocked by policy changes or service misconfiguration.",
}


def match(rule: RuleId, config: RuleConfig, anchor: Observation, evidence, explanation: str):
    return Match(
        uuid5(NAMESPACE_URL, f"threatlens:detection:{rule}:{anchor.id}"),
        rule, Severity(config.severity), anchor, tuple(event.id for event in evidence),
        explanation, FALSE_POSITIVES[rule],
    )


def recent(history, key, event, rule, *, strict_past=False):
    window = history[key]
    duration = timedelta(minutes=rule.window_minutes)
    while window and event.occurred_at - window[0].occurred_at > duration:
        window.popleft()
    if strict_past:
        return [item for item in window if item.occurred_at < event.occurred_at]
    window.append(event)
    return window


def detect(events: list[Observation], config: DetectionConfig):
    failures = defaultdict(deque)
    before_success = defaultdict(deque)
    spray = defaultdict(OrderedDict)
    network = defaultdict(deque)
    expected_accounts = set(config.privilege_change.expected_accounts)

    for event in sorted(events, key=lambda item: (item.occurred_at, item.id)):
        scope = (event.host, event.scenario)
        account_key = (*scope, event.account)
        source_key = (*scope, event.source_ip)
        auth = event.category == "authentication"
        failed = auth and event.outcome == "failure"
        succeeded = auth and event.outcome == "success"

        rule = config.auth_failures
        if rule.enabled and failed and event.account:
            attempts = recent(failures, account_key, event, rule)
            if len(attempts) >= rule.threshold:
                evidence = list(attempts)[-rule.threshold:]
                yield match(RuleId.AUTH_FAILURES, rule, event, evidence,
                            f"At least {rule.threshold} failures for one account and host in {rule.window_minutes} minutes.")

        rule = config.brute_force
        if rule.enabled and failed and event.account and event.source_ip:
            latest = spray[source_key]
            latest[event.account] = event
            latest.move_to_end(event.account)
            duration = timedelta(minutes=rule.window_minutes)
            while event.occurred_at - next(iter(latest.values())).occurred_at > duration:
                latest.popitem(last=False)
            if len(latest) > rule.threshold:
                latest.popitem(last=False)
            if len(latest) == rule.threshold:
                yield match(RuleId.BRUTE_FORCE, rule, event, latest.values(),
                            f"One source failed authentication for at least {rule.threshold} distinct accounts "
                            f"on this host in {rule.window_minutes} minutes.")

        rule = config.success_after_failures
        if rule.enabled and event.account and event.source_ip:
            key = (*account_key, event.source_ip)
            if failed:
                recent(before_success, key, event, rule)
            if succeeded:
                attempts = recent(before_success, key, event, rule, strict_past=True)
                if len(attempts) >= rule.threshold:
                    evidence = [*attempts[-rule.threshold:], event]
                    yield match(RuleId.SUCCESS_AFTER_FAILURES, rule, event, evidence,
                                f"A successful authentication followed at least {rule.threshold} failures "
                                f"for the same account, host and source within {rule.window_minutes} minutes.")

        rule = config.off_hours_login
        if rule.enabled and succeeded:
            start, end = rule.start_hour_utc, rule.end_hour_utc
            hour = event.occurred_at.astimezone(UTC).hour
            within_hours = start <= hour < end if start < end else hour >= start or hour < end
            if not within_hours:
                yield match(RuleId.OFF_HOURS_LOGIN, rule, event, [event],
                            f"Successful authentication outside configured UTC hours ({start:02d}:00 to {end:02d}:00).")

        rule = config.privilege_change
        if (rule.enabled and event.category == "privilege_change" and event.outcome in {"observed", "success"}
                and event.account not in expected_accounts):
            yield match(RuleId.PRIVILEGE_CHANGE, rule, event, [event],
                        "A privilege change was recorded outside the configured expected-account list.")

        rule = config.network_denials
        denied = (event.category == "network_deny" and event.outcome in {"failure", "observed"}) or (
            event.category == "network_policy" and event.outcome == "failure"
        )
        if rule.enabled and denied:
            if not event.source_ip and rule.threshold > 1:
                continue
            attempts = recent(network, source_key, event, rule)
            if len(attempts) >= rule.threshold:
                evidence = list(attempts)[-rule.threshold:]
                yield match(RuleId.NETWORK_DENIALS, rule, event, evidence,
                            f"At least {rule.threshold} network policy denial observations within {rule.window_minutes} minutes.")
