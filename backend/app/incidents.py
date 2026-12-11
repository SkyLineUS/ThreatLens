from datetime import UTC, datetime
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, StringConstraints, field_validator

from .triage import AlertSummary


class AlertLink(BaseModel):
    model_config = ConfigDict(extra="forbid")
    alert_id: UUID


class IncidentCreate(AlertLink):
    title: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120)]

    @field_validator("title")
    @classmethod
    def validate_title(cls, value):
        if not value.isprintable():
            raise ValueError("Title must contain printable characters.")
        return value


class IncidentEntryInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["finding", "remediation"]
    body: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=4000)]

    @field_validator("body")
    @classmethod
    def validate_body(cls, value):
        if any(not char.isprintable() and char not in "\n\r\t" for char in value):
            raise ValueError("Entry contains invalid characters.")
        return value


class IncidentSummary(BaseModel):
    id: UUID
    title: str
    created_at: datetime


class LinkedAlert(AlertSummary):
    linked_at: datetime


class IncidentEvidence(BaseModel):
    id: UUID
    occurred_at: datetime
    host: str
    account: str | None
    source_ip: str | None
    category: str
    outcome: str
    relation: Literal["alert_evidence", "correlated"]
    alert_ids: list[UUID]


class IncidentEntry(IncidentEntryInput):
    id: UUID
    recorded_at: datetime
    completed_at: datetime | None


class TimelineItem(BaseModel):
    occurred_at: datetime
    kind: Literal["created", "alert_linked", "event", "finding", "remediation", "remediation_completed"]
    reference_id: UUID
    description: str


class Incident(IncidentSummary):
    alerts: list[LinkedAlert]
    evidence: list[IncidentEvidence]
    entries: list[IncidentEntry]
    timeline: list[TimelineItem]


def require_incident(connection, incident_id):
    incident = connection.execute(
        "SELECT id, title, created_at FROM incidents WHERE id = %s", (incident_id,),
    ).fetchone()
    if incident is None:
        raise HTTPException(404, "Incident not found.")
    return incident


def lock_alert(connection, alert_id):
    if connection.execute(
        "SELECT id FROM detection_alerts WHERE id = %s FOR UPDATE", (alert_id,),
    ).fetchone() is None:
        raise HTTPException(404, "Alert not found.")
    return connection.execute(
        "SELECT incident_id FROM incident_alerts WHERE alert_id = %s", (alert_id,),
    ).fetchone()


def create_incident(connection, data: IncidentCreate):
    existing = lock_alert(connection, data.alert_id)
    if existing:
        return require_incident(connection, existing["incident_id"])
    incident = connection.execute(
        "INSERT INTO incidents (id, title) VALUES (%s, %s) RETURNING id, title, created_at",
        (uuid4(), data.title),
    ).fetchone()
    connection.execute(
        "INSERT INTO incident_alerts (incident_id, alert_id) VALUES (%s, %s)",
        (incident["id"], data.alert_id),
    )
    return incident


def link_alert(connection, incident_id, alert_id):
    require_incident(connection, incident_id)
    existing = lock_alert(connection, alert_id)
    if existing is None:
        connection.execute(
            "INSERT INTO incident_alerts (incident_id, alert_id) VALUES (%s, %s)", (incident_id, alert_id),
        )
    elif existing["incident_id"] != incident_id:
        raise HTTPException(409, "This alert is already linked to another incident.")


def incident_detail(connection, incident_id) -> Incident:
    connection.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
    incident = IncidentSummary(**require_incident(connection, incident_id))
    alerts = [
        LinkedAlert(**row) for row in connection.execute(
            """
            SELECT a.id, a.rule, a.severity, a.status, a.assignee, a.occurred_at, l.linked_at
            FROM incident_alerts l JOIN detection_alerts a ON a.id = l.alert_id
            WHERE l.incident_id = %s ORDER BY a.occurred_at, a.id
            """, (incident_id,),
        )
    ]
    evidence = [
        IncidentEvidence(**row) for row in connection.execute(
            """
            WITH linked AS (
                SELECT alert_id FROM incident_alerts WHERE incident_id = %s
            ), anchors AS (
                SELECT s.* FROM linked l JOIN detection_alerts a ON a.id = l.alert_id
                JOIN security_events s ON s.id = a.anchor_event_id
            ), direct AS (
                SELECT e.event_id, array_agg(e.alert_id ORDER BY e.alert_id) AS alert_ids
                FROM linked l JOIN detection_evidence e ON e.alert_id = l.alert_id GROUP BY e.event_id
            ), correlated AS (
                SELECT DISTINCT n.id, n.occurred_at FROM anchors a
                CROSS JOIN LATERAL (
                    SELECT s.id, s.occurred_at FROM security_events s
                    WHERE s.host = a.host AND s.scenario IS NOT DISTINCT FROM a.scenario
                      AND s.occurred_at BETWEEN a.occurred_at - interval '15 minutes'
                                            AND a.occurred_at + interval '15 minutes'
                      AND (s.account = a.account OR s.source_ip = a.source_ip)
                      AND NOT EXISTS (SELECT 1 FROM direct d WHERE d.event_id = s.id)
                    ORDER BY s.occurred_at DESC, s.id LIMIT 100
                ) n
                ORDER BY n.occurred_at DESC, n.id LIMIT 100
            ), related AS (
                SELECT event_id, alert_ids, 'alert_evidence' AS relation FROM direct
                UNION ALL SELECT id, ARRAY[]::uuid[], 'correlated' FROM correlated
            )
            SELECT s.id, s.occurred_at, s.host, s.account, host(s.source_ip) AS source_ip,
                   s.category, s.outcome, r.relation, r.alert_ids
            FROM related r JOIN security_events s ON s.id = r.event_id
            ORDER BY s.occurred_at, s.id
            """, (incident_id,),
        )
    ]
    entries = [
        IncidentEntry(**row) for row in connection.execute(
            """
            SELECT id, kind, body, recorded_at, completed_at FROM incident_entries
            WHERE incident_id = %s ORDER BY recorded_at, id
            """, (incident_id,),
        )
    ]
    timeline = [TimelineItem(occurred_at=incident.created_at, kind="created", reference_id=incident.id,
                             description="Incident created")]
    timeline.extend(TimelineItem(occurred_at=a.linked_at, kind="alert_linked", reference_id=a.id,
                                 description=a.rule.replace("_", " ")) for a in alerts)
    timeline.extend(TimelineItem(
        occurred_at=e.occurred_at, kind="event", reference_id=e.id,
        description=f"{e.relation.replace('_', ' ')}: {e.category.replace('_', ' ')} ({e.outcome}) on {e.host}",
    ) for e in evidence)
    for entry in entries:
        timeline.append(TimelineItem(occurred_at=entry.recorded_at, kind=entry.kind,
                                     reference_id=entry.id, description=entry.body))
        if entry.completed_at:
            timeline.append(TimelineItem(occurred_at=entry.completed_at, kind="remediation_completed",
                                         reference_id=entry.id, description=entry.body))
    timeline.sort(key=lambda item: (item.occurred_at, item.kind, item.reference_id))
    return Incident(**incident.model_dump(), alerts=alerts, evidence=evidence, entries=entries, timeline=timeline)


def add_entry(connection, incident_id, entry):
    require_incident(connection, incident_id)
    return connection.execute(
        """
        INSERT INTO incident_entries (id, incident_id, kind, body)
        VALUES (%s, %s, %s, %s) RETURNING id, kind, body, recorded_at, completed_at
        """, (uuid4(), incident_id, entry.kind, entry.body),
    ).fetchone()


def complete_remediation(connection, incident_id, entry_id):
    entry = connection.execute(
        """
        UPDATE incident_entries SET completed_at = COALESCE(completed_at, clock_timestamp())
        WHERE id = %s AND incident_id = %s AND kind = 'remediation'
        RETURNING id, kind, body, recorded_at, completed_at
        """, (entry_id, incident_id),
    ).fetchone()
    if entry is None:
        raise HTTPException(404, "Remediation action not found.")
    return entry


def text_report(incident: Incident) -> str:
    def time(stamp):
        return stamp.astimezone(UTC).isoformat()

    lines = [
        "THREATLENS INCIDENT REPORT", "", incident.title, f"Incident ID: {incident.id}",
        f"Created: {time(incident.created_at)}", "", "LINKED ALERTS",
    ]
    lines.extend(f"- {a.rule} | {a.severity} | {a.status} | {a.assignee or 'unassigned'} | {a.id}"
                 for a in incident.alerts)
    lines.extend(("", "EVIDENCE"))
    lines.extend(
        f"- {time(e.occurred_at)} | {e.relation} | {e.category} {e.outcome} | {e.host} | "
        f"{e.account or 'unknown account'} | {e.source_ip or 'unknown source'} | {e.id} | "
        f"linked alerts: {', '.join(map(str, e.alert_ids)) or 'none'}"
        for e in incident.evidence
    )
    for kind, heading in (("finding", "FINDINGS"), ("remediation", "REMEDIATION ACTIONS")):
        lines.extend(("", heading))
        entries = [entry for entry in incident.entries if entry.kind == kind]
        for entry in entries:
            state = ""
            if entry.kind == "remediation":
                state = f" [completed {time(entry.completed_at)}]" if entry.completed_at else " [pending]"
            lines.append(f"- {time(entry.recorded_at)}{state} | {entry.body}")
        if not entries:
            lines.append("None recorded.")
    lines.extend(("", "INVESTIGATION TIMELINE"))
    lines.extend(f"- {time(item.occurred_at)} | {item.kind} | {item.description} | {item.reference_id}"
                 for item in incident.timeline)
    return "\n".join(lines) + "\n"
