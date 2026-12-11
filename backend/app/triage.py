from datetime import datetime
from enum import StrEnum
from typing import Annotated, Literal
from uuid import UUID

from fastapi import HTTPException
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

from .detection import RuleId, Severity


class AlertStatus(StrEnum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class AlertSummary(BaseModel):
    id: UUID
    rule: RuleId
    severity: Severity
    status: AlertStatus
    assignee: str | None
    occurred_at: datetime


class AuditEntry(BaseModel):
    id: int
    recorded_at: datetime
    actor: str
    action: Literal["created", "triage_updated", "note_added"]
    details: dict


class TriageUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: AlertStatus
    assignee: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120)] | None
    revision: Annotated[int, Field(strict=True, ge=0)]

    @field_validator("assignee")
    @classmethod
    def printable_assignee(cls, value):
        if value is not None and not value.isprintable():
            raise ValueError("Assignee must contain printable characters.")
        return value


class NoteInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    note: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=4000)]

    @field_validator("note")
    @classmethod
    def printable_note(cls, value):
        if any(not character.isprintable() and character not in "\n\r\t" for character in value):
            raise ValueError("Note contains invalid characters.")
        return value


def append_audit(connection, alert_id, action, details, actor):
    return connection.execute(
        """
        INSERT INTO alert_audit (alert_id, actor, action, details)
        VALUES (%s, %s, %s, %s)
        RETURNING id, recorded_at, actor, action, details
        """, (alert_id, actor, action, Jsonb(details)),
    ).fetchone()


def update_triage(connection, alert_id, update, actor):
    current = connection.execute(
        "SELECT status, assignee, revision FROM detection_alerts WHERE id = %s FOR UPDATE",
        (alert_id,),
    ).fetchone()
    if current is None:
        raise HTTPException(404, "Alert not found.")
    if current["revision"] != update.revision:
        raise HTTPException(409, "This alert changed. Reload its current status and assignment.")
    before = {field: current[field] for field in ("status", "assignee")}
    after = {"status": update.status, "assignee": update.assignee}
    if before != after:
        connection.execute(
            """
            UPDATE detection_alerts SET status = %s, assignee = %s, revision = revision + 1
            WHERE id = %s
            """, (update.status, update.assignee, alert_id),
        )
        append_audit(connection, alert_id, "triage_updated", {"before": before, "after": after}, actor)
