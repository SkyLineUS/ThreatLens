import csv
import io
from datetime import datetime
from uuid import UUID

from pydantic import BaseModel

from .detection import RuleId


class RuleMetrics(BaseModel):
    rule: RuleId
    detections: int
    active: int
    resolved: int
    false_positive: int
    detection_samples: int
    mean_detection_minutes: float | None
    resolution_samples: int
    mean_resolution_minutes: float | None


class Metrics(BaseModel):
    start: datetime
    end: datetime
    detections: int
    active: int
    resolved: int
    false_positive: int
    resolution_rate: float | None
    detection_samples: int
    mean_detection_minutes: float | None
    resolution_samples: int
    mean_resolution_minutes: float | None
    resolved_transitions: int
    rules: list[RuleMetrics]


class IncidentReportRow(BaseModel):
    id: UUID
    title: str
    created_at: datetime
    linked_alerts: int
    findings: int
    remediation_actions: int
    completed_actions: int


def metrics(connection, days: int) -> Metrics:
    connection.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
    dates = connection.execute(
        "SELECT now() AS end, now() - make_interval(days => %s) AS start", (days,),
    ).fetchone()
    rows = connection.execute(
        """
        WITH cohort AS (
            SELECT a.id, a.rule, a.status, s.ingested_at
            FROM detection_alerts a JOIN security_events s ON a.anchor_event_id = s.id
            WHERE a.occurred_at BETWEEN %(start)s AND %(end)s
        ), timings AS (
            SELECT c.*, h.detected_at - c.ingested_at AS detection_time,
                   h.resolved_at - h.detected_at AS resolution_time
            FROM cohort c LEFT JOIN LATERAL (
                SELECT min(recorded_at) FILTER (WHERE action = 'created') AS detected_at,
                       min(recorded_at) FILTER (WHERE action = 'triage_updated'
                         AND details #>> '{after,status}' = 'resolved'
                         AND details #>> '{before,status}' <> 'resolved') AS resolved_at
                FROM alert_audit WHERE alert_id = c.id AND recorded_at <= %(end)s
            ) h ON true
        )
        SELECT rule, count(*) AS detections,
               count(*) FILTER (WHERE status IN ('open','investigating')) AS active,
               count(*) FILTER (WHERE status = 'resolved') AS resolved,
               count(*) FILTER (WHERE status = 'false_positive') AS false_positive,
               count(*) FILTER (WHERE detection_time >= interval '0') AS detection_samples,
               round(avg(extract(epoch FROM detection_time) / 60)
                   FILTER (WHERE detection_time >= interval '0'), 4) AS mean_detection_minutes,
               count(*) FILTER (WHERE resolution_time >= interval '0') AS resolution_samples,
               round(avg(extract(epoch FROM resolution_time) / 60)
                   FILTER (WHERE resolution_time >= interval '0'), 4) AS mean_resolution_minutes
        FROM timings GROUP BY GROUPING SETS ((), (rule))
        ORDER BY rule NULLS FIRST
        """, dates,
    ).fetchall()
    transitions = connection.execute(
        """
        SELECT count(*) AS total FROM alert_audit
        WHERE recorded_at BETWEEN %(start)s AND %(end)s AND action = 'triage_updated'
          AND details #>> '{after,status}' = 'resolved'
          AND details #>> '{before,status}' <> 'resolved'
        """, dates,
    ).fetchone()["total"]
    total, *rules = rows
    total.pop("rule")
    return Metrics(
        **dates, **total, resolved_transitions=transitions, rules=rules,
        resolution_rate=round(total["resolved"] / total["detections"] * 100, 2) if total["detections"] else None,
    )


def incident_rows(connection, days: int):
    return [
        IncidentReportRow(**row) for row in connection.execute(
            """
            SELECT i.id, i.title, i.created_at,
                   (SELECT count(*) FROM incident_alerts WHERE incident_id = i.id) AS linked_alerts,
                   entries.findings, entries.remediation_actions, entries.completed_actions
            FROM incidents i CROSS JOIN LATERAL (
                SELECT count(*) FILTER (WHERE kind = 'finding') AS findings,
                       count(*) FILTER (WHERE kind = 'remediation') AS remediation_actions,
                       count(*) FILTER (WHERE completed_at IS NOT NULL) AS completed_actions
                FROM incident_entries WHERE incident_id = i.id
            ) entries
            WHERE i.created_at BETWEEN now() - make_interval(days => %s) AND now()
            ORDER BY i.created_at DESC, i.id DESC
            """, (days,),
        )
    ]


def csv_document(headers, rows) -> str:
    def safe(value):
        if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
            return "'" + value
        return value

    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(headers)
    writer.writerows([safe(value) for value in row] for row in rows)
    return output.getvalue()


def metrics_csv(data: Metrics) -> str:
    totals = data.model_dump(mode="json", exclude={"rules", "start", "end"})
    columns = tuple(field for field in RuleMetrics.model_fields if field != "rule")
    return csv_document(
        ("start", "end", "rule", *columns, "resolution_rate_percent", "resolved_transitions"),
        [
            (data.start.isoformat(), data.end.isoformat(), "all", *(totals[key] for key in columns),
             data.resolution_rate, data.resolved_transitions),
            *((data.start.isoformat(), data.end.isoformat(), row.rule,
               *(getattr(row, field) for field in columns), None, None) for row in data.rules),
        ],
    )
