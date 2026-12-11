from collections import defaultdict
from datetime import UTC, datetime

from .detection import DetectionConfig, Observation, detect

# Serialize the local demo's write transactions so each detector sees earlier committed evidence.
DETECTION_WRITE_LOCK = 825164620137


def lock_writes(connection):
    connection.execute("SELECT pg_advisory_xact_lock(%s)", (DETECTION_WRITE_LOCK,))


def affected_ranges(events, radius):
    grouped = defaultdict(set)
    for event in events:
        grouped[event.host].add(event.occurred_at)
    for host, timestamps in sorted(grouped.items()):
        ranges = []
        for stamp in sorted(timestamps):
            lower = max(stamp, datetime.min.replace(tzinfo=UTC) + radius) - radius
            upper = min(stamp, datetime.max.replace(tzinfo=UTC) - radius) + radius
            if ranges and lower <= ranges[-1][1]:
                ranges[-1] = (ranges[-1][0], upper)
            else:
                ranges.append((lower, upper))
        yield host, ranges


def evaluate(connection, events, config: DetectionConfig) -> int:
    """Evaluate anchors in the affected time range with one extra window of lookback."""
    found = 0
    radius = config.lookaround
    for host, ranges in affected_ranges(events, radius):
        for lower, upper in ranges:
            context_start = max(lower, datetime.min.replace(tzinfo=UTC) + radius) - radius
            rows = connection.execute(
                """
                SELECT id, occurred_at, host, account, host(source_ip) AS source_ip,
                       category, outcome, scenario
                FROM security_events WHERE host = %s AND occurred_at BETWEEN %s AND %s
                """, (host, context_start, upper),
            ).fetchall()
            matches = [result for result in detect([Observation(**row) for row in rows], config)
                       if result.anchor.occurred_at >= lower]
            if not matches:
                continue
            with connection.cursor() as cursor:
                cursor.executemany(
                    """
                    INSERT INTO detection_alerts
                        (id, rule, severity, anchor_event_id, occurred_at, explanation, false_positive)
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (id) DO UPDATE SET severity = excluded.severity,
                        explanation = excluded.explanation, false_positive = excluded.false_positive
                    """,
                    [(m.id, m.rule, m.severity, m.anchor.id, m.anchor.occurred_at,
                      m.explanation, m.false_positive) for m in matches],
                )
                cursor.execute("DELETE FROM detection_evidence WHERE alert_id = ANY(%s)",
                               ([m.id for m in matches],))
                cursor.executemany(
                    "INSERT INTO detection_evidence (alert_id, event_id, position) VALUES (%s, %s, %s)",
                    [(m.id, event_id, position) for m in matches
                     for position, event_id in enumerate(m.evidence_ids)],
                )
            found += len(matches)
    return found
