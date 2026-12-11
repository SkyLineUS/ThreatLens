import os
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal
from uuid import UUID

import psycopg
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from pydantic import BaseModel, ValidationError
from psycopg import sql
from starlette.concurrency import run_in_threadpool
from psycopg.rows import dict_row

from .detection import DetectionConfig, RuleId, Severity, load_config
from .detection_store import evaluate, lock_writes
from . import analyst, incidents, intelligence, reporting, security, security_http
from .ingestion import MAX_BYTES, InvalidLog, LogFormat, parse_import
from .simulation import Scenario, generate_events
from .triage import AlertStatus, AlertSummary, AuditEntry, NoteInput, TriageUpdate, append_audit, update_triage


def connect():
    return psycopg.connect(os.environ["DATABASE_URL"], connect_timeout=3, row_factory=dict_row)


@asynccontextmanager
async def lifespan(app: FastAPI):
    try:
        app.state.detection_config = load_config(os.getenv("THREATLENS_DETECTION_CONFIG") or "{}")
    except ValueError:
        raise RuntimeError("Invalid THREATLENS_DETECTION_CONFIG. See the detection settings in README.md.") from None
    app.state.analyst_provider = analyst.configured_provider()
    app.state.otx_key = intelligence.configured_key()
    app.state.origin_policy = security.origin_policy(os.getenv("THREATLENS_PUBLIC_ORIGIN"))
    with connect() as connection:
        lock_writes(connection)
        connection.execute(Path(__file__).with_name("schema.sql").read_text())
    yield


app = FastAPI(title="ThreatLens", version="0.1.0", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


AUDIT_RESOURCES = frozenset({
    "auth", "overview", "simulations", "imports", "events", "detections", "incidents",
    "analyst", "intelligence", "reports",
})


@app.middleware("http")
async def secure_api(request: Request, call_next):
    path = request.url.path
    if not path.startswith("/api/"):
        return await call_next(request)
    method = request.method
    resource = path.split("/")[2]
    target = f"/api/{resource}" if resource in AUDIT_RESOURCES else "/api/unknown"
    if path == security.CREDENTIAL_PATH:
        target = path
    try:
        principal, denial = await run_in_threadpool(security_http.authorize, connect, request, path, method)
    except psycopg.Error:
        return security_http.error(503, "Security storage is unavailable.")
    request.state.principal = principal
    actor = principal["username"] if principal else None
    if denial is None and method not in security_http.SAFE:
        if not await run_in_threadpool(security_http.audit, connect, actor, method, target, 0, "attempt"):
            return security_http.error(503, "Security audit is unavailable.")
    response = denial or await call_next(request)
    principal = request.state.principal
    actor = principal["username"] if principal else None
    route = request.scope.get("route")
    if route is not None:
        target = route.path
    if path != "/api/auth/session" or response.status_code >= 400:
        await run_in_threadpool(security_http.audit, connect, actor, method, target, response.status_code, "result")
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@app.exception_handler(psycopg.Error)
async def database_error(request, exc):
    return JSONResponse({"detail": "Event storage unavailable."}, status_code=503)


@app.get("/health")
def health():
    with connect() as connection:
        connection.execute("SELECT 1")
    return {"status": "ok"}


class SimulationResult(BaseModel):
    scenario: Scenario
    generated: int
    inserted: int


@app.post("/api/simulations/{scenario}", response_model=SimulationResult)
def simulate(scenario: Scenario, request: Request):
    events = generate_events(scenario, datetime.now(UTC))
    inserted = 0
    with connect() as connection:
        lock_writes(connection)
        for event in events:
            result = connection.execute(
                """
                INSERT INTO security_events
                    (id, occurred_at, host, account, source_ip, category, outcome, scenario)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (id) DO NOTHING
                """,
                (event.id, event.occurred_at, event.host, event.account, event.source_ip,
                 event.category, event.outcome, event.scenario),
            )
            inserted += result.rowcount
        evaluate(connection, events, request.app.state.detection_config)
    return SimulationResult(scenario=scenario, generated=len(events), inserted=inserted)


class Bucket(BaseModel):
    hour: datetime
    count: int
    auth_successes: int
    auth_failures: int


class StoredEvent(BaseModel):
    id: UUID
    occurred_at: datetime
    host: str
    account: str | None
    source_ip: str | None
    category: str
    outcome: str
    scenario: Scenario | None
    source_format: LogFormat | None
    source_ref: str | None


class Overview(BaseModel):
    events: list[StoredEvent]
    total_events: int
    monitored_devices: int
    failed_authentications: int
    timeline: list[Bucket]
    active_alerts: int
    critical_alerts: int
    severity_counts: dict[Severity, int]
    recent_alerts: list[AlertSummary]
    recent_incidents: list[incidents.IncidentSummary]


@app.get("/api/overview", response_model=Overview)
def overview(hours: Annotated[int, Query(ge=1, le=168)] = 24):
    with connect() as connection:
        connection.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        summary = connection.execute(
            """
            SELECT count(*) AS total_events, count(DISTINCT host) AS monitored_devices,
                   count(*) FILTER (WHERE category = 'authentication' AND outcome = 'failure')
                       AS failed_authentications
            FROM security_events WHERE occurred_at BETWEEN now() - make_interval(hours => %s) AND now()
            """, (hours,),
        ).fetchone()
        events = connection.execute(
            """
            SELECT id, occurred_at, host, account, host(source_ip) AS source_ip,
                   category, outcome, scenario, source_format, source_ref
            FROM security_events WHERE occurred_at BETWEEN now() - make_interval(hours => %s) AND now()
            ORDER BY occurred_at DESC, id DESC LIMIT 25
            """, (hours,),
        ).fetchall()
        timeline = connection.execute(
            """
            WITH hourly AS (
                SELECT date_trunc('hour', occurred_at, 'UTC') AS hour, count(*) AS count,
                       count(*) FILTER (WHERE category = 'authentication' AND outcome = 'success') AS auth_successes,
                       count(*) FILTER (WHERE category = 'authentication' AND outcome = 'failure') AS auth_failures
                FROM security_events WHERE occurred_at BETWEEN now() - make_interval(hours => %s) AND now()
                GROUP BY 1
            )
            SELECT buckets.hour, COALESCE(hourly.count, 0) AS count,
                   COALESCE(hourly.auth_successes, 0) AS auth_successes,
                   COALESCE(hourly.auth_failures, 0) AS auth_failures
            FROM generate_series(
                date_trunc('hour', now() - make_interval(hours => %s), 'UTC'),
                date_trunc('hour', now(), 'UTC'), interval '1 hour'
            ) AS buckets(hour)
            LEFT JOIN hourly USING (hour)
            WHERE EXISTS (SELECT 1 FROM hourly)
            ORDER BY buckets.hour
            """, (hours, hours),
        ).fetchall()
        counts = connection.execute(
            """
            SELECT severity, count(*) AS total,
                   count(*) FILTER (WHERE status IN ('open', 'investigating')) AS active
            FROM detection_alerts
            WHERE occurred_at BETWEEN now() - make_interval(hours => %s) AND now()
            GROUP BY severity
            """, (hours,),
        ).fetchall()
        recent_alerts = connection.execute(
            """
            SELECT id, rule, severity, status, assignee, occurred_at FROM detection_alerts
            WHERE occurred_at BETWEEN now() - make_interval(hours => %s) AND now()
            ORDER BY occurred_at DESC, id DESC LIMIT 5
            """, (hours,),
        ).fetchall()
        recent_incidents = connection.execute(
            """
            SELECT id, title, created_at FROM incidents
            WHERE created_at BETWEEN now() - make_interval(hours => %s) AND now()
            ORDER BY created_at DESC, id DESC LIMIT 5
            """, (hours,),
        ).fetchall()
    return Overview(
        events=events, timeline=timeline, recent_alerts=recent_alerts, recent_incidents=recent_incidents,
        severity_counts={item["severity"]: item["total"] for item in counts},
        active_alerts=sum(item["active"] for item in counts),
        critical_alerts=sum(item["active"] for item in counts if item["severity"] == Severity.CRITICAL),
        **summary,
    )


class ImportResult(BaseModel):
    format: LogFormat
    parsed: int
    inserted: int
    duplicates: int
    skipped: int


def save_import(
    body: bytes, format: LogFormat, year: int | None, config: DetectionConfig,
) -> ImportResult:
    try:
        events, skipped = parse_import(body, format, year)
    except InvalidLog as exc:
        raise HTTPException(422, str(exc)) from None
    with connect() as connection, connection.cursor() as cursor:
        lock_writes(connection)
        cursor.executemany(
            """
            INSERT INTO security_events
                (id, occurred_at, host, account, source_ip, category, outcome,
                 source_format, source_ref, fingerprint)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (fingerprint) DO NOTHING
            """,
            [(e.id, e.occurred_at, e.host, e.account, e.source_ip, e.category, e.outcome,
              format, e.source_ref, e.fingerprint) for e in sorted(events, key=lambda e: e.fingerprint)],
        )
        inserted = cursor.rowcount
        evaluate(connection, events, config)
    return ImportResult(format=format, parsed=len(events), inserted=inserted,
                        duplicates=len(events) - inserted, skipped=skipped)


@app.post("/api/imports/{format}", response_model=ImportResult)
async def import_logs(
    request: Request, format: LogFormat, year: Annotated[int | None, Query(ge=1, le=9999)] = None,
):
    if request.headers.get("content-type", "").split(";", 1)[0].strip() != "application/octet-stream":
        raise HTTPException(415, "Send the file as application/octet-stream.")
    if year is not None and format != LogFormat.LINUX:
        raise HTTPException(422, "year is only supported for Linux authentication logs.")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > MAX_BYTES:
            raise HTTPException(413, "Upload exceeds 2 MiB.")
        body.extend(chunk)
    return await run_in_threadpool(
        save_import, bytes(body), format, year, request.app.state.detection_config,
    )


EVENT_COLUMNS = sql.SQL(
    "id, occurred_at, host, account, host(source_ip) AS source_ip, "
    "category, outcome, scenario, source_format, source_ref"
)
SORT_COLUMNS = {"time": "occurred_at", "host": "host", "category": "category", "outcome": "outcome"}


class EventPage(BaseModel):
    events: list[StoredEvent]
    has_more: bool


@app.get("/api/events", response_model=EventPage)
def list_events(
    q: Annotated[str, Query(max_length=200, pattern=r"^[^\x00]*$")] = "",
    outcome: Literal["success", "failure", "observed"] | None = None,
    source: Literal["simulation"] | LogFormat | None = None,
    sort: Literal["time", "host", "category", "outcome"] = "time",
    direction: Literal["asc", "desc"] = "desc",
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    offset: Annotated[int, Query(ge=0)] = 0,
):
    query = sql.SQL("""
        SELECT {columns} FROM security_events
        WHERE (%(q)s = '' OR strpos(lower(concat_ws(' ', host, account, host(source_ip), category,
               outcome, source_ref)), lower(%(q)s)) > 0)
          AND (%(outcome)s::text IS NULL OR outcome = %(outcome)s)
          AND (%(source)s::text IS NULL OR source_format = %(source)s
               OR (%(source)s = 'simulation' AND scenario IS NOT NULL))
        ORDER BY {sort} {direction}, id {direction}
        LIMIT %(limit)s OFFSET %(offset)s
    """).format(columns=EVENT_COLUMNS, sort=sql.Identifier(SORT_COLUMNS[sort]),
                direction=sql.SQL(direction))
    with connect() as connection:
        rows = connection.execute(query, {
            "q": q.strip(), "outcome": outcome, "source": source,
            "limit": limit + 1, "offset": offset,
        }).fetchall()
    return EventPage(events=rows[:limit], has_more=len(rows) > limit)


@app.get("/api/events/{event_id}", response_model=StoredEvent)
def get_event(event_id: UUID):
    with connect() as connection:
        event = connection.execute(
            sql.SQL("SELECT {} FROM security_events WHERE id = %s").format(EVENT_COLUMNS),
            (event_id,),
        ).fetchone()
    if event is None:
        raise HTTPException(404, "Event not found.")
    return event


class DetectionAlert(AlertSummary):
    revision: int
    incident_id: UUID | None
    anchor_event_id: UUID
    explanation: str
    false_positive: str
    evidence_ids: list[UUID]


DETECTION_COLUMNS = sql.SQL("""
    a.*, (SELECT incident_id FROM incident_alerts WHERE alert_id = a.id) AS incident_id,
    ARRAY(SELECT e.event_id FROM detection_evidence e
               WHERE e.alert_id = a.id ORDER BY e.position) AS evidence_ids
""")


@app.get("/api/detections", response_model=list[DetectionAlert])
def list_detections(
    severity: Severity | None = None,
    rule: RuleId | None = None,
    status: AlertStatus | None = None,
    unlinked: bool = False,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    offset: Annotated[int, Query(ge=0)] = 0,
):
    query = sql.SQL("""
        SELECT {} FROM detection_alerts a
        WHERE (%s::text IS NULL OR severity = %s) AND (%s::text IS NULL OR rule = %s)
          AND (%s::text IS NULL OR status = %s)
          AND (NOT %s OR NOT EXISTS (SELECT 1 FROM incident_alerts WHERE alert_id = a.id))
        ORDER BY occurred_at DESC, id DESC LIMIT %s OFFSET %s
    """).format(DETECTION_COLUMNS)
    with connect() as connection:
        return connection.execute(query, (severity, severity, rule, rule, status, status, unlinked, limit, offset)).fetchall()


@app.get("/api/detections/{alert_id}", response_model=DetectionAlert)
def get_detection(alert_id: UUID):
    with connect() as connection:
        row = connection.execute(
            sql.SQL("SELECT {} FROM detection_alerts a WHERE a.id = %s").format(DETECTION_COLUMNS),
            (alert_id,),
        ).fetchone()
    if row is None:
        raise HTTPException(404, "Detection not found.")
    return row


@app.patch("/api/detections/{alert_id}", response_model=DetectionAlert)
def patch_detection(alert_id: UUID, update: TriageUpdate, request: Request):
    with connect() as connection:
        update_triage(connection, alert_id, update, request.state.principal["username"])
        return connection.execute(
            sql.SQL("SELECT {} FROM detection_alerts a WHERE a.id = %s").format(DETECTION_COLUMNS),
            (alert_id,),
        ).fetchone()


@app.post("/api/detections/{alert_id}/notes", response_model=AuditEntry, status_code=201)
def add_detection_note(alert_id: UUID, note: NoteInput, request: Request):
    with connect() as connection:
        available = connection.execute(
            "SELECT id FROM detection_alerts WHERE id = %s FOR UPDATE", (alert_id,),
        ).fetchone()
        if available is None:
            raise HTTPException(404, "Alert not found.")
        return append_audit(connection, alert_id, "note_added", {"note": note.note}, request.state.principal["username"])


@app.get("/api/detections/{alert_id}/history", response_model=list[AuditEntry])
def detection_history(
    alert_id: UUID,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    before: Annotated[int | None, Query(ge=1, le=9223372036854775807)] = None,
):
    with connect() as connection:
        if connection.execute("SELECT 1 FROM detection_alerts WHERE id = %s", (alert_id,)).fetchone() is None:
            raise HTTPException(404, "Alert not found.")
        return connection.execute(
            """
            SELECT id, recorded_at, actor, action, details FROM alert_audit
            WHERE alert_id = %s AND (%s::bigint IS NULL OR id < %s)
            ORDER BY id DESC LIMIT %s
            """, (alert_id, before, before, limit),
        ).fetchall()


@app.get("/api/incidents", response_model=list[incidents.IncidentSummary])
def list_incidents(
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    offset: Annotated[int, Query(ge=0)] = 0,
):
    with connect() as connection:
        return connection.execute(
            "SELECT id, title, created_at FROM incidents ORDER BY created_at DESC, id DESC LIMIT %s OFFSET %s",
            (limit, offset),
        ).fetchall()


@app.post("/api/incidents", response_model=incidents.IncidentSummary)
def open_incident(data: incidents.IncidentCreate):
    with connect() as connection:
        return incidents.create_incident(connection, data)


@app.get("/api/incidents/{incident_id}", response_model=incidents.Incident)
def get_incident(incident_id: UUID):
    with connect() as connection:
        return incidents.incident_detail(connection, incident_id)


@app.post("/api/incidents/{incident_id}/alerts", status_code=204)
def link_incident_alert(incident_id: UUID, data: incidents.AlertLink):
    with connect() as connection:
        incidents.link_alert(connection, incident_id, data.alert_id)


@app.post("/api/incidents/{incident_id}/entries", response_model=incidents.IncidentEntry, status_code=201)
def add_incident_entry(incident_id: UUID, data: incidents.IncidentEntryInput):
    with connect() as connection:
        return incidents.add_entry(connection, incident_id, data)


@app.patch("/api/incidents/{incident_id}/remediation/{entry_id}", response_model=incidents.IncidentEntry)
def finish_remediation(incident_id: UUID, entry_id: UUID):
    with connect() as connection:
        return incidents.complete_remediation(connection, incident_id, entry_id)


@app.get("/api/incidents/{incident_id}/report", response_class=PlainTextResponse)
def download_incident_report(incident_id: UUID):
    with connect() as connection:
        incident = incidents.incident_detail(connection, incident_id)
    return PlainTextResponse(incidents.text_report(incident), headers={
        "Content-Disposition": f'attachment; filename="threatlens-incident-{incident_id}.txt"',
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
    })


@app.get("/api/analyst")
def analyst_capabilities(request: Request):
    return {"openai_available": request.app.state.analyst_provider is not None}


def selected_evidence(events, event_id):
    if event_id is None:
        return events
    selected = [event for event in events if event.id == event_id]
    if not selected:
        raise HTTPException(422, "The selected event is outside this investigation.")
    return selected


@app.post("/api/detections/{alert_id}/analyst", response_model=analyst.Analysis)
def analyze_alert(alert_id: UUID, data: analyst.AnalystRequest, request: Request):
    with connect() as connection:
        connection.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        row = connection.execute(
            sql.SQL("SELECT {} FROM detection_alerts a WHERE a.id = %s").format(DETECTION_COLUMNS),
            (alert_id,),
        ).fetchone()
        if row is None:
            raise HTTPException(404, "Alert not found.")
        alert = DetectionAlert(**row)
        events = [
            StoredEvent(**item) for item in connection.execute(
                sql.SQL("SELECT {} FROM security_events WHERE id = ANY(%s)").format(EVENT_COLUMNS),
                (alert.evidence_ids,),
            )
        ]
    return analyst.analyze("alert", data, [alert], selected_evidence(events, data.event_id),
                           request.app.state.analyst_provider)


@app.post("/api/incidents/{incident_id}/analyst", response_model=analyst.Analysis)
def analyze_incident(incident_id: UUID, data: analyst.AnalystRequest, request: Request):
    with connect() as connection:
        incident = incidents.incident_detail(connection, incident_id)
    return analyst.analyze("incident", data, incident.alerts, selected_evidence(incident.evidence, data.event_id),
                           request.app.state.analyst_provider)


@app.get("/api/intelligence")
def intelligence_capabilities(request: Request):
    return {"otx_available": bool(request.app.state.otx_key)}


@app.post("/api/intelligence/lookup", response_model=intelligence.LookupResult)
def lookup_indicator(data: intelligence.LookupRequest, request: Request):
    try:
        return intelligence.lookup(connect, data, request.app.state.otx_key)
    except ValueError as error:
        raise HTTPException(422, str(error)) from None


ReportDays = Annotated[int, Query(ge=1, le=90)]


@app.get("/api/reports/metrics", response_model=reporting.Metrics)
def report_metrics(days: ReportDays = 7):
    with connect() as connection:
        return reporting.metrics(connection, days)


def csv_response(text: str, filename: str):
    return Response(text, media_type="text/csv", headers={
        "Content-Disposition": f'attachment; filename="{filename}"',
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
    })


@app.get("/api/reports/metrics.csv")
def download_metrics(days: ReportDays = 7):
    with connect() as connection:
        data = reporting.metrics(connection, days)
    return csv_response(reporting.metrics_csv(data), "threatlens-detection-metrics.csv")


@app.get("/api/reports/incidents.csv")
def download_incidents(days: ReportDays = 7):
    with connect() as connection:
        rows = reporting.incident_rows(connection, days)
    columns = tuple(reporting.IncidentReportRow.model_fields)
    text = reporting.csv_document(columns, (row.model_dump(mode="json").values() for row in rows))
    return csv_response(text, "threatlens-incident-register.csv")


@app.post("/api/auth/login")
async def login(request: Request):
    if request.headers.get("content-type", "").split(";", 1)[0].strip() != "application/json":
        raise HTTPException(415, "Sign in with a JSON request.")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > 4096:
            raise HTTPException(413, "Sign-in request is too large.")
        body.extend(chunk)
    try:
        credentials = security.Credentials.model_validate_json(body)
    except ValidationError:
        raise HTTPException(422, "Enter a valid username and password.") from None
    if not security.LOGIN_HASH_SLOTS.acquire(blocking=False):
        return security_http.error(429, "Sign-in is busy. Try again shortly.", {"Retry-After": "3"})
    policy = request.app.state.origin_policy
    try:
        result = await run_in_threadpool(security.authenticate, connect, credentials, request.cookies.get(policy.cookie))
    finally:
        security.LOGIN_HASH_SLOTS.release()
    if result is None:
        raise HTTPException(401, "Invalid username or password.")
    account, token, csrf = result
    request.state.principal = account
    response = JSONResponse({**account, "csrf_token": csrf})
    response.set_cookie(policy.cookie, token, max_age=security.SESSION_SECONDS,
                        httponly=True, secure=policy.secure, samesite="strict", path="/")
    return response


@app.get("/api/auth/session")
def session(request: Request):
    principal = request.state.principal
    return {key: principal[key] for key in ("username", "role", "csrf_token")}


@app.post("/api/auth/logout", status_code=204)
def logout(request: Request):
    policy = request.app.state.origin_policy
    with connect() as connection:
        connection.execute("DELETE FROM user_sessions WHERE token_hash = %s",
                           (request.state.principal["token_hash"],))
    response = Response(status_code=204)
    response.delete_cookie(policy.cookie, httponly=True, secure=policy.secure, samesite="strict")
    return response


@app.get("/api/auth/audit")
def audit_history(
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    before: Annotated[int | None, Query(ge=1, le=9223372036854775807)] = None,
):
    with connect() as connection:
        return connection.execute(
            """
            SELECT id, recorded_at, actor, action, target, status FROM security_audit
            WHERE %s::bigint IS NULL OR id < %s ORDER BY id DESC LIMIT %s
            """, (before, before, limit),
        ).fetchall()
