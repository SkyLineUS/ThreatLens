CREATE TABLE IF NOT EXISTS security_events (
    id uuid PRIMARY KEY,
    occurred_at timestamptz NOT NULL,
    host text NOT NULL,
    account text NOT NULL,
    source_ip inet NOT NULL,
    category text NOT NULL,
    outcome text NOT NULL CHECK (outcome IN ('success', 'failure', 'observed')),
    scenario text,
    ingested_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS security_events_time_idx
    ON security_events (occurred_at DESC, id DESC);

-- Phase 2 also upgrades databases created by Phase 1.
ALTER TABLE security_events
    ALTER COLUMN account DROP NOT NULL,
    ALTER COLUMN source_ip DROP NOT NULL,
    ADD COLUMN IF NOT EXISTS source_format text,
    ADD COLUMN IF NOT EXISTS source_ref text,
    ADD COLUMN IF NOT EXISTS fingerprint text;

CREATE UNIQUE INDEX IF NOT EXISTS security_events_fingerprint_idx
    ON security_events (fingerprint);

CREATE INDEX IF NOT EXISTS security_events_detection_host_time_idx
    ON security_events (host, occurred_at);

CREATE TABLE IF NOT EXISTS detection_alerts (
    id uuid PRIMARY KEY,
    rule text NOT NULL,
    severity text NOT NULL CHECK (severity IN ('informational', 'low', 'medium', 'high', 'critical')),
    anchor_event_id uuid NOT NULL REFERENCES security_events(id),
    occurred_at timestamptz NOT NULL,
    explanation text NOT NULL,
    false_positive text NOT NULL
);

CREATE INDEX IF NOT EXISTS detection_alerts_time_idx
    ON detection_alerts (occurred_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS detection_evidence (
    alert_id uuid NOT NULL REFERENCES detection_alerts(id) ON DELETE CASCADE,
    event_id uuid NOT NULL REFERENCES security_events(id),
    position integer NOT NULL,
    PRIMARY KEY (alert_id, position),
    UNIQUE (alert_id, event_id)
);

ALTER TABLE detection_alerts
    ADD COLUMN IF NOT EXISTS status text NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'investigating', 'resolved', 'false_positive')),
    ADD COLUMN IF NOT EXISTS assignee text,
    ADD COLUMN IF NOT EXISTS revision integer NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS alert_audit (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    alert_id uuid NOT NULL REFERENCES detection_alerts(id) ON DELETE CASCADE,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    actor text NOT NULL,
    action text NOT NULL CHECK (action IN ('created', 'triage_updated', 'note_added')),
    details jsonb NOT NULL
);

CREATE INDEX IF NOT EXISTS alert_audit_alert_id_idx ON alert_audit (alert_id, id DESC);

CREATE OR REPLACE FUNCTION record_detection_creation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO alert_audit (alert_id, actor, action, details)
    VALUES (NEW.id, 'Detection engine', 'created', jsonb_build_object('status', NEW.status));
    RETURN NEW;
END;
$$;

CREATE OR REPLACE TRIGGER detection_created
    AFTER INSERT ON detection_alerts
    FOR EACH ROW EXECUTE FUNCTION record_detection_creation();

CREATE TABLE IF NOT EXISTS incidents (
    id uuid PRIMARY KEY,
    title text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE INDEX IF NOT EXISTS incidents_time_idx ON incidents (created_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS incident_alerts (
    alert_id uuid PRIMARY KEY REFERENCES detection_alerts(id),
    incident_id uuid NOT NULL REFERENCES incidents(id),
    linked_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE INDEX IF NOT EXISTS incident_alerts_incident_idx ON incident_alerts (incident_id);

CREATE TABLE IF NOT EXISTS incident_entries (
    id uuid PRIMARY KEY,
    incident_id uuid NOT NULL REFERENCES incidents(id),
    kind text NOT NULL CHECK (kind IN ('finding', 'remediation')),
    body text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    completed_at timestamptz CHECK (completed_at IS NULL OR kind = 'remediation')
);

CREATE INDEX IF NOT EXISTS incident_entries_incident_idx ON incident_entries (incident_id);

CREATE TABLE IF NOT EXISTS intelligence_cache (
    source text NOT NULL,
    kind text NOT NULL,
    indicator text NOT NULL,
    pulse_count integer NOT NULL CHECK (pulse_count >= 0),
    fetched_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (source, kind, indicator)
);

CREATE TABLE IF NOT EXISTS intelligence_quota (
    source text PRIMARY KEY,
    next_request_at timestamptz NOT NULL
);

CREATE INDEX IF NOT EXISTS alert_audit_triage_date_idx
    ON alert_audit (recorded_at) WHERE action = 'triage_updated';

CREATE TABLE IF NOT EXISTS users (
    username text PRIMARY KEY,
    password_hash text NOT NULL,
    role text NOT NULL CHECK (role IN ('viewer', 'analyst', 'admin')),
    enabled boolean NOT NULL DEFAULT true
);

CREATE TABLE IF NOT EXISTS user_sessions (
    token_hash text PRIMARY KEY,
    username text NOT NULL REFERENCES users(username),
    csrf_token text NOT NULL,
    expires_at timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS user_sessions_username_idx ON user_sessions (username);
CREATE INDEX IF NOT EXISTS user_sessions_expiry_idx ON user_sessions (expires_at);

CREATE TABLE IF NOT EXISTS security_rate_limits (
    bucket text PRIMARY KEY,
    started_at timestamptz NOT NULL,
    hits integer NOT NULL
);

CREATE TABLE IF NOT EXISTS security_audit (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    actor text,
    action text NOT NULL,
    target text NOT NULL,
    status integer NOT NULL
);
