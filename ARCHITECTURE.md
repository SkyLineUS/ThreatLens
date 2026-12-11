# Architecture

Next.js serves the dashboard and proxies a fixed set of simulation endpoints to FastAPI. PostgreSQL stores normalized events. The browser accesses the web service on loopback. Compose keeps PostgreSQL and FastAPI on its internal network.

Phase 1 applies one idempotent SQL schema at API startup. Each simulated batch is written in one transaction using parameterized inserts and a unique event ID. That ID is derived from the scenario, UTC anchor hour and event index. Reloading a scenario within an hour is idempotent, including simultaneous requests. Synthetic accounts, hostnames and RFC 5737 addresses are generated locally. The scenarios describe events without interacting with the systems represented by those events.

Later ingestion adapters will assign fingerprints and use the same normalized event schema. The rules engine will consume normalized events and attach evidence to alerts. Separate alert, incident, audit and enrichment tables will use versioned migrations as the schema evolves. Dashboards and exports will read the same underlying records.

## Dependencies and costs

Node.js 22 runs Next.js, TypeScript, Tailwind CSS and Recharts. Python 3.13 runs FastAPI, Psycopg and Pytest. PostgreSQL 17 persists data. Compose runs the local stack. Phase 1 needs no provider account and makes no paid API calls. OpenAI and provider-based passive intelligence are future opt-in integrations with usage and rate limits.

## Trust boundaries

The preview uses synthetic or sanitized data and stays on loopback by default. The API enforces authentication and role permissions. Import fields are untrusted. External providers receive only the allowlisted data their features require. Model output is advisory and has no authority to execute actions.

The production frontend uses the Next.js webpack build. The local verification environment restricts the loopback listener used by Turbopack for CSS processing.

## Phase 2 log ingestion

Each adapter emits the same event fields. Timestamps are normalized to UTC at PostgreSQL microsecond precision, hostnames are normalized to lowercase, and IPv4-mapped IPv6 addresses are reduced to IPv4. Unknown accounts and addresses are nullable. The startup schema upgrades Phase 1 databases and preserves their simulated events.

Imports are streamed with a 2 MiB cap, parsed and validated before opening a write transaction, and inserted as one batch. A unique SHA-256 fingerprint over normalized fields and the optional source reference handles replay and same-batch duplicates. Format is excluded from the fingerprint, so equivalent formats retain the provenance of the first stored copy. Windows references preserve the event code and record number. Records without a source reference can collapse when all normalized fields match. Raw messages and upload files are discarded after processing.

The event browser reads all stored history independently of the dashboard's date filter. Search uses literal substring matching. Sort fields are allowlisted, with a stable event ID tie-breaker for pagination.

## Phase 3 detection

The rule engine is a pure, timestamp-ordered evaluator over normalized observations. It uses the event ID to break ties. Successful authentication must have a strictly later timestamp than the supporting failures. Windows include the lower time boundary. Histories are scoped by host and synthetic scenario so simulated records cannot corroborate imports or other scenarios.

Each ingestion transaction acquires a PostgreSQL advisory lock, stores normalized events, reevaluates affected host/time ranges with enough preceding context, and persists alerts and evidence before commit. This lets late failures corroborate a success already stored in the relevant window and makes concurrent ingestion consistent. An alert is identified by rule and anchor event, so replay refreshes supporting evidence without creating a second copy. The lock serializes writers for the local preview. A higher-throughput deployment would need a different ingestion architecture.

The read-only detection API exposes severity, rule, explanation, false-positive guidance and ordered references to normalized events. Configuration is validated at API startup. Phase 4 builds the alert management workflow on the persisted detections.

## Phase 4 alert management

Existing alerts upgrade to Open, unassigned, at revision zero. New detections receive a creation history entry in the same database transaction. Older detections have history from their first triage action onward. Rule reevaluation can refresh detection evidence and severity while preserving triage state and audit entries.

Status and assignment changes lock the alert row, verify the submitted revision, and record before and after values in the same transaction. Identical edits produce no duplicate activity. Investigation notes append to the same per-alert history. Dashboard alert metrics and recent alerts share the event overview's read snapshot and time filter. The queue covers all event times and filters by severity and status.

## Phase 5 incident investigation

Incidents link one or more detection alerts. Each alert belongs to at most one incident, enforced by the alert link primary key. Creation and attachment lock the source alert row, so creation retries return the existing investigation and an attachment to a different incident returns a conflict.

Incident details and reports use the same PostgreSQL read snapshot. The evidence union contains all linked alert evidence, deduplicated by event ID, and the latest 100 contextual matches within 15 minutes of linked alert anchors on the same host and simulation scope. Context requires a matching account or source address and is labeled separately. These links reflect the current detection evidence. The timeline combines source event timestamps with persisted investigation actions. Findings and remediation entries append to the investigation, and a repeated completion request preserves the original completion timestamp.

## Phase 6 security analyst

Alert and incident analysis read a consistent local evidence snapshot and release the database transaction before any provider request. The API supports three predefined questions and optional selection of a single already-linked event. The offline path derives summary counts, cited observations and defensive playbook guidance directly from the stored evidence and rule IDs.

The provider path sends a constrained projection of the most recent 24 selected events. Rule, severity, category, outcome, and relationship are restricted to known labels. Identifiers become per-request aliases and times become relative minutes. Event references sent to OpenAI map back to database UUIDs only within the API process. OpenAI prioritizes eligible references and detector guidance using Structured Outputs. The API validates both against the supplied choices before composing a response. Model output has no tools, state changes, or arbitrary text display. Timeout, refusal, or failed validation returns the deterministic result.

## Phase 7 intelligence and reporting

Indicator normalization is shared by the local lookup and the opt-in OTX connector. Local examples are explicitly synthetic. The connector performs only a GET to the fixed OTX general-report endpoint, and retains the pulse count rather than provider narratives, URLs, or raw responses. A persisted provider quota row serializes reservation of outbound slots across API workers. A separate timestamped cache has distinct positive and negative freshness windows. Lookups can reuse cached results without credentials, and stale results retain attribution and fetch time.

The metrics API computes a detection cohort from trigger-event time, joins creation and first-resolution audit records for timing, and measures resolution throughput separately from the cohort. Overall and per-rule timing include sample counts. HTML and CSV metrics share the same aggregation. The incident register export uses current linked-record counts and guards free-text titles against spreadsheet formula execution.

## Phase 8 access control

FastAPI enforces access on every application API route. The health probe remains public and exposes only readiness. The Next.js proxy forwards the cookie, origin, and CSRF token to FastAPI and returns cookie and retry headers. The browser gate checks the session before rendering application screens. Viewer permissions are enforced again at the API regardless of what the browser renders.

Users, sessions, fixed-window rate counters, and security audit events are stored in PostgreSQL. Account provisioning uses a local CLI. Password hashes use scrypt with a per-account random salt. Session cookies carry random opaque tokens whose SHA-256 hashes are stored in the database. Sessions have idle and absolute expiry. Login replaces the presented session, while account changes revoke existing sessions. A separate, random token is bound to each session for CSRF validation.

The audit records accepted mutation attempts before handlers run, then records request outcomes. Access events include the authenticated account when known, method, endpoint template, status, and time. Alert triage changes retain their transactional resource history. Result-audit failures are logged server-side; mutating requests require the admission record before proceeding.

## Phase 9 workspace and demonstration

Authenticated screens share a responsive navigation shell with one main landmark and a consistent skip target. Current routes are exposed to assistive technology, and page changes move focus to the main landmark. The event activity visualization has a native disclosure with an equivalent UTC data table. The application supports reduced motion and confines wide tables to scrollable regions on narrow screens.

The offline demo uses disposable PostgreSQL data, authenticated local workflows, synthetic log records, and local analysis and intelligence. The integration suite includes an end-to-end offline walkthrough that fails if either external provider is invoked.
