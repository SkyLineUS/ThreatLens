# ThreatLens

[![CI status on master](https://github.com/SkyLineUS/ThreatLens/actions/workflows/ci.yml/badge.svg?branch=master&event=push)](https://github.com/SkyLineUS/ThreatLens/actions/workflows/ci.yml?query=branch%3Amaster+event%3Apush)

ThreatLens is a local SIEM portfolio project. Load synthetic events or import local log exports, then inspect normalized records and triage generated alerts.

![ThreatLens dashboard with synthetic security events, an hourly activity chart, and recent alerts and incidents](docs/dashboard.jpg)

## Quick start with Docker Compose

Use this option to run the app locally with one command for all three services. You need Docker Desktop or Docker Engine with the Compose plugin, plus `openssl`.

1. **Start Docker and open a terminal in the ThreatLens folder.** This is the folder containing `compose.yaml`.
2. **Set the database password.** On a fresh checkout, generate it with the command below. If `.env` already exists, keep your existing password. If its `POSTGRES_PASSWORD` entry is blank, fill it with the output of `openssl rand -hex 24`.

   ```sh
   if [ ! -e .env ]; then
     printf 'POSTGRES_PASSWORD=%s\n' "$(openssl rand -hex 24)" > .env
   fi
   ```

3. **Build and start ThreatLens.** The first build may take a few minutes.

   ```sh
   docker compose up --build -d
   ```

4. **Create your admin account.** Run this once for a new database. Choose a password of at least 14 characters at the hidden prompt. This is the password you’ll use to sign in.

   ```sh
   docker compose exec api python -m app.users set-password admin --role admin
   ```

5. **Sign in at [localhost:3000](http://localhost:3000)** with username `admin` and the password from step 4. To see sample data, choose **Related security activity** in the **Simulation lab** on the dashboard.

Run `docker compose down` to stop ThreatLens. Your database is saved. To start it again, run `docker compose up -d` and sign in with the same account.

## Run without Docker

Use Node.js 22, Python 3.13, and a running PostgreSQL 17 server. Run the following commands from the ThreatLens folder.

1. **Create a local database.** Use the example below if your local PostgreSQL account can create databases and uses the default local socket. If you already have a database, use its connection string as `DATABASE_URL` in both terminals.

   ```sh
   createdb threatlens
   export DATABASE_URL='postgresql:///threatlens'
   ```

2. **Install the backend dependencies and start the API.** Leave this terminal running.

   ```sh
   python3.13 -m venv .venv
   .venv/bin/pip install -r backend/requirements-dev.txt
   .venv/bin/uvicorn app.main:app --app-dir backend --no-proxy-headers --host 127.0.0.1 --port 8000
   ```

3. **Open a second terminal in the same folder.** Once the API reports that startup is complete, set the same database URL and create your admin account. Skip the account command if you already created it.

   ```sh
   export DATABASE_URL='postgresql:///threatlens'
   PYTHONPATH=backend .venv/bin/python -m app.users set-password admin --role admin
   ```

4. **Install and start the frontend** in the second terminal.

   ```sh
   npm --prefix frontend ci
   npm --prefix frontend run dev -- --hostname 127.0.0.1
   ```

5. **Sign in at [127.0.0.1:3000](http://127.0.0.1:3000)** with the admin account you created. Press Ctrl+C in each terminal to stop the API and the frontend.

The frontend uses the API at port 8000 by default. If you change the API address, set `THREATLENS_API_URL` before starting the frontend.

## Accounts and permissions

Provision named accounts with the local `app.users set-password USER --role ROLE` command. Passwords are 14–128 characters. Running the command again replaces the password and role and signs out the account’s existing sessions. Use `app.users disable USER` to revoke access. Account administration is restricted to operators with local database access.

| Role | Access |
| --- | --- |
| Viewer | Read dashboards, logs, detections, and incidents. Download reports. |
| Analyst | Viewer access plus simulations, uploads, triage, investigation edits, intelligence lookups, and analyst requests. |
| Admin | Analyst access plus the **Security audit** page. |

Sessions expire after 30 idle minutes or eight hours total. To call the API directly, sign in with JSON at `POST /api/auth/login` and retain the session cookie. Use `GET /api/auth/session` to retrieve the session’s token and send it as `X-CSRF-Token` with every authenticated write. All writes, including login, require the exact allowed `Origin`.

The local HTTP defaults accept `http://localhost:3000` and `http://127.0.0.1:3000`. For an HTTPS reverse proxy, set `THREATLENS_PUBLIC_ORIGIN` to the browser-facing origin without a trailing slash. This activates Secure, host-prefixed cookies. Keep FastAPI and PostgreSQL on the private network. Set the origin explicitly if using a different local port.

## Portfolio and demonstration

- [Offline demo walkthrough](docs/DEMO.md)
- [Portfolio description and résumé bullet](docs/PORTFOLIO.md)
- [Technical interview guide](docs/INTERVIEW.md)
- [Architecture](ARCHITECTURE.md) and [security](SECURITY.md)

## Import and browse logs

Open **Log management**, choose a format, and upload a file. Each upload accepts up to 2 MiB and 5,000 records. The results show how many events were inserted, deduplicated, or skipped. The browser searches all stored history and supports source and outcome filters, sorting, pagination, and event details. The dashboard continues to show only the selected time range.

| Format | Supported input |
| --- | --- |
| Linux authentication | Text syslog envelopes with RFC 3339 timestamps or traditional month/day/time timestamps. Enter a year for traditional timestamps, which are interpreted as UTC. Supported entries are SSH accepted/failed authentication and sudo command use. Other well-formed syslog entries are counted as skipped. Split traditional exports by year when they cross New Year's Day. |
| Windows Security | A rendered Event Viewer Security XML export with a single namespaced `Event` or an `Events` wrapper. Supports UTF-8 and UTF-16 with a BOM. Selected authentication and privilege IDs have normalized categories. Other Security IDs are stored as observed Windows events. Export EVTX files to XML before uploading. |
| JSON | One UTF-8 event object or an array of event objects. |
| CSV | A UTF-8 file with a header and one event per record. |

JSON and CSV require `occurred_at` (ISO 8601 with an explicit offset), `host`, `category` (letters, digits and underscores), and `outcome` (`success`, `failure`, or `observed`). Optional fields are `account`, `source_ip` (IPv4 or IPv6), and `source_ref` (a stable source identifier when available). Use the [synthetic fixtures](backend/tests/fixtures) to try all four importers. The JSON and CSV fixtures represent the first Linux fixture record, so only the first copy is inserted.

The API accepts a raw file body as `application/octet-stream` at `POST /api/imports/{format}`. The browser-facing proxy additionally requires `X-ThreatLens-Import: 1`.

## Detection rules

Imports and simulations trigger detection automatically. Load **Related security activity** and open [the local detections API](http://localhost:3000/api/detections) to inspect generated alerts and their event IDs. Filter the list with `rule`, `severity`, or `status`. Read a single alert at `/api/detections/{id}` and its evidence at `/api/events/{event_id}`.

| Rule key | Default condition | Severity |
| --- | --- | --- |
| `auth_failures` | Five failed authentications for one account on one host in 10 minutes | Medium |
| `brute_force` | Failed authentication for four distinct accounts from the same source on one host in 10 minutes | High |
| `success_after_failures` | Successful authentication strictly after four failures for the same account, source and host in 15 minutes | High |
| `off_hours_login` | Successful authentication outside 06:00–22:00 UTC | Low |
| `privilege_change` | Recorded privilege change outside the expected-account list | High |
| `network_denials` | One `network_deny` observation or failed `network_policy` event in 10 minutes | Medium |

Set `THREATLENS_DETECTION_CONFIG` on the API process or in the Compose `.env` file, then restart the API. The setting is a JSON object of partial overrides. For example, this `.env` value changes the authentication rule and declares one expected privilege account.

```dotenv
THREATLENS_DETECTION_CONFIG='{"auth_failures":{"threshold":6,"window_minutes":15,"severity":"high"},"privilege_change":{"expected_accounts":["demo-admin"]}}'
```

All rules accept `enabled` and a `severity` of `informational`, `low`, `medium`, `high`, or `critical`. Windowed rules accept `window_minutes` from 1 to 1440 and `threshold` up to 100. The network minimum is one and the other windowed minimums are two. Login hours use inclusive `start_hour_utc` and exclusive `end_hour_utc`, and can cross midnight. Privilege account matching is case-sensitive. Multi-event network rules require a recorded source IP.

Existing events are evaluated when related data is imported or replayed. Configuration changes apply to subsequent evaluations, with previously emitted alerts retained. The detector uses supplied event records and generates no network traffic. Alerts include an explanation, ordered evidence, and possible benign explanations. A sustained sequence can produce multiple alerts anchored to different events.

## Alert triage

Open the [local alert queue](http://localhost:3000/alerts) to filter by status and severity, or open an alert directly from the dashboard. Use **Open**, **Investigating**, **Resolved**, or **False positive** to track triage. An empty assignment clears the assignee. Notes are append-only and appear in the audit history with the latest entry first. Expand any linked event to read its normalized fields.

The dashboard applies the selected time range to the triggering events’ timestamps. **Active alerts** are Open and Investigating. **Active critical alerts** counts critical alerts in those two statuses. The severity breakdown includes closed alerts too. The alert queue covers all stored history.

API consumers can use `PATCH /api/detections/{id}` with `status`, `assignee` (a string or null), and the current `revision`. A stale revision returns HTTP 409. Use `POST /api/detections/{id}/notes` with a `note` field, and `GET /api/detections/{id}/history` to read audit entries. The browser proxy requires `X-ThreatLens-Triage: 1` for both writes.

## Incident investigations

Create an incident from an alert detail page. An alert belongs to one incident. Creating from an already-linked alert opens its existing incident. In the [incident register](http://127.0.0.1:3000/incidents), open an investigation to attach more unlinked alerts, review evidence, and record findings and remediation. Mark a remediation action complete to add a completion timestamp. The timeline shows evidence time and investigation activity in chronological order.

**Alert evidence** comes from the linked detections. **Correlated** events are contextual observations on the same host and in the same simulation scope, within 15 minutes of an alert trigger, with a matching account or source IP. Review correlated observations before treating them as findings.

**Download report** saves a UTF-8 text report of the current linked alerts, evidence, findings, remediation status, and timeline. The report can contain account names, IP addresses, and analyst-entered text, so use synthetic or sanitized data in the preview.

## Security analyst

Open an alert or incident, select a question and optionally an evidence event, then choose **Analyze offline**. This uses local records and the built-in defensive guidance. Observed records link back to their evidence. Hypotheses, investigation steps, and suggested remediation appear separately.

The OpenAI option is disabled by default. To enable it, set these variables on the API process or in Compose’s local `.env` file, then restart the API.

- `THREATLENS_AI_ENABLED=1`
- `THREATLENS_OPENAI_MODEL` set to a Responses API model that supports Structured Outputs
- `OPENAI_API_KEY` from your approved API project

Choose **Analyze with OpenAI** to send the redacted evidence and request model prioritization. This can incur API charges. The request includes up to 24 events with request-local aliases, relative times, allowlisted categories, and known detector labels. Raw logs, accounts, hosts, IP addresses, notes, incident titles, and arbitrary prompts stay local. The model chooses evidence references and relevant detector guidance. ThreatLens writes the factual summary and displays the approved guidance. An unavailable provider, refusal, or invalid selection falls back to offline analysis. The integration uses the [OpenAI Responses API with Structured Outputs](https://developers.openai.com/api/docs/guides/structured-outputs?api-mode=responses).

## Passive threat intelligence

Open [Threat intelligence](http://127.0.0.1:3000/intelligence) and enter an IPv4 or IPv6 address, domain, or hexadecimal MD5, SHA-1, or SHA-256 hash. **Look up locally** checks the built-in synthetic examples and previously cached intelligence. The **Use demo indicator** button fills an example for the current type. Each result identifies its source and, for cached provider records, when it was fetched and when freshness expires. A zero pulse count means OTX returned no matches for that lookup.

To enable the optional [AlienVault Open Threat Exchange](https://github.com/AlienVault-OTX/OTX-Python-SDK) provider, set `THREATLENS_OTX_ENABLED=1` and `THREATLENS_OTX_API_KEY` in the API environment or local Compose `.env`, then restart the API. **Look up with OTX** sends the normalized indicator to OTX’s existing-report endpoint. Enter only public indicators approved for sharing. This request does not contact the indicator host or submit files for analysis. Reserved indicators are excluded from external lookup. Cache entries are fresh for 24 hours when pulses are present and one hour when there are no matches. The API permits one outbound request per 15 seconds, honors provider cooldowns, and labels stale results when serving older cached intelligence.

## Detection and resolution reports

Open [Reports](http://127.0.0.1:3000/reports) for overall and per-rule detection metrics. The report groups alerts by their triggering event’s timestamp and uses their current triage status. The resolution rate is currently resolved alerts divided by all detections in that cohort. False positives are reported separately. **Transitions to Resolved** counts actual status changes during the report window across all alerts, including earlier detections and repeated resolutions after reopening.

Mean detection time measures anchor event ingestion to recorded alert creation. Mean first resolution measures recorded creation to the first transition to Resolved, including alerts that later reopened. Each mean displays its sample count and excludes alerts without the required audit timestamps. The API supports 1–90 day rolling windows.

Download the **metrics CSV** or **incident register CSV** for the selected period. The register includes linked-alert, finding, and remediation counts for incidents created during the period. Individual investigation reports remain available as text on each incident.

## Checks

```sh
(cd backend && ../.venv/bin/python -m pytest)
npm --prefix frontend run build
npm --prefix frontend run typecheck
```

Set `THREATLENS_TEST_DATABASE_URL` to a disposable PostgreSQL database to run the integration test. The test creates and removes an isolated schema and requires the database role to have CREATE permission.
