# Security notes

Run the preview on loopback with synthetic or sanitized data. Compose publishes the dashboard on loopback and keeps the API and PostgreSQL internal. Provision named accounts locally and use the least privileged role needed.

Database credentials are supplied at runtime and `.env` is ignored by Git. Compose expects a random hexadecimal password so the value can be used directly in the connection URI. Event writes use bound SQL parameters. The browser proxy exposes only the overview and known simulation routes and requires a custom header for simulation writes.

The simulation generates database records locally. Demo hosts use `.test` names, and source IPs are reserved for documentation. No external lookups or AI services are used.

## Log ingestion

The local preview accepts sanitized or synthetic exports. Uploaded files are bounded to 2 MiB and 5,000 records, and native Windows XML imports reject DTDs and entity declarations. Invalid supported records reject the entire batch before any database write. The browser proxy requires a custom import header. Imports persist normalized fields, which may include account names and IP addresses. Raw file contents are discarded. PostgreSQL still needs appropriate access and retention controls before real log use.

## Detection

Rules evaluate stored observations locally, including network denial records supplied by an importer or the simulator. The API does not probe any host or address. Alert evidence can include identifiers from imported logs. Keep the detection API on the same restricted local boundary as event browsing.

## Alert triage

The browser proxy requires a custom header and a bounded JSON body for alert changes and notes. The local API records real changes and notes transactionally. New triage actions record the authenticated username. Older preview entries retain their original **Local operator** label. Assignees are descriptive labels. Use synthetic or sanitized notes and evidence on the local instance.

## Incident investigation

Incident mutation requests use the same bounded JSON proxy and custom header as alert triage. Reports are downloaded as plain text and served without caching. They contain locally stored evidence and investigation entries, so handle them with the same care as the source data.

## Optional external analysis

Offline generation is the default, including when an API key exists. External analysis requires explicit server opt-in, a configured model and key, and an OpenAI analysis request. The application sends bounded, redacted metadata to the fixed OpenAI Responses endpoint without redirects or tools. It sets `store: false`; the provider’s data controls still govern processing and retention.

The external payload excludes free text and raw identifiers. Relative timing, detector categories, and within-request relationships are still visible to the provider. Use only evidence approved for external analysis. Keep API credentials on the server. Model results are constrained to eligible evidence references and vetted defensive guidance, and have no authority to change records or execute actions.

## Passive intelligence and reports

External intelligence is opt-in. The API uses canonical, bounded indicators and a fixed OTX HTTPS endpoint, rejects redirects, and excludes reserved and non-public addresses, local-style suffixes, and known synthetic indicators from external lookup. The provider receives only the selected indicator. Cached records include the normalized indicator and retrieval time. Share only public indicators approved for external use.

CSV exports are served as attachments without caching. Free-text incident titles are protected against spreadsheet formula execution. Treat reports as local investigation data.

## Session and request security

Cookies are HttpOnly, SameSite Strict and host-scoped. HTTPS mode adds the Secure flag and the `__Host-` prefix. The backend requires an allowed origin on every write and the session-bound CSRF token on authenticated writes. Password hashing uses scrypt with N=2^17, r=8, p=1. See the [OWASP password-storage guidance](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) and [session-management guidance](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html).

Fixed one-minute database rate windows permit eight sign-in attempts across the preview, 240 reads and 60 general writes per account, and ten analyst or intelligence requests per account. Concurrent login hashing is limited to two requests per API process. The provider lookup cooldown applies independently.

Admin audit records exclude request bodies, query strings, passwords, tokens, and provider keys. Sensitive reports and API responses are served with no-store caching. Keep database and audit access restricted. Establish retention, backups, and TLS operation before using real operational data.
