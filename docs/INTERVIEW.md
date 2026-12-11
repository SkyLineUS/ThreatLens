# ThreatLens technical interview guide

## Opening explanation

ThreatLens is a local SIEM prototype. A Next.js interface communicates with a FastAPI service that normalizes security events and stores them in PostgreSQL. Deterministic detections produce alerts with references to evidence. Analysts use those alerts to investigate, triage, and document incidents. Synthetic data and local guidance make the complete workflow demoable offline.

## Questions to rehearse

| Question | Points to cover |
| --- | --- |
| How does a log become an alert? | Explain bounded uploads, format-specific parsers, UTC normalization, canonical fingerprints, and the transaction that stores events and runs deterministic rules. Walk through one successful login after failures. |
| What happens if a batch is replayed or events arrive late? | A unique fingerprint prevents duplicate inserts. A transaction-scoped advisory lock lets each write see earlier evidence. The detector reevaluates the affected time ranges and preserves alert IDs and triage state. |
| Why separate observed events from hypotheses? | A login sequence establishes order and shared fields. It does not establish intent or authorization. Direct alert evidence, contextual correlation, and analyst conclusions have separate labels. |
| What is the AI trust boundary? | Offline summaries use local facts and defensive guidance. The optional provider receives only allowlisted, redacted metadata. It selects eligible evidence and guidance. Schema and membership checks validate its output before display. |
| How do session security and authorization work? | Explain scrypt, hashed opaque session identifiers, idle and absolute expiration, HttpOnly cookies, origin checks, session-bound CSRF tokens, and API-level role enforcement. Mention the admission audit for mutations and transactional triage history. |
| What do the resolution metrics mean? | Detection cohorts use event time. Resolution rate uses current alert status. Resolution throughput counts actual status transitions in the window. Timing metrics use recorded audit timestamps and show sample counts. |
| How would you handle higher volume? | The demo serializes ingestion for consistency and uses local PostgreSQL. Discuss partitioning by event time, indexing correlation keys, and introducing queued processing with replayable checkpoints. Describe how you would verify the same ordering and idempotency guarantees. |
| What would you add before serving a production SOC? | Discuss centralized identity, audit retention and integrity, database backups, monitoring, and load testing with realistic data volumes. Keep the scope of current verification clear. |

## Implementation to show on screen

1. [Ingestion parser](../backend/app/ingestion.py) and the [synthetic fixtures](../backend/tests/fixtures).
2. [Detection rules](../backend/app/detection.py) and [transactional persistence](../backend/app/detection_store.py).
3. [Incident correlation and timeline](../backend/app/incidents.py).
4. [Session and CSRF enforcement](../backend/app/security_http.py) and the [API integration tests](../backend/tests/test_api.py).

Pick one trade-off and explain the reasoning, implementation, and how you tested it. The advisory lock offers an example where a small local deployment benefits from simpler consistency guarantees.
