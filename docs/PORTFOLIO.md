# ThreatLens portfolio description

## Project blurb

ThreatLens is a local security information and event management (SIEM) application that turns authentication and security logs into alerts, evidence timelines, and incident reports. An analyst can import Linux, Windows Security XML, JSON, or CSV logs, investigate detections, record decisions, and follow remediation through completion. Built-in simulations make the full workflow demoable offline with synthetic data.

## Résumé bullet

- Built ThreatLens, a full-stack SIEM prototype with Next.js, FastAPI, and PostgreSQL. Implemented normalized log ingestion with replay deduplication, six deterministic detection rules, and an evidence-linked incident workflow with role-based permissions and audit history.

## Project page copy

ThreatLens follows the work of a security analyst from first signal to investigation handoff. It normalizes events from four export formats, correlates authentication, privilege, and network observations, and gives each detection a severity, supporting records, and possible benign explanations. Analysts can triage alerts, assemble incident timelines, and export reports and operational metrics.

The core workflow runs offline. The built-in analyst summarizes local evidence and suggests defensive investigation steps. Optional OpenAI prioritization receives redacted metadata and returns bounded evidence selections. Optional AlienVault OTX lookups enrich public indicators with cached, attributed results.

**Stack** · Next.js, TypeScript, Tailwind CSS, Recharts, FastAPI, PostgreSQL, Docker Compose, and Pytest.

**Best walkthrough** · Load related synthetic activity, review a successful login after failures, record a finding and remediation in an incident, then download the report.
