"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { alertTime, readJson } from "../alerts/alert-ui";

type IncidentSummary = { id: string; title: string; created_at: string };
const pageSize = 25;

export default function IncidentList() {
  const [incidents, setIncidents] = useState<IncidentSummary[]>();
  const [error, setError] = useState("");
  const [page, setPage] = useState(0);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    const query = new URLSearchParams({ limit: String(pageSize + 1), offset: String(pageSize * page) });
    readJson<IncidentSummary[]>("/api/incidents?" + query, { signal: controller.signal })
      .then((items) => { if (!controller.signal.aborted) setIncidents(items); })
      .catch(() => { if (!controller.signal.aborted) setError("Could not load incidents."); });
    return () => controller.abort();
  }, [page, attempt]);

  function changePage(next: number) {
    setIncidents(undefined);
    setError("");
    setPage(next);
  }

  return <div className="log-workspace">
    <div className="top"><h1>Incidents</h1><div className="report-actions"><Link className="back-link" href="/alerts">Open alert queue</Link><Link className="back-link" href="/reports">Export incident register</Link></div></div>
    <section className="panel" aria-label="Incident register">
      {error && <div className="feedback" role="alert">{error} <button onClick={() => { setError(""); setAttempt(attempt + 1); }}>Retry</button></div>}
      {!incidents && !error && <p className="table-empty muted" role="status">Loading incidents…</p>}
      {incidents?.length === 0 && <p className="table-empty muted">No incidents yet. Open an alert to start an investigation.</p>}
      {!!incidents?.length && <div className="table-scroll" role="region" aria-label="Incidents table" tabIndex={0}>
        <table>
          <thead><tr><th scope="col">Incident</th><th scope="col">Created</th></tr></thead>
          <tbody>{incidents.slice(0, pageSize).map((incident) =>
            <tr key={incident.id}><td><Link className="back-link" href={`/incidents/${incident.id}`}>{incident.title}</Link></td>
              <td>{alertTime(incident.created_at)}</td></tr>
          )}</tbody>
        </table>
      </div>}
      <div className="log-form">
        <button disabled={!page} onClick={() => changePage(page - 1)}>Previous</button>
        <span className="muted">Page {page + 1}</span>
        <button disabled={!incidents || incidents.length <= pageSize} onClick={() => changePage(page + 1)}>Next</button>
      </div>
    </section>
  </div>;
}
