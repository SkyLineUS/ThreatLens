"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { AlertSeverity, AlertSummary, alertTime, label, readJson, ruleName, severities, statuses } from "./alert-ui";

const pageSize = 25;

export default function AlertsPage() {
  const [status, setStatus] = useState("");
  const [severity, setSeverity] = useState("");
  const [page, setPage] = useState(0);
  const [alerts, setAlerts] = useState<AlertSummary[]>();
  const [error, setError] = useState("");
  const [refresh, setRefresh] = useState(0);

  useEffect(() => {
    const abort = new AbortController();
    const params = new URLSearchParams({ limit: String(pageSize + 1), offset: String(page * pageSize) });
    if (status) params.set("status", status);
    if (severity) params.set("severity", severity);
    readJson<AlertSummary[]>("/api/detections?" + params, { signal: abort.signal })
      .then((items) => { if (!abort.signal.aborted) setAlerts(items); })
      .catch(() => { if (!abort.signal.aborted) setError("Could not load alerts."); });
    return () => abort.abort();
  }, [status, severity, page, refresh]);

  function clearResult() {
    setAlerts(undefined);
    setError("");
  }

  return (
    <div className="log-workspace">
      <h1>Alert queue</h1>
      <section className="panel" aria-label="Alert results">
        <div className="log-form">
          <label>Status
            <select value={status} onChange={(event) => { clearResult(); setPage(0); setStatus(event.target.value); }}>
              <option value="">All statuses</option>{statuses.map((value) => <option key={value} value={value}>{label(value)}</option>)}
            </select>
          </label>
          <label>Severity
            <select value={severity} onChange={(event) => { clearResult(); setPage(0); setSeverity(event.target.value); }}>
              <option value="">All severities</option>{severities.map((value) => <option key={value} value={value}>{label(value)}</option>)}
            </select>
          </label>
        </div>
        {error && <div className="feedback" role="alert">{error} <button onClick={() => { clearResult(); setRefresh(refresh + 1); }}>Retry</button></div>}
        {!alerts && !error && <p className="table-empty muted" role="status">Loading alerts…</p>}
        {alerts?.length === 0 && <p className="table-empty muted">No alerts match these filters.</p>}
        {!!alerts?.length && <div className="table-scroll" role="region" aria-label="Alerts table" tabIndex={0}>
          <table>
            <thead><tr>{["Alert", "Severity", "Status", "Assignee", "Event time"].map((column) => <th key={column} scope="col">{column}</th>)}</tr></thead>
            <tbody>{alerts.slice(0, pageSize).map((alert) => <tr key={alert.id}>
              <td><Link className="back-link" href={`/alerts/${alert.id}`}>{ruleName(alert.rule)}</Link></td>
              <td><AlertSeverity severity={alert.severity} /></td><td>{label(alert.status)}</td>
              <td>{alert.assignee ?? "Unassigned"}</td><td>{alertTime(alert.occurred_at)}</td>
            </tr>)}</tbody>
          </table>
        </div>}
        <div className="log-form">
          <button disabled={!page || (!alerts && !error)} onClick={() => { clearResult(); setPage(page - 1); }}>Previous</button>
          <span className="muted">Page {page + 1}</span>
          <button disabled={!alerts || alerts.length <= pageSize} onClick={() => { clearResult(); setPage(page + 1); }}>Next</button>
        </div>
      </section>
    </div>
  );
}
