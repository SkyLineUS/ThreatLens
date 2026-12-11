"use client";

import { useCanWrite } from "../../auth-gate";
import Link from "next/link";
import SecurityAnalyst from "../../security-analyst";
import { FormEvent, use, useEffect, useState } from "react";
import { AlertSeverity, AlertSummary, alertTime, label, readJson, ruleName, writeJson } from "../../alerts/alert-ui";

type Evidence = {
  id: string;
  occurred_at: string;
  host: string;
  account: string | null;
  source_ip: string | null;
  category: string;
  outcome: string;
  relation: "alert_evidence" | "correlated";
  alert_ids: string[];
};
type Entry = { id: string; kind: "finding" | "remediation"; body: string; recorded_at: string; completed_at: string | null };
type Timeline = { occurred_at: string; kind: string; reference_id: string; description: string };
type Incident = {
  id: string;
  title: string;
  created_at: string;
  alerts: AlertSummary[];
  evidence: Evidence[];
  entries: Entry[];
  timeline: Timeline[];
};

export default function IncidentPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = use(params);
  return <Investigation id={id} key={id} />;
}

function Investigation({ id }: { id: string }) {
  const canWrite = useCanWrite();
  const endpoint = "/api/incidents/" + encodeURIComponent(id);
  const [incident, setIncident] = useState<Incident>();
  const [available, setAvailable] = useState<AlertSummary[]>([]);
  const [more, setMore] = useState(false);
  const [entry, setEntry] = useState("");
  const [kind, setKind] = useState<Entry["kind"]>("finding");
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [candidateError, setCandidateError] = useState("");
  const [notice, setNotice] = useState("");
  const [attempt, setAttempt] = useState(0);
  const candidatePageSize = 25;

  useEffect(() => {
    const controller = new AbortController();
    readJson<Incident>(endpoint, { signal: controller.signal })
      .then((data) => { if (!controller.signal.aborted) { setIncident(data); setLoading(false); } })
      .catch((failure: Error) => {
        if (!controller.signal.aborted) { setError(failure.message); setLoading(false); }
      });
    return () => controller.abort();
  }, [endpoint, attempt]);

  useEffect(() => {
    if (!canWrite) return;
    const controller = new AbortController();
    readJson<AlertSummary[]>(`/api/detections?unlinked=true&limit=${candidatePageSize + 1}`, { signal: controller.signal })
      .then((data) => {
        if (!controller.signal.aborted) {
          setAvailable(data.slice(0, candidatePageSize));
          setMore(data.length > candidatePageSize);
          setCandidateError("");
        }
      })
      .catch(() => {
        if (!controller.signal.aborted) setCandidateError("Could not load available alerts.");
      });
    return () => controller.abort();
  }, [attempt, canWrite]);

  function refresh() {
    setLoading(true);
    setError("");
    setAttempt((current) => current + 1);
  }

  async function mutate(action: () => Promise<unknown>, success: string, after?: () => void) {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await action();
      after?.();
      setNotice(success);
      refresh();
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : "Could not update this incident.");
    } finally {
      setBusy(false);
    }
  }

  function attach(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const alert = new FormData(event.currentTarget).get("alert_id");
    void mutate(() => writeJson(endpoint + "/alerts", { alert_id: alert }), "Alert linked.");
  }

  async function loadCandidates() {
    setBusy(true);
    try {
      const data = await readJson<AlertSummary[]>(
        `/api/detections?unlinked=true&limit=${candidatePageSize + 1}&offset=${available.length}`,
      );
      setAvailable((items) => [...new Map([...items, ...data.slice(0, candidatePageSize)].map((item) => [item.id, item])).values()]);
      setMore(data.length > candidatePageSize);
    } catch {
      setCandidateError("Could not load more alerts.");
    } finally {
      setBusy(false);
    }
  }

  function saveEntry(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void mutate(() => writeJson(endpoint + "/entries", { kind, body: entry }),
      kind === "finding" ? "Finding recorded." : "Remediation action recorded.", () => setEntry(""));
  }

  return <div className="log-workspace">
    <Link className="back-link" href="/incidents">← Incidents</Link>
    <div className="top"><h1>{incident?.title ?? "Incident investigation"}</h1>
      {incident && <a className="back-link report-link" href={endpoint + "/report"} download>Download report</a>}
    </div>
    {notice && <p className="notice" role="status">{notice}</p>}
    {error && <div className="panel feedback" role="alert">{error} <button onClick={refresh}>Reload incident</button></div>}
    {loading && <p className="muted" role="status">Loading incident…</p>}
    {incident && <>
      {canWrite && <SecurityAnalyst endpoint={endpoint + "/analyst"} evidence={incident.evidence.map((event) => ({
        id: event.id, label: `${label(event.category)} · ${alertTime(event.occurred_at)} · ${event.id.slice(0, 8)}`,
      }))} />}
      <section className="panel" aria-labelledby="incident-alerts">
        <div className="panel-heading"><h2 id="incident-alerts">Linked alerts</h2><time className="muted" dateTime={incident.created_at}>{alertTime(incident.created_at)}</time></div>
        <ul className="dashboard-alerts">{incident.alerts.map((alert) => <li key={alert.id}>
          <div><Link className="back-link" href={`/alerts/${alert.id}`}>{ruleName(alert.rule)}</Link>
            <small className="muted">{label(alert.status)} · {alert.assignee ?? "Unassigned"}</small></div>
          <AlertSeverity severity={alert.severity} />
        </li>)}</ul>
        {candidateError && <p className="feedback" role="alert">{candidateError} <button onClick={refresh}>Retry</button></p>}
        {canWrite && <form className="log-form" onSubmit={attach}>
          <label>Related alert<select name="alert_id" defaultValue="" required>
            <option value="" disabled>{available.length ? "Select an alert" : "No unlinked alerts available"}</option>
            {available.map((alert) => <option key={alert.id} value={alert.id}>{ruleName(alert.rule)} · {alertTime(alert.occurred_at)} · {alert.id.slice(0, 8)}</option>)}
          </select></label>
          <button disabled={busy || loading || !available.length}>Link alert</button>
          {more && <button type="button" disabled={busy || loading} onClick={loadCandidates}>Load more alerts</button>}
        </form>}
      </section>
      <section className="panel" aria-labelledby="incident-evidence">
        <div className="panel-heading"><h2 id="incident-evidence">Linked evidence</h2><span className="muted">{incident.evidence.length} events</span></div>
        {incident.evidence.length === 0 && <p className="table-empty muted">No related events.</p>}
        {!!incident.evidence.length && <div className="table-scroll" role="region" aria-label="Incident evidence" tabIndex={0}>
          <table><thead><tr>{["Time", "Event", "Host", "Account", "Source", "Relationship"].map((column) => <th key={column} scope="col">{column}</th>)}</tr></thead>
            <tbody>{incident.evidence.map((event) => <tr key={event.id} id={`event-${event.id}`}>
              <td>{alertTime(event.occurred_at)}</td><td>{label(event.category)} · {label(event.outcome)}</td>
              <td>{event.host}</td><td>{event.account ?? "—"}</td><td>{event.source_ip ?? "—"}</td>
              <td>{label(event.relation)}{event.alert_ids.length > 0 && ` (${event.alert_ids.length})`}</td>
            </tr>)}</tbody></table>
        </div>}
      </section>
      <section className="panel" aria-labelledby="incident-findings">
        <div className="panel-heading"><h2 id="incident-findings">Findings and remediation</h2></div>
        {incident.entries.length === 0 && <p className="table-empty muted">No findings or remediation actions recorded.</p>}
        <ul className="audit-list">{incident.entries.map((item) => <li id={`entry-${item.id}`} key={item.id}>
          <div><strong>{label(item.kind)}</strong><span className="muted">{alertTime(item.recorded_at)}</span></div>
          <p className="note-content">{item.body}</p>
          {item.kind === "remediation" && (item.completed_at
            ? <p className="muted">Completed {alertTime(item.completed_at)}</p>
            : canWrite && <button className="back-link" disabled={busy || loading} onClick={() => void mutate(
                () => writeJson(endpoint + "/remediation/" + item.id, {}, "PATCH"), "Remediation completed.",
              )}>Mark complete</button>)}
        </li>)}</ul>
        {canWrite && <form className="log-form note-form" onSubmit={saveEntry}>
          <label>Entry type<select value={kind} onChange={(event) => setKind(event.target.value as Entry["kind"])}>
            <option value="finding">Finding</option><option value="remediation">Remediation action</option>
          </select></label>
          <label>Details<textarea required maxLength={4000} rows={3} value={entry} onChange={(event) => setEntry(event.target.value)} /></label>
          <button disabled={busy || loading || !entry.trim()}>Record entry</button>
        </form>}
      </section>
      <section className="panel" aria-labelledby="incident-timeline">
        <div className="panel-heading"><h2 id="incident-timeline">Investigation timeline</h2><span className="muted">Oldest first</span></div>
        <ol className="audit-list">{incident.timeline.map((item) => <li key={item.kind + item.reference_id}>
          <div><strong>{label(item.kind)}</strong><time className="muted" dateTime={item.occurred_at}>{alertTime(item.occurred_at)}</time></div>
          {item.kind === "alert_linked" ? <Link className="back-link" href={`/alerts/${item.reference_id}`}>{item.description}</Link>
            : item.kind === "event" ? <a className="back-link" href={`#event-${item.reference_id}`}>{item.description}</a>
            : <p className="note-content">{item.description}</p>}
        </li>)}</ol>
      </section>
    </>}
  </div>;
}
