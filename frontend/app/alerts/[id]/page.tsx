"use client";

import { useCanWrite } from "../../auth-gate";
import Link from "next/link";
import SecurityAnalyst from "../../security-analyst";
import { FormEvent, use, useEffect, useState } from "react";
import { AlertSeverity, AlertSummary, alertTime, label, readJson, ruleName, Status, statuses, writeJson } from "../alert-ui";

type Alert = AlertSummary & {
  revision: number;
  evidence_ids: string[];
  explanation: string;
  false_positive: string;
  anchor_event_id: string;
  incident_id: string | null;
};

type Assignment = { status: Status; assignee: string | null };
type Audit = { id: number; recorded_at: string; actor: string } & (
  | { action: "created"; details: { status: Status } }
  | { action: "triage_updated"; details: { before: Assignment; after: Assignment } }
  | { action: "note_added"; details: { note: string } }
);

type Evidence = {
  occurred_at: string;
  host: string;
  account: string | null;
  source_ip: string | null;
  category: string;
  outcome: string;
};

const historyPage = 25;

export default function AlertPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = use(params);
  return <AlertDetail key={id} id={id} />;
}

function AlertDetail({ id }: { id: string }) {
  const canWrite = useCanWrite();
  const endpoint = "/api/detections/" + encodeURIComponent(id);
  const [alert, setAlert] = useState<Alert>();
  const [history, setHistory] = useState<Audit[]>([]);
  const [hasOlder, setHasOlder] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [refresh, setRefresh] = useState(0);
  const [note, setNote] = useState("");

  useEffect(() => {
    const abort = new AbortController();
    const options = { signal: abort.signal };
    Promise.all([
      readJson<Alert>(endpoint, options),
      readJson<Audit[]>(endpoint + "/history?limit=" + (historyPage + 1), options),
    ]).then(([current, entries]) => {
      if (abort.signal.aborted) return;
      setAlert(current);
      setHistory(entries.slice(0, historyPage));
      setHasOlder(entries.length > historyPage);
      setLoading(false);
    }).catch((failure: Error) => {
      if (!abort.signal.aborted) { setError(failure.message); setLoading(false); }
    });
    return () => abort.abort();
  }, [endpoint, refresh]);

  function reload() {
    setError("");
    setLoading(true);
    setAlert(undefined);
    setRefresh((value) => value + 1);
  }

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!alert) return;
    const form = new FormData(event.currentTarget);
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await writeJson<Alert>(endpoint, {
        status: form.get("status"), assignee: String(form.get("assignee")).trim() || null,
        revision: alert.revision,
      }, "PATCH");
      setNotice("Triage saved.");
      reload();
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : "Could not save triage.");
    } finally {
      setBusy(false);
    }
  }

  async function addNote(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const entry = await writeJson<Audit>(endpoint + "/notes", { note });
      setHistory((items) => [entry, ...items]);
      setNote("");
      setNotice("Investigation note added.");
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : "Could not save the note.");
    } finally {
      setBusy(false);
    }
  }

  async function loadOlder() {
    setBusy(true);
    setError("");
    try {
      const cursor = history.at(-1)?.id;
      const entries = await readJson<Audit[]>(endpoint + `/history?limit=${historyPage + 1}&before=${cursor}`);
      setHistory((items) => [...items, ...entries.slice(0, historyPage)]);
      setHasOlder(entries.length > historyPage);
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : "Could not load earlier audit entries.");
    } finally {
      setBusy(false);
    }
  }

  return <div className="log-workspace">
    <Link href="/alerts" className="back-link">← Alert queue</Link>
    <h1>{alert ? ruleName(alert.rule) : "Alert details"}</h1>
    {loading && <p className="muted" role="status">Loading alert…</p>}
    {error && <div className="panel feedback" role="alert">{error} <button disabled={busy} onClick={reload}>Reload alert</button></div>}
    {notice && <p className="notice" role="status">{notice}</p>}
    {alert && <>
      <section className="panel" aria-labelledby="triage-heading">
        <div className="panel-heading"><h2 id="triage-heading">Triage</h2><AlertSeverity severity={alert.severity} /></div>
        <div className="alert-description">
          <time dateTime={alert.occurred_at} className="muted">{alertTime(alert.occurred_at)}</time>
          <p>{alert.explanation}</p>
          <p className="muted">{alert.false_positive}</p>
        </div>
        {canWrite ? <form className="log-form" onSubmit={save}>
          <label>Status<select name="status" defaultValue={alert.status}>
            {statuses.map((status) => <option value={status} key={status}>{label(status)}</option>)}
          </select></label>
          <label>Assignee<input name="assignee" defaultValue={alert.assignee ?? ""} maxLength={120} placeholder="Unassigned" /></label>
          <button disabled={busy}>Save triage</button>
        </form> : <p className="table-empty muted">{label(alert.status)} · {alert.assignee ?? "Unassigned"}</p>}
      </section>
      <CreateIncident alert={alert} />
      {canWrite && <SecurityAnalyst endpoint={endpoint + "/analyst"} evidence={alert.evidence_ids.map((eventId, index) => ({
        id: eventId, label: `Event ${index + 1}${eventId === alert.anchor_event_id ? " · Alert trigger" : ""}`,
      }))} />}
      <section className="panel" aria-labelledby="evidence-heading">
        <div className="panel-heading"><h2 id="evidence-heading">Linked evidence</h2><span className="muted">{alert.evidence_ids.length} events</span></div>
        <ul className="evidence-list">{alert.evidence_ids.map((eventId, index) =>
          <li key={eventId} id={`event-${eventId}`}><EvidenceRow id={eventId} index={index} anchor={eventId === alert.anchor_event_id} /></li>
        )}</ul>
      </section>
      {canWrite && <section className="panel" aria-labelledby="note-heading">
        <div className="panel-heading"><h2 id="note-heading">Investigation notes</h2></div>
        <form className="log-form note-form" onSubmit={addNote}>
          <label>New note<textarea required maxLength={4000} rows={3} value={note} onChange={(event) => setNote(event.target.value)} /></label>
          <button disabled={busy || !note.trim()}>Add note</button>
        </form>
      </section>}
      <section className="panel" aria-labelledby="history-heading">
        <div className="panel-heading"><h2 id="history-heading">Audit history</h2></div>
        {history.length === 0 && <p className="table-empty muted">No audit entries yet.</p>}
        <ol className="audit-list">{history.map((entry) => <li key={entry.id}>
          <div><strong>{label(entry.action)}</strong><span className="muted">{entry.actor} · {alertTime(entry.recorded_at)}</span></div>
          {entry.action === "note_added" && <p className="note-content">{entry.details.note}</p>}
          {entry.action === "triage_updated" && <p>
            {label(entry.details.before.status)} → {label(entry.details.after.status)} · {entry.details.before.assignee ?? "Unassigned"} → {entry.details.after.assignee ?? "Unassigned"}
          </p>}
        </li>)}</ol>
        {hasOlder && <div className="log-form"><button disabled={busy} onClick={loadOlder}>Load older entries</button></div>}
      </section>
    </>}
  </div>;
}

function EvidenceRow({ id, index, anchor }: { id: string; index: number; anchor: boolean }) {
  const [event, setEvent] = useState<Evidence>();
  const [error, setError] = useState(false);
  const [loading, setLoading] = useState(false);

  async function load() {
    if (event || loading) return;
    setLoading(true);
    setError(false);
    try {
      setEvent(await readJson<Evidence>("/api/events/" + id));
    } catch {
      setError(true);
    } finally {
      setLoading(false);
    }
  }

  return <details onToggle={(event) => { if (event.currentTarget.open) void load(); }}>
    <summary>Event {index + 1}{anchor && " · Alert trigger"}</summary>
    {loading && <p className="muted" role="status">Loading event…</p>}
    {error && <p role="alert">Could not load event. <button className="back-link" onClick={load}>Retry</button></p>}
    {event && <dl className="log-details">
      {Object.entries({
        "Event ID": id, "Time": alertTime(event.occurred_at), "Host": event.host,
        "Account": event.account, "Source IP": event.source_ip,
        "Category": label(event.category), "Outcome": label(event.outcome),
      }).map(([name, value]) => <div key={name}><dt>{name}</dt><dd>{value ?? "—"}</dd></div>)}
    </dl>}
  </details>;
}


function CreateIncident({ alert }: { alert: Alert }) {
  const canWrite = useCanWrite();
  const [linked, setLinked] = useState(alert.incident_id);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const title = new FormData(event.currentTarget).get("title");
    setPending(true);
    setError("");
    try {
      const incident = await writeJson<{ id: string }>("/api/incidents", { alert_id: alert.id, title });
      setLinked(incident.id);
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : "Could not create an incident.");
    } finally {
      setPending(false);
    }
  }

  if (!canWrite && !linked) return null;
  return <section className="panel" aria-labelledby="incident-heading">
    <div className="panel-heading"><h2 id="incident-heading">Incident</h2>
      {linked && <Link className="back-link" href={`/incidents/${linked}`}>Open linked incident</Link>}
    </div>
    {!linked && <form className="log-form" onSubmit={submit}>
      <label>Incident title<input name="title" required maxLength={120} defaultValue={ruleName(alert.rule)} /></label>
      <button disabled={pending}>{pending ? "Creating…" : "Create incident"}</button>
    </form>}
    {error && <p className="feedback" role="alert">{error}</p>}
  </section>;
}
