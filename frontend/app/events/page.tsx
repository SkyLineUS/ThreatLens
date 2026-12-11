"use client";

import { apiFetch, sessionHeaders } from "../session-client";
import { useCanWrite } from "../auth-gate";
import Link from "next/link";
import { FormEvent, useEffect, useState } from "react";

const sources = {
  "linux-auth": "Linux authentication",
  "windows-security": "Windows Security XML",
  json: "JSON",
  csv: "CSV",
};

type Source = keyof typeof sources;
type Event = {
  id: string;
  occurred_at: string;
  host: string;
  account: string | null;
  source_ip: string | null;
  category: string;
  outcome: string;
  source_format: Source | null;
  source_ref: string | null;
  scenario: string | null;
};
type EventPage = { events: Event[]; has_more: boolean };
const pageSize = 25;
const utc = (stamp: string) => stamp.replace("T", " ").replace(/Z$/, " UTC");

export default function LogManagement() {
  const canWrite = useCanWrite();
  const [format, setFormat] = useState<Source>("linux-auth");
  const [notice, setNotice] = useState("");
  const [uploadError, setUploadError] = useState("");
  const [uploading, setUploading] = useState(false);
  const [criteria, setCriteria] = useState("sort=time&direction=desc");
  const [page, setPage] = useState(0);
  const [revision, setRevision] = useState(0);
  const [result, setResult] = useState<EventPage>();
  const [loadError, setLoadError] = useState("");
  const [selected, setSelected] = useState<Event>();

  useEffect(() => {
    const abort = new AbortController();
    const params = new URLSearchParams(criteria);
    params.set("offset", String(page * pageSize));
    params.set("limit", String(pageSize));
    apiFetch("/api/events?" + params, { signal: abort.signal })
      .then(async (response) => {
        if (!response.ok) throw new Error();
        const data = await response.json();
        if (!abort.signal.aborted) setResult(data);
      })
      .catch(() => {
        if (!abort.signal.aborted) setLoadError("Could not load security events.");
      });
    return () => abort.abort();
  }, [criteria, page, revision]);

  function reload() {
    setLoadError("");
    setResult(undefined);
    setSelected(undefined);
    setRevision((value) => value + 1);
  }

  async function upload(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const file = form.get("file");
    if (!(file instanceof File) || !file.size || file.size > 2 * 1024 * 1024) {
      setUploadError("Select a nonempty file no larger than 2 MiB.");
      setNotice("");
      return;
    }
    const params = new URLSearchParams();
    const year = form.get("year");
    if (format === "linux-auth" && year) params.set("year", String(year));
    setUploading(true);
    setNotice("");
    setUploadError("");
    try {
      const response = await apiFetch("/api/imports/" + format + "?" + params, {
        method: "POST",
        body: file,
        headers: sessionHeaders({ "Content-Type": "application/octet-stream", "X-ThreatLens-Import": "1" }),
      });
      const data = await response.json();
      if (!response.ok) {
        throw new Error(typeof data.detail === "string" ? data.detail : "The import was rejected.");
      }
      setNotice(`${data.inserted} imported, ${data.duplicates} duplicates, ${data.skipped} skipped.`);
      setPage(0);
      reload();
    } catch (error) {
      setUploadError(error instanceof Error ? error.message : "Could not import the file.");
    } finally {
      setUploading(false);
    }
  }

  function search(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const params = new URLSearchParams();
    for (const [name, value] of new FormData(event.currentTarget)) {
      if (typeof value === "string" && value.trim()) params.set(name, value.trim());
    }
    setCriteria(params.toString());
    setPage(0);
    reload();
  }

  return (
    <div className="log-workspace">
      <header className="top"><h1>Log management</h1></header>
      {canWrite && <section className="panel" aria-labelledby="import-title">
        <div className="panel-heading"><h2 id="import-title">Import security logs</h2></div>
        <form className="log-form" onSubmit={upload}>
          <label>Format
            <select value={format} onChange={(event) => setFormat(event.target.value as Source)}>
              {Object.entries(sources).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
            </select>
          </label>
          <label>Local file <input name="file" type="file" required /></label>
          {format === "linux-auth" && <label>Syslog year <input name="year" type="number" min={1} max={9999} placeholder="For logs without a year" /></label>}
          <button disabled={uploading}>{uploading ? "Importing…" : "Import file"}</button>
        </form>
        <p className="lab-info">Up to 2 MiB and 5,000 records. Use synthetic or sanitized data in this local preview.</p>
        {notice && <p className="notice" role="status">{notice}</p>}
        {uploadError && <p className="feedback" role="alert">{uploadError}</p>}
      </section>}
      <section className="panel events" aria-labelledby="browse-title">
        <div className="panel-heading"><h2 id="browse-title">Browse security events</h2></div>
        <form className="log-form" onSubmit={search}>
          <label>Search <input name="q" type="search" maxLength={200} placeholder="Host, account, IP or category" /></label>
          <label>Source
            <select name="source">
              <option value="">All sources</option><option value="simulation">Simulation</option>
              {Object.entries(sources).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
            </select>
          </label>
          <label>Outcome
            <select name="outcome"><option value="">All outcomes</option><option>success</option><option>failure</option><option>observed</option></select>
          </label>
          <label>Sort
            <select name="sort"><option value="time">Time</option><option value="host">Host</option><option value="category">Category</option><option value="outcome">Outcome</option></select>
          </label>
          <label>Direction
            <select name="direction"><option value="desc">Descending</option><option value="asc">Ascending</option></select>
          </label>
          <button>Apply</button>
        </form>
        {loadError ? <p className="feedback" role="alert">{loadError} <button onClick={reload}>Retry</button></p>
          : !result ? <p className="table-empty muted" role="status">Loading security events…</p>
          : !result.events.length ? <p className="table-empty muted">No matching events.</p>
          : <div className="table-scroll" role="region" aria-label="Security event results" tabIndex={0}>
              <table>
                <thead><tr>{["Time (UTC)", "Host", "Category", "Outcome", "Details"].map((name) => <th key={name} scope="col">{name}</th>)}</tr></thead>
                <tbody>{result.events.map((record) => (
                  <tr key={record.id}>
                    <td><time dateTime={record.occurred_at}>{utc(record.occurred_at)}</time></td>
                    <td>{record.host}</td><td className="category">{record.category.replaceAll("_", " ")}</td>
                    <td><span className={`outcome ${record.outcome}`}>{record.outcome}</span></td>
                    <td><button className="back-link" aria-label={`View event on ${record.host} at ${utc(record.occurred_at)}`} aria-expanded={selected?.id === record.id} aria-controls={selected?.id === record.id ? "event-details" : undefined} onClick={() => setSelected(selected?.id === record.id ? undefined : record)}>View event</button></td>
                  </tr>
                ))}</tbody>
              </table>
            </div>}
        <div className="log-form">
          <button disabled={page === 0 || !result} onClick={() => { reload(); setPage(page - 1); }}>Previous</button>
          <span className="muted">Page {page + 1}</span>
          <button disabled={!result?.has_more} onClick={() => { reload(); setPage(page + 1); }}>Next</button>
        </div>
      </section>
      {selected && <section className="panel" tabIndex={-1} id="event-details" aria-labelledby="details-title">
        <div className="panel-heading"><h2 id="details-title">Event details</h2><button className="back-link" onClick={() => setSelected(undefined)}>Close</button></div>
        <dl className="log-details">
          {Object.entries({
            "Event ID": selected.id, "Time": utc(selected.occurred_at), "Host": selected.host,
            "Category": selected.category, "Outcome": selected.outcome, "Account": selected.account,
            "Source IP": selected.source_ip, "Source": selected.source_format ? sources[selected.source_format] : selected.scenario,
            "Source reference": selected.source_ref,
          }).map(([name, value]) => <div key={name}><dt>{name}</dt><dd>{value ?? "—"}</dd></div>)}
        </dl>
      </section>}
    </div>
  );
}
