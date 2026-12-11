"use client";

import { useEffect, useState } from "react";
import { alertTime, readJson } from "../alerts/alert-ui";
import { useSession } from "../auth-gate";

type Entry = { id: number; actor: string | null; action: string; target: string; status: number; recorded_at: string };
const limit = 25;

export default function AuditPage() {
  const session = useSession();
  const [rows, setRows] = useState<Entry[]>([]);
  const [more, setMore] = useState(false);
  const [error, setError] = useState("");
  const [pending, setPending] = useState(false);
  const [cursor, setCursor] = useState<number>();
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    if (session?.role !== "admin") return;
    const controller = new AbortController();
    const params = new URLSearchParams({ limit: String(limit + 1) });
    if (cursor) params.set("before", String(cursor));
    readJson<Entry[]>("/api/auth/audit?" + params, { signal: controller.signal })
      .then((items) => {
        if (controller.signal.aborted) return;
        setRows((previous) => cursor ? [...previous, ...items.slice(0, limit)] : items.slice(0, limit));
        setMore(items.length > limit);
        setPending(false);
      })
      .catch(() => { if (!controller.signal.aborted) { setError("Could not load the security audit."); setPending(false); } });
    return () => controller.abort();
  }, [cursor, attempt, session?.role]);

  return <div className="log-workspace">
    <h1>Security audit</h1>
    {session?.role !== "admin" ? <p role="alert">The security audit requires an admin account.</p> :
      <section className="panel" aria-label="Security audit records">
        {error && <div className="feedback" role="alert">{error} <button onClick={() => {
          setError(""); setPending(true); setAttempt((count) => count + 1);
        }}>Retry</button></div>}
        {rows.length === 0 && !error && <p className="table-empty muted" role="status">Loading audit records…</p>}
        {rows.length > 0 && <div className="table-scroll" role="region" aria-label="Security audit table" tabIndex={0}>
          <table>
            <thead><tr>{["Recorded", "Actor", "Action", "Target", "HTTP status"].map((value) =>
              <th key={value} scope="col">{value}</th>)}</tr></thead>
            <tbody>{rows.map((row) => <tr key={row.id}>
              <td>{alertTime(row.recorded_at)}</td><td>{row.actor ?? "Unauthenticated"}</td>
              <td>{row.action}</td><td>{row.target}</td><td>{row.status || "—"}</td>
            </tr>)}</tbody>
          </table>
        </div>}
        {more && <div className="log-form"><button disabled={pending} onClick={() => {
          setError(""); setPending(true); setCursor(rows.at(-1)?.id);
        }}>Load older records</button></div>}
      </section>}
  </div>;
}
