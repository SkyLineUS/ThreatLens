"use client";

import { apiFetch, sessionHeaders } from "./session-client";
import { useCanWrite } from "./auth-gate";
import Link from "next/link";
import { AlertSeverity, AlertSummary, Severity, label, ruleName, severities } from "./alerts/alert-ui";
import { useEffect, useState } from "react";
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

type SecurityEvent = {
  id: string;
  occurred_at: string;
  host: string;
  account: string | null;
  source_ip: string | null;
  category: string;
  outcome: "success" | "failure" | "observed";
};

type Overview = {
  total_events: number;
  monitored_devices: number;
  failed_authentications: number;
  events: SecurityEvent[];
  timeline: { hour: string; count: number; auth_successes: number; auth_failures: number }[];
  active_alerts: number;
  critical_alerts: number;
  severity_counts: Partial<Record<Severity, number>>;
  recent_alerts: AlertSummary[];
  recent_incidents: { id: string; title: string; created_at: string }[];
};

const scenarios = [
  ["normal", "Normal authentication", "Routine sign-ins across four workstations."],
  ["failed-logins", "Repeated failed logins", "A cluster of denied sign-ins on one host."],
  ["account-access", "Suspicious account access", "A successful sign-in follows repeated failures."],
  ["privilege-change", "Unexpected privilege change", "A privilege change follows a successful sign-in."],
  ["related-activity", "Related security activity", "Authentication, privilege and network policy events share an account and host."],
];

const formatter = new Intl.DateTimeFormat("en", {
  month: "short", day: "numeric", hour: "2-digit", minute: "2-digit",
  hourCycle: "h23", timeZone: "UTC",
});

function formatTime(timestamp: string) {
  return formatter.format(new Date(timestamp));
}

export default function Dashboard() {
  const canWrite = useCanWrite();
  const [activity, setActivity] = useState<"all" | "authentication">("all");
  const [hours, setHours] = useState("24");
  const [revision, setRevision] = useState(0);
  const [data, setData] = useState<Overview>();
  const [loadError, setLoadError] = useState("");
  const [pendingScenario, setPendingScenario] = useState("");
  const [simulationError, setSimulationError] = useState("");
  const [notice, setNotice] = useState("");

  useEffect(() => {
    const controller = new AbortController();
    apiFetch("/api/overview?" + new URLSearchParams({ hours }), { signal: controller.signal })
      .then(async (response) => {
        if (!response.ok) throw new Error("Could not load security events.");
        const overview: Overview = await response.json();
        if (!controller.signal.aborted) setData(overview);
      })
      .catch(() => {
        if (!controller.signal.aborted) setLoadError("Could not load security events. Check that the local API is running.");
      });
    return () => controller.abort();
  }, [hours, revision]);

  function refresh() {
    setLoadError("");
    setData(undefined);
    setRevision((current) => current + 1);
  }

  async function runScenario(scenario: string, label: string) {
    setPendingScenario(scenario);
    setSimulationError("");
    setNotice("");
    try {
      const result = await apiFetch("/api/simulations/" + scenario, {
        method: "POST", headers: sessionHeaders({ "X-ThreatLens-Simulation": "1" }),
      });
      if (!result.ok) throw new Error("Could not load the scenario.");
      const { inserted } = await result.json();
      setNotice(inserted ? `${label} added ${inserted} events.` : `${label} already loaded for this hour.`);
      refresh();
    } catch {
      setSimulationError("Could not load the scenario. Try again when the local API is available.");
    } finally {
      setPendingScenario("");
    }
  }

  return (
    <div className="overview-content">
        <header className="top overview-heading">
          <h1>Security overview</h1>
          <label className="range">Time range
            <select value={hours} onChange={(event) => { setData(undefined); setLoadError(""); setHours(event.target.value); }}>
              <option value="24">Last 24 hours</option>
              <option value="72">Last 3 days</option>
              <option value="168">Last 7 days</option>
            </select>
          </label>
        </header>

        {loadError && <div className="panel feedback" role="alert">{loadError} <button onClick={refresh}>Retry</button></div>}
        {!data && !loadError && <p className="muted" role="status">Loading security events…</p>}
        <div className="metrics overview-metrics" aria-busy={!data && !loadError}>
          <Metric label="Total security events" value={data?.total_events} />
          <Metric label="Failed authentications" value={data?.failed_authentications} emphasis />
          <Metric label="Monitored devices" value={data?.monitored_devices} />
          <Metric label="Active alerts" value={data?.active_alerts} />
          <Metric label="Active critical alerts" value={data?.critical_alerts} emphasis />
        </div>

        <div className="content-grid overview-stream">
          <section className="panel" aria-labelledby="timeline-title">
            <div className="panel-heading">
              <h2 id="timeline-title">Event activity</h2>
              <label className="range">Hourly · UTC
                <select value={activity} onChange={(event) => setActivity(event.target.value as typeof activity)}>
                  <option value="all">All events</option>
                  <option value="authentication">Authentication</option>
                </select>
              </label>
            </div>
            {!!data?.timeline.length && (<>
              <div className="chart" role="group" aria-label="Hourly security events">
                <ResponsiveContainer width="100%" height="100%" minWidth={0}>
                  <BarChart data={data.timeline} margin={{ top: 8, right: 12, bottom: 0, left: 0 }} accessibilityLayer>
                    <CartesianGrid vertical={false} stroke="var(--border)" strokeDasharray="2 4" />
                    <XAxis dataKey="hour" minTickGap={28} tickFormatter={formatTime} tick={{ fill: "var(--muted)", fontSize: 11 }} axisLine={false} tickLine={false}/>
                    <YAxis width={30} allowDecimals={false} tick={{ fill: "var(--muted)", fontSize: 11 }} axisLine={false} tickLine={false}/>
                    <Tooltip labelFormatter={(hour) => formatTime(String(hour)) + " UTC"} cursor={{ fill: "var(--surface)" }} contentStyle={{ background: "var(--panel)", border: "1px solid var(--control-border)" }} />
                    {activity === "all" ? (
                      <Bar dataKey="count" name="Events" fill="var(--accent)" maxBarSize={32} isAnimationActive={false}/>
                    ) : <>
                      <Legend />
                      <Bar dataKey="auth_successes" name="Successful" stackId="auth" fill="var(--accent)" maxBarSize={32} isAnimationActive={false}/>
                      <Bar dataKey="auth_failures" name="Failed" stackId="auth" fill="var(--chart-warm)" maxBarSize={32} isAnimationActive={false}/>
                    </>}
                  </BarChart>
                </ResponsiveContainer>
              </div>
              <details className="chart-data">
                <summary>View hourly event counts</summary>
                <div className="table-scroll" role="region" tabIndex={0} aria-label="Hourly event counts table">
                  <table>
                    <caption className="sr-only">Security events by hour in UTC</caption>
                    <thead><tr><th scope="col">Hour (UTC)</th><th scope="col">Events</th><th scope="col">Successful sign-ins</th><th scope="col">Failed sign-ins</th></tr></thead>
                    <tbody>{data.timeline.map((point) => (
                      <tr key={point.hour}><th scope="row"><time dateTime={point.hour}>{formatTime(point.hour)}</time></th><td>{point.count}</td><td>{point.auth_successes}</td><td>{point.auth_failures}</td></tr>
                    ))}</tbody>
                  </table>
                </div>
              </details>
            </>)}
            {data?.timeline.length === 0 && <div className="empty"><p>No events in this time range.</p>{canWrite && <a href="#simulation">Load a synthetic scenario</a>}</div>}
          </section>
          <section id="simulation" tabIndex={-1} className="panel simulation-panel" aria-labelledby="simulation-title">
            <div className="panel-heading"><h2 id="simulation-title">Simulation lab</h2></div>
            <p className="lab-info">{canWrite ? "Load synthetic events into the local workspace." : "An analyst or admin can load synthetic events."}</p>
            <div className="scenarios">
              {scenarios.map(([id, label, description]) => (
                <button key={id} disabled={!canWrite || !!pendingScenario} onClick={() => runScenario(id, label)}>
                  <span><strong>{label}</strong><small>{description}</small></span>
                  <span aria-hidden="true">{pendingScenario === id ? "…" : "↗"}</span>
                </button>
              ))}
            </div>
            <p className="notice" role="status">{notice}</p>
            {simulationError && <p className="feedback" role="alert">{simulationError}</p>}
          </section>
        </div>

        <div className="content-grid overview-queues">
          <section className="panel" aria-labelledby="recent-alerts-heading">
            <div className="panel-heading">
              <h2 id="recent-alerts-heading">Recent alerts</h2>
              <Link href="/alerts" className="back-link">Open alert queue</Link>
            </div>
            {data?.recent_alerts.length === 0 && <p className="table-empty muted">No alerts in this time range.</p>}
            {!!data?.recent_alerts.length && <ul className="dashboard-alerts">
              {data.recent_alerts.map((alert) => <li key={alert.id}>
                <div><Link className="back-link" href={`/alerts/${alert.id}`}>{ruleName(alert.rule)}</Link>
                  <small className="muted">{formatTime(alert.occurred_at)} UTC · {label(alert.status)}</small></div>
                <AlertSeverity severity={alert.severity} />
              </li>)}
            </ul>}
          </section>
          <section className="panel" aria-labelledby="severity-heading">
            <div className="panel-heading"><h2 id="severity-heading">Alert severity</h2></div>
            {data && <ul className="severity-breakdown">
              {severities.map((severity) => {
                const count = data.severity_counts[severity] ?? 0;
                const largest = Math.max(1, ...Object.values(data.severity_counts));
                return <li key={severity}>
                  <span>{label(severity)}</span>
                  <span className={`severity-track severity-${severity}`} aria-hidden="true">
                    <span style={{ width: `${100 * count / largest}%` }} />
                  </span>
                  <strong>{count}</strong>
                </li>;
              })}
            </ul>}
          </section>
          <section className="panel" aria-labelledby="recent-incidents-heading">
            <div className="panel-heading">
              <h2 id="recent-incidents-heading">Recent incidents</h2>
              <Link href="/incidents" className="back-link">View register</Link>
            </div>
            {data?.recent_incidents.length === 0 && <p className="table-empty muted">No incidents created in this time range.</p>}
            {!!data?.recent_incidents.length && <ul className="dashboard-alerts">
              {data.recent_incidents.map((incident) => <li key={incident.id}>
                <div><Link className="back-link" href={`/incidents/${incident.id}`}>{incident.title}</Link>
                <small className="muted"><time dateTime={incident.created_at}>{formatTime(incident.created_at)} UTC</time></small></div>
              </li>)}
            </ul>}
          </section>
        </div>
        <section id="events" className="panel events" aria-labelledby="events-title">
          <div className="panel-heading">
            <h2 id="events-title">Recent security events</h2>
            {data && <span className="muted">Showing {data.events.length} of {data.total_events}</span>}
          </div>
          {data?.events.length ? (
            <div className="table-scroll" role="region" aria-label="Recent events table" tabIndex={0}>
              <table>
                <thead><tr>{["Time (UTC)", "Category", "Host", "Account", "Source IP", "Outcome"].map((title) => <th key={title} scope="col">{title}</th>)}</tr></thead>
                <tbody>{data.events.map((event) => (
                  <tr key={event.id}>
                    <td><time dateTime={event.occurred_at}>{formatTime(event.occurred_at)}</time></td>
                    <td className="category">{event.category.replaceAll("_", " ")}</td>
                    <td>{event.host}</td><td>{event.account ?? "—"}</td><td className="mono">{event.source_ip ?? "—"}</td>
                    <td><span className={`outcome ${event.outcome}`}>{event.outcome}</span></td>
                  </tr>
                ))}</tbody>
              </table>
            </div>
          ) : data && <p className="table-empty muted">No recent events.</p>}
        </section>
    </div>
  );
}

function Metric({ label, value, emphasis }: { label: string; value?: number; emphasis?: boolean }) {
  return <div className="panel metric"><p>{label}</p><strong className={emphasis && value ? "warning" : undefined}>{value?.toLocaleString() ?? "—"}</strong></div>;
}
