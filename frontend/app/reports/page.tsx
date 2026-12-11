"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { alertTime, readJson, ruleName } from "../alerts/alert-ui";

type RuleMetrics = {
  rule: string;
  detections: number;
  active: number;
  resolved: number;
  false_positive: number;
  detection_samples: number;
  mean_detection_minutes: number | null;
  resolution_samples: number;
  mean_resolution_minutes: number | null;
};

type Metrics = Omit<RuleMetrics, "rule"> & {
  start: string;
  end: string;
  resolution_rate: number | null;
  resolved_transitions: number;
  rules: RuleMetrics[];
};

const duration = (minutes: number | null) => minutes === null ? "—" : minutes < 1
  ? `${(minutes * 60).toLocaleString(undefined, { maximumFractionDigits: 2 })} s`
  : `${minutes.toLocaleString(undefined, { maximumFractionDigits: 2 })} min`;

export default function ReportsPage() {
  const [days, setDays] = useState("7");
  const [metrics, setMetrics] = useState<Metrics>();
  const [error, setError] = useState("");
  const [revision, setRevision] = useState(0);
  const query = new URLSearchParams({ days }).toString();

  useEffect(() => {
    const abort = new AbortController();
    readJson<Metrics>("/api/reports/metrics?" + query, { signal: abort.signal })
      .then((data) => { if (!abort.signal.aborted) setMetrics(data); })
      .catch(() => { if (!abort.signal.aborted) setError("Could not load detection and resolution metrics."); });
    return () => abort.abort();
  }, [query, revision]);

  return <div className="log-workspace">
    <div className="top"><h1>Reports</h1>
      <label className="range">Time range<select value={days} onChange={(event) => {
        setMetrics(undefined);
        setError("");
        setDays(event.target.value);
      }}>
        <option value="1">Last 24 hours</option><option value="7">Last 7 days</option>
        <option value="30">Last 30 days</option><option value="90">Last 90 days</option>
      </select></label>
    </div>
    <div className="report-actions">
      <a className="back-link" href={`/api/reports/metrics.csv?${query}`} download>Download metrics CSV</a>
      <a className="back-link" href={`/api/reports/incidents.csv?${query}`} download>Download incident register CSV</a>
    </div>
    {error && <div className="feedback" role="alert">{error} <button onClick={() => { setError(""); setRevision(revision + 1); }}>Retry</button></div>}
    {!metrics && !error && <p className="muted" role="status">Loading reports…</p>}
    {metrics && <>
      <p className="muted">{alertTime(metrics.start)} to {alertTime(metrics.end)}</p>
      <div className="metrics">
        <Metric name="Detections" value={metrics.detections} />
        <Metric name="Currently resolved" value={metrics.resolved} />
        <Metric name="Resolution rate" value={metrics.resolution_rate === null ? "—" : `${metrics.resolution_rate}%`} />
        <Metric name="Mean detection time" value={duration(metrics.mean_detection_minutes)} samples={metrics.detection_samples} />
        <Metric name="Mean first resolution" value={duration(metrics.mean_resolution_minutes)} samples={metrics.resolution_samples} />
      </div>
      <section className="panel" aria-labelledby="rule-metrics">
        <div className="panel-heading"><h2 id="rule-metrics">Detection rule metrics</h2></div>
        {metrics.rules.length === 0 ? <p className="table-empty muted">No detections in this time range.</p>
          : <div className="table-scroll" role="region" aria-label="Rule metrics" tabIndex={0}>
            <table><thead><tr>{["Rule", "Detections", "Active", "Resolved", "False positives", "Mean detection", "Mean first resolution"].map((heading) =>
              <th key={heading} scope="col">{heading}</th>)}</tr></thead>
              <tbody>{metrics.rules.map((rule) => <tr key={rule.rule}>
                <td>{ruleName(rule.rule)}</td><td>{rule.detections}</td><td>{rule.active}</td><td>{rule.resolved}</td><td>{rule.false_positive}</td>
                <td>{duration(rule.mean_detection_minutes)} <span className="muted">({rule.detection_samples})</span></td>
                <td>{duration(rule.mean_resolution_minutes)} <span className="muted">({rule.resolution_samples})</span></td>
              </tr>)}</tbody>
            </table>
          </div>}
        <p className="lab-info">{metrics.resolved_transitions} transitions to Resolved were recorded in this period, including alerts triggered earlier.</p>
      </section>
    </>}
  </div>;
}

function Metric({ name, value, samples }: { name: string; value: string | number; samples?: number }) {
  return <div className="panel metric"><p>{name}</p><strong>{value}</strong>
    {samples !== undefined && <p>{samples} samples</p>}
  </div>;
}
