"use client";

import { useCanWrite } from "../auth-gate";
import Link from "next/link";
import { FormEvent, useEffect, useState } from "react";
import { alertTime, label, readJson, writeJson } from "../alerts/alert-ui";

type Result = {
  indicator: string;
  kind: "ip" | "domain" | "hash";
  source: string;
  source_url: string | null;
  status: "demo" | "listed" | "no_match" | "unavailable";
  detail: string;
  pulse_count: number | null;
  fetched_at: string | null;
  expires_at: string | null;
  cache_state: "none" | "fresh" | "stale";
};

const sample = { ip: "198.51.100.24", domain: "identity-01.test", hash: "a".repeat(64) };
const typeLabels = { ip: "IP address", domain: "Domain", hash: "File hash" };

export default function IntelligencePage() {
  const canWrite = useCanWrite();
  const [kind, setKind] = useState<Result["kind"]>("ip");
  const [indicator, setIndicator] = useState("");
  const [result, setResult] = useState<Result>();
  const [external, setExternal] = useState(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    const abort = new AbortController();
    readJson<{ otx_available: boolean }>("/api/intelligence", { signal: abort.signal })
      .then((data) => { if (!abort.signal.aborted) setExternal(data.otx_available); })
      .catch(() => { /* Local lookup can still be requested. */ });
    return () => abort.abort();
  }, []);

  async function lookup(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setPending(true);
    setResult(undefined);
    setError("");
    const submitter = (event.nativeEvent as SubmitEvent).submitter;
    const source = submitter instanceof HTMLButtonElement ? submitter.value : "local";
    try {
      setResult(await writeJson<Result>("/api/intelligence/lookup", { kind, value: indicator, source }));
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : "Could not look up this indicator.");
    } finally {
      setPending(false);
    }
  }

  return <div className="log-workspace">
    <h1>Threat intelligence</h1>
    <section className="panel" aria-labelledby="lookup-heading">
      <div className="panel-heading"><h2 id="lookup-heading">Indicator lookup</h2></div>
      {canWrite ? <form className="log-form indicator-form" onSubmit={lookup}>
        <label>Type<select value={kind} disabled={pending} onChange={(event) => {
          setKind(event.target.value as Result["kind"]);
          setIndicator("");
        }}>
          {Object.entries(typeLabels).map(([value, name]) => <option key={value} value={value}>{name}</option>)}
        </select></label>
        <label className="indicator-value">Indicator<input value={indicator} required maxLength={253}
          disabled={pending} placeholder={sample[kind]} onChange={(event) => setIndicator(event.target.value)} /></label>
        <button type="button" disabled={pending} onClick={() => setIndicator(sample[kind])}>Use demo indicator</button>
        <button value="local" disabled={pending}>Look up locally</button>
        {external && <button value="otx" disabled={pending}>Look up with OTX</button>}
      </form> : <p className="table-empty muted">Indicator lookups require an analyst or admin account.</p>}
      {canWrite && external && <p className="lab-info">OTX receives the indicator entered here. Submit only public indicators approved for sharing.</p>}
      {pending && <p className="table-empty muted" role="status">Looking up indicator…</p>}
      {error && <p className="feedback" role="alert">{error}</p>}
    </section>
    {result && <section className="panel" aria-labelledby="intelligence-result" aria-live="polite">
      <div className="panel-heading"><h2 id="intelligence-result">{label(result.status)}</h2></div>
      <p className="lab-info">{result.detail}</p>
      <dl className="log-details">
        <div><dt>Indicator</dt><dd className="mono">{result.indicator}</dd></div>
        <div><dt>Source</dt><dd>{result.source_url
          ? <a className="back-link" href={result.source_url} target="_blank" rel="noreferrer">{result.source}</a>
          : result.source}</dd></div>
        {result.pulse_count !== null && <div><dt>OTX pulse mentions</dt><dd>{result.pulse_count}</dd></div>}
        {result.fetched_at && <div><dt>Fetched</dt><dd>{alertTime(result.fetched_at)}</dd></div>}
        {result.expires_at && <div><dt>Cache</dt><dd>{label(result.cache_state)} · Expires {alertTime(result.expires_at)}</dd></div>}
      </dl>
    </section>}
  </div>;
}
