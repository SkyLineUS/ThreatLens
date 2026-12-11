"use client";

import { FormEvent, useEffect, useState } from "react";
import { readJson, writeJson } from "./alerts/alert-ui";

type Analysis = {
  mode: "offline" | "openai";
  summary: string;
  observations: { text: string; event_id: string }[];
  hypotheses: string[];
  investigation_steps: string[];
  remediation_suggestions: string[];
  notice: string | null;
};

export default function SecurityAnalyst({
  endpoint, evidence,
}: { endpoint: string; evidence: { id: string; label: string }[] }) {
  const [providerAvailable, setProviderAvailable] = useState(false);
  const [analysis, setAnalysis] = useState<Analysis>();
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    const abort = new AbortController();
    readJson<{ openai_available: boolean }>("/api/analyst", { signal: abort.signal })
      .then((data) => { if (!abort.signal.aborted) setProviderAvailable(data.openai_available); })
      .catch(() => { /* The offline option remains available. */ });
    return () => abort.abort();
  }, []);

  async function run(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const submitter = (event.nativeEvent as SubmitEvent).submitter;
    const mode = submitter instanceof HTMLButtonElement ? submitter.value : "offline";
    const form = new FormData(event.currentTarget);
    setPending(true);
    setError("");
    setAnalysis(undefined);
    try {
      setAnalysis(await writeJson<Analysis>(endpoint, {
        mode, focus: form.get("focus"), event_id: form.get("event_id") || null,
      }));
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : "Could not generate analysis.");
    } finally {
      setPending(false);
    }
  }

  return <section className="panel" aria-labelledby="analyst-heading">
    <div className="panel-heading"><h2 id="analyst-heading">Security analyst</h2>
      {analysis && <span className="muted">{analysis.mode === "openai" ? "OpenAI prioritization" : "Offline analysis"}</span>}
    </div>
    <form className="log-form" onSubmit={run}>
      <label>Focus<select name="focus" disabled={pending}>
        <option value="summary">Summarize the evidence</option>
        <option value="investigation">What should I investigate?</option>
        <option value="remediation">What remediation should I consider?</option>
      </select></label>
      <label>Evidence<select name="event_id" disabled={pending}>
        <option value="">All linked evidence</option>
        {evidence.map((event) => <option key={event.id} value={event.id}>{event.label}</option>)}
      </select></label>
      <button value="offline" disabled={pending}>Analyze offline</button>
      {providerAvailable && <button value="openai" disabled={pending}>Analyze with OpenAI</button>}
    </form>
    {providerAvailable && <p className="lab-info">OpenAI receives redacted event metadata and may incur API charges.</p>}
    {pending && <p className="table-empty muted" role="status">Reviewing evidence…</p>}
    {error && <p className="feedback" role="alert">{error}</p>}
    {analysis && <div className="analyst-output" aria-live="polite">
      {analysis.notice && <p className="muted">{analysis.notice}</p>}
      <p>{analysis.summary}</p>
      <h3>Observed evidence</h3>
      {analysis.observations.length ? <ul>{analysis.observations.map((item) => (
        <li key={item.event_id}><a className="back-link" href={`#event-${item.event_id}`}>{item.text}</a></li>
      ))}</ul> : <p>No linked evidence is available.</p>}
      <AnalysisList title="Hypotheses" items={analysis.hypotheses} />
      <AnalysisList title="Investigation steps" items={analysis.investigation_steps} />
      <AnalysisList title="Suggested remediation" items={analysis.remediation_suggestions} />
    </div>}
  </section>;
}

function AnalysisList({ title, items }: { title: string; items: string[] }) {
  return <><h3>{title}</h3><ul>{items.map((item) => <li key={item}>{item}</li>)}</ul></>;
}
