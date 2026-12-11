import { apiFetch, sessionHeaders } from "../session-client";

export const severities = ["critical", "high", "medium", "low", "informational"] as const;
export const statuses = ["open", "investigating", "resolved", "false_positive"] as const;
export type Severity = typeof severities[number];
export type Status = typeof statuses[number];

export type AlertSummary = {
  id: string;
  rule: string;
  severity: Severity;
  status: Status;
  assignee: string | null;
  occurred_at: string;
};

const ruleNames: Record<string, string> = {
  auth_failures: "Repeated authentication failures",
  brute_force: "Multi-account authentication failures",
  success_after_failures: "Successful login after failures",
  off_hours_login: "Off-hours login",
  privilege_change: "Unexpected privilege change",
  network_denials: "Network policy denials",
};

export function ruleName(rule: string) {
  return ruleNames[rule] ?? rule.replaceAll("_", " ");
}

export function label(value: string) {
  return value.charAt(0).toUpperCase() + value.slice(1).replaceAll("_", " ");
}

const formatter = new Intl.DateTimeFormat("en", {
  month: "short", day: "numeric", year: "numeric", hour: "2-digit", minute: "2-digit",
  hourCycle: "h23", timeZone: "UTC",
});

export function alertTime(timestamp: string) {
  return formatter.format(new Date(timestamp)) + " UTC";
}

export function AlertSeverity({ severity }: { severity: Severity }) {
  return <span className={`severity severity-${severity}`}>{label(severity)}</span>;
}

export async function readJson<T>(path: string, options?: RequestInit): Promise<T> {
  const response = await apiFetch(path, options);
  if (response.status === 204) return undefined as T;
  const data = await response.json();
  if (!response.ok) {
    const error = new Error(typeof data.detail === "string" ? data.detail : "The request could not be completed.");
    throw Object.assign(error, { status: response.status });
  }
  return data;
}


export function writeJson<T>(path: string, body: object, method: "POST" | "PATCH" = "POST") {
  return readJson<T>(path, {
    method,
    headers: sessionHeaders({ "Content-Type": "application/json", "X-ThreatLens-Triage": "1" }),
    body: JSON.stringify(body),
  });
}
