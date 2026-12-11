import { NextRequest } from "next/server";

type Context = RouteContext<"/api/[...path]">;
const scenarios = new Set(["normal", "failed-logins", "account-access", "privilege-change", "related-activity"]);

const uuid = /^[\da-f]{8}(?:-[\da-f]{4}){3}-[\da-f]{12}$/i;
const importFormats = new Set(["linux-auth", "windows-security", "json", "csv"]);

async function forward(
  request: NextRequest, path: string, method: "GET" | "POST" | "PATCH", body?: ReadableStream<Uint8Array> | string,
) {
  try {
    const base = process.env.THREATLENS_API_URL ?? "http://127.0.0.1:8000";
    const forwarded = new Headers();
    for (const name of ["Cookie", "Origin", "X-CSRF-Token"]) {
      const value = request.headers.get(name);
      if (value) forwarded.set(name, value);
    }
    if (body !== undefined) {
      forwarded.set("Content-Type", typeof body === "string" ? "application/json" : "application/octet-stream");
    }
    const result = await fetch(new URL(path, base), {
      method,
      headers: forwarded,
      ...(body !== undefined && { body, duplex: "half" }),
      cache: "no-store",
      signal: AbortSignal.timeout(body ? 30000 : 6000),
    });
    const headers = new Headers({
      "Content-Type": result.headers.get("Content-Type") ?? "application/json",
      "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
    });
    const disposition = result.headers.get("Content-Disposition");
    if (disposition) headers.set("Content-Disposition", disposition);
    const retry = result.headers.get("Retry-After");
    if (retry) headers.set("Retry-After", retry);
    for (const cookie of result.headers.getSetCookie()) headers.append("Set-Cookie", cookie);
    return new Response(result.body, { status: result.status, headers });
  } catch {
    return Response.json({ detail: "The event API is unavailable." }, { status: 503 });
  }
}

export async function GET(request: NextRequest, { params }: Context) {
  const path = (await params).path;
  if (path.length === 2 && path[0] === "auth" && ["session", "audit"].includes(path[1])) {
    return forward(request, "/api/auth/" + path[1] + "?" + request.nextUrl.searchParams.toString(), "GET");
  }
  if (path.length === 1 && (path[0] === "analyst" || path[0] === "intelligence")) {
    return forward(request, "/api/" + path[0], "GET");
  }
  if (path.length === 2 && path[0] === "reports" && ["metrics", "metrics.csv", "incidents.csv"].includes(path[1])) {
    return forward(request, "/api/reports/" + path[1] + "?" + request.nextUrl.searchParams.toString(), "GET");
  }
  if (path[0] === "events" || path[0] === "detections" || path[0] === "incidents") {
    if (path.length === 1) {
      return forward(request, "/api/" + path[0] + "?" + request.nextUrl.searchParams.toString(), "GET");
    }
    if (path.length === 2 && uuid.test(path[1])) {
      return forward(request, "/api/" + path[0] + "/" + path[1], "GET");
    }
  }
  if (path.length === 3 && path[0] === "detections" && uuid.test(path[1]) && path[2] === "history") {
    return forward(request, "/api/detections/" + path[1] + "/history?" + request.nextUrl.searchParams.toString(), "GET");
  }
  if (path.length === 3 && path[0] === "incidents" && uuid.test(path[1]) && path[2] === "report") {
    return forward(request, "/api/incidents/" + path[1] + "/report", "GET");
  }
  if (path.length !== 1 || path[0] !== "overview") {
    return Response.json({ detail: "Unknown endpoint." }, { status: 404 });
  }
  const hours = request.nextUrl.searchParams.get("hours") ?? "24";
  return forward(request, "/api/overview?" + new URLSearchParams({ hours }), "GET");
}

export async function POST(request: NextRequest, { params }: Context) {
  const [resource, scenario, ...rest] = (await params).path;
  if (resource === "auth" && !rest.length) {
    if (scenario === "login") return forwardTriage(request, "/api/auth/login", "POST");
    if (scenario === "logout") return forward(request, "/api/auth/logout", "POST");
  }
  if (resource === "intelligence" && scenario === "lookup" && !rest.length) {
    return forwardTriage(request, "/api/intelligence/lookup", "POST");
  }
  if ((resource === "detections" || resource === "incidents") && uuid.test(scenario) &&
      rest.length === 1 && rest[0] === "analyst") {
    return forwardTriage(request, "/api/" + resource + "/" + scenario + "/analyst", "POST");
  }
  if (resource === "incidents" && !scenario) {
    return forwardTriage(request, "/api/incidents", "POST");
  }
  if (resource === "incidents" && uuid.test(scenario) && rest.length === 1 &&
      (rest[0] === "alerts" || rest[0] === "entries")) {
    return forwardTriage(request, "/api/incidents/" + scenario + "/" + rest[0], "POST");
  }
  if (resource === "detections" && uuid.test(scenario) && rest.length === 1 && rest[0] === "notes") {
    return forwardTriage(request, "/api/detections/" + scenario + "/notes", "POST");
  }
  if (resource === "imports" && importFormats.has(scenario) && !rest.length) {
    if (request.headers.get("X-ThreatLens-Import") !== "1") {
      return Response.json({ detail: "Expected import request header." }, { status: 403 });
    }
    if (request.headers.get("Content-Type") !== "application/octet-stream" || !request.body) {
      return Response.json({ detail: "Expected a file upload." }, { status: 415 });
    }
    return forward(request, "/api/imports/" + scenario + "?" + request.nextUrl.searchParams.toString(), "POST", request.body);
  }
  if (resource !== "simulations" || !scenarios.has(scenario) || rest.length) {
    return Response.json({ detail: "Unknown scenario." }, { status: 404 });
  }
  if (request.headers.get("X-ThreatLens-Simulation") !== "1") {
    return Response.json({ detail: "Expected simulation request header." }, { status: 403 });
  }
  return forward(request, "/api/simulations/" + scenario, "POST");
}

export async function PATCH(request: NextRequest, { params }: Context) {
  const [resource, id, ...rest] = (await params).path;
  if (resource === "incidents" && uuid.test(id) && rest.length === 2 &&
      rest[0] === "remediation" && uuid.test(rest[1])) {
    return forwardTriage(request, "/api/incidents/" + id + "/remediation/" + rest[1], "PATCH");
  }
  if (resource !== "detections" || !uuid.test(id) || rest.length) {
    return Response.json({ detail: "Unknown endpoint." }, { status: 404 });
  }
  return forwardTriage(request, "/api/detections/" + id, "PATCH");
}

async function forwardTriage(request: NextRequest, path: string, method: "PATCH" | "POST") {
  if (request.headers.get("X-ThreatLens-Triage") !== "1") {
    return Response.json({ detail: "Expected triage request header." }, { status: 403 });
  }
  if (request.headers.get("Content-Type") !== "application/json" || !request.body) {
    return Response.json({ detail: "Expected a JSON body." }, { status: 415 });
  }
  const reader = request.body.getReader();
  const decoder = new TextDecoder();
  let bytes = 0;
  let body = "";
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      bytes += value.byteLength;
      if (bytes > 32768) {
        await reader.cancel();
        return Response.json({ detail: "Triage request exceeds 32 KiB." }, { status: 413 });
      }
      body += decoder.decode(value, { stream: true });
    }
  } catch {
    return Response.json({ detail: "Could not read the triage request." }, { status: 400 });
  } finally {
    reader.releaseLock();
  }
  return forward(request, path, method, body + decoder.decode());
}
