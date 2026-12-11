let csrfToken = "";

export type Session = { username: string; role: "viewer" | "analyst" | "admin"; csrf_token: string };

export function setSessionToken(session?: Session) {
  csrfToken = session?.csrf_token ?? "";
}

export function sessionHeaders(headers: Record<string, string> = {}) {
  return { ...headers, "X-CSRF-Token": csrfToken };
}

export async function apiFetch(path: string, options?: RequestInit) {
  const response = await fetch(path, options);
  if (response.status === 401) window.dispatchEvent(new Event("threatlens-session-expired"));
  return response;
}
