"use client";

import WorkspaceShell from "./workspace-shell";
import { createContext, FormEvent, ReactNode, useContext, useEffect, useRef, useState } from "react";
import { apiFetch, Session, sessionHeaders, setSessionToken } from "./session-client";

const SessionContext = createContext<Session | null>(null);

export function useSession() {
  return useContext(SessionContext);
}

export function useCanWrite() {
  const session = useSession();
  return !!session && session.role !== "viewer";
}

export default function AuthGate({ children }: { children: ReactNode }) {
  const usernameInput = useRef<HTMLInputElement>(null);
  const [session, setSession] = useState<Session | null>();
  const [error, setError] = useState("");
  const [pending, setPending] = useState(false);
  const [attempt, setAttempt] = useState(0);

  function activate(current: Session | null) {
    setSessionToken(current ?? undefined);
    setSession(current);
  }

  useEffect(() => {
    const controller = new AbortController();
    fetch("/api/auth/session", { signal: controller.signal })
      .then(async (response) => {
        if (controller.signal.aborted) return;
        if (response.status === 401) {
          activate(null);
        } else if (response.ok) {
          const current: Session = await response.json();
          if (!controller.signal.aborted) activate(current);
        } else {
          throw new Error();
        }
      })
      .catch(() => {
        if (!controller.signal.aborted) setError("Could not check your session.");
      });
    function expire() {
      activate(null);
      setError("Your session ended. Sign in to continue.");
    }
    window.addEventListener("threatlens-session-expired", expire);
    return () => {
      controller.abort();
      window.removeEventListener("threatlens-session-expired", expire);
      setSessionToken();
    };
  }, [attempt]);

  useEffect(() => {
    if (session === null) {
      document.title = "Sign in | ThreatLens";
      usernameInput.current?.focus();
    }
  }, [session]);

  async function signIn(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const fields = new FormData(form);
    setPending(true);
    setError("");
    try {
      const response = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-ThreatLens-Triage": "1" },
        body: JSON.stringify({ username: fields.get("username"), password: fields.get("password") }),
      });
      const data = await response.json();
      if (!response.ok) {
        setError(typeof data.detail === "string" ? data.detail : "Could not sign in.");
      } else {
        form.reset();
        activate(data);
      }
    } catch {
      setError("Could not reach the sign-in service.");
    } finally {
      setPending(false);
    }
  }

  async function signOut() {
    setPending(true);
    setError("");
    try {
      const response = await apiFetch("/api/auth/logout", { method: "POST", headers: sessionHeaders() });
      if (response.ok) activate(null);
      else if (response.status !== 401) setError("Could not sign out. Try again.");
    } catch {
      setError("Could not reach the sign-in service.");
    } finally {
      setPending(false);
    }
  }

  if (session === undefined) return <main className="sign-in">
    <h1>ThreatLens</h1>
    {error ? <div className="feedback" role="alert">{error} <button onClick={() => {
      setError("");
      setAttempt((current) => current + 1);
    }}>Retry</button></div> : <p role="status">Checking session…</p>}
  </main>;

  if (session === null) return <main className="sign-in">
    <div className="wordmark"><span className="mark" aria-hidden="true" /> ThreatLens</div>
    <section className="panel" aria-labelledby="login-title">
      <div className="panel-heading"><h1 id="login-title">Sign in</h1></div>
      <form className="log-form login-form" onSubmit={signIn}>
        <label>Username<input ref={usernameInput} name="username" autoComplete="username" required maxLength={64} /></label>
        <label>Password<input name="password" type="password" autoComplete="current-password" required maxLength={128} /></label>
        <button disabled={pending}>{pending ? "Signing in…" : "Sign in"}</button>
      </form>
      {error && <p className="feedback" role="alert">{error}</p>}
    </section>
  </main>;

  return <SessionContext.Provider value={session}>
    <WorkspaceShell admin={session.role === "admin"} account={<header className="account-bar">
      <span>{session.username} <span className="account-role">{session.role}</span></span>
      <button className="back-link" onClick={signOut} disabled={pending}>Sign out</button>
      {error && <span className="feedback" role="alert">{error}</span>}
    </header>}>
      {children}
    </WorkspaceShell>
  </SessionContext.Provider>;
}
