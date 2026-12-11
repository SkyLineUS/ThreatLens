import logging
from hmac import compare_digest

import psycopg
from fastapi import Request
from fastapi.responses import JSONResponse

from . import security

SAFE = {"GET", "HEAD"}
logger = logging.getLogger(__name__)


def error(status: int, detail: str, headers=None):
    return JSONResponse({"detail": detail}, status_code=status, headers=headers)


def authorize(connect, request: Request, scope: str, method: str):
    """Return the session and a denial, or let the handler proceed."""
    policy = request.app.state.origin_policy
    if method not in SAFE and request.headers.get("origin") not in policy.origins:
        return None, error(403, "Untrusted request origin.")
    with connect() as connection:
        if scope == security.CREDENTIAL_PATH and method == "POST":
            if not security.consume(connection, "login", security.LOGIN_LIMIT):
                return None, error(429, "Too many sign-in attempts. Try again later.", {"Retry-After": "60"})
            return None, None
        session = security.load_session(connection, request.cookies.get(policy.cookie))
        if session is None:
            return None, error(401, "Sign in to continue.")
        if method not in SAFE:
            csrf = request.headers.get("X-CSRF-Token", "")
            if not security.TOKEN.fullmatch(csrf) or not compare_digest(session["csrf_token"], csrf):
                return session, error(403, "Invalid session verification token.")
            if scope != "/api/auth/logout" and session["role"] == "viewer":
                return session, error(403, "This action requires the analyst or admin role.")
        if scope == "/api/auth/audit" and session["role"] != "admin":
            return session, error(403, "This action requires the admin role.")
        if scope.endswith("/analyst") or scope == "/api/intelligence/lookup":
            bucket, limit = "provider", security.PROVIDER_LIMIT
        elif method in SAFE:
            bucket, limit = "read", security.READ_LIMIT
        else:
            bucket, limit = "write", security.WRITE_LIMIT
        if scope != "/api/auth/logout" and not security.consume(connection, f"{bucket}:{session['username']}", limit):
            return session, error(429, "Request limit reached. Try again later.", {"Retry-After": "60"})
        return session, None


def audit(connect, actor, method, target, status, stage):
    try:
        with connect() as connection:
            security.record(connection, actor, f"{stage}:{method}", target, status)
    except psycopg.Error:
        logger.error("Could not persist a security audit entry.")
        return False
    return True
