import hashlib
import re
import secrets
from dataclasses import dataclass
from hmac import compare_digest
from ipaddress import ip_address
from threading import BoundedSemaphore
from typing import Annotated, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, StringConstraints

Role = Literal["viewer", "analyst", "admin"]
SESSION_SECONDS = 8 * 60 * 60
IDLE_MINUTES = 30
SCRYPT_N = 2 ** 17
LOGIN_LIMIT = 8
READ_LIMIT = 240
WRITE_LIMIT = 60
PROVIDER_LIMIT = 10
LOGIN_HASH_SLOTS = BoundedSemaphore(2)
CREDENTIAL_PATH = "/api/auth/login"
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
USERNAME = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")
LOCAL_ORIGINS = frozenset({"http://127.0.0.1:3000", "http://localhost:3000"})


@dataclass(frozen=True)
class OriginPolicy:
    origins: frozenset[str]
    secure: bool

    @property
    def cookie(self):
        return "__Host-threatlens_session" if self.secure else "threatlens_session"


def origin_policy(configured: str | None):
    if not configured:
        return OriginPolicy(LOCAL_ORIGINS, False)
    origin = urlsplit(configured)
    if (origin.scheme not in {"http", "https"} or not origin.hostname or origin.username is not None
            or origin.path or origin.query or origin.fragment or origin.geturl() != configured
            or any(character.isspace() for character in configured)):
        raise ValueError("THREATLENS_PUBLIC_ORIGIN must be an exact HTTP or HTTPS origin.")
    # Accessing port also validates a configured port's range and syntax.
    _ = origin.port
    if origin.scheme == "http" and origin.hostname != "localhost":
        try:
            loopback = ip_address(origin.hostname).is_loopback
        except ValueError:
            loopback = False
        if not loopback:
            raise ValueError("A non-loopback public origin must use HTTPS.")
    return OriginPolicy(frozenset({configured}), origin.scheme == "https")


class Credentials(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    username: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=64)]
    password: Annotated[str, StringConstraints(min_length=1, max_length=128)]


def normalized_username(value):
    name = value.strip().lower()
    if not USERNAME.fullmatch(name):
        raise ValueError("Username must use letters, numbers, periods, underscores, or hyphens.")
    return name


def password_digest(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=SCRYPT_N, r=8, p=1, maxmem=192 * 1024 * 1024)


def password_hash(password):
    if not 14 <= len(password) <= 128:
        raise ValueError("Password must contain 14 to 128 characters.")
    salt = secrets.token_bytes(16)
    return f"{salt.hex()}:{password_digest(password, salt).hex()}"


def verify_password(password, stored):
    salt, expected = stored.split(":") if stored else ("00" * 16, "00" * 64)
    computed = password_digest(password, bytes.fromhex(salt))
    return compare_digest(computed, bytes.fromhex(expected)) and stored is not None


def token_hash(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest() if token and TOKEN.fullmatch(token) else None


def load_session(connection, cookie):
    digest = token_hash(cookie)
    if digest is None:
        return None
    return connection.execute(
        """
        UPDATE user_sessions AS s SET last_seen_at = now()
        FROM users AS u WHERE u.username = s.username AND u.enabled AND s.token_hash = %s
          AND s.expires_at > now() AND s.last_seen_at > now() - make_interval(mins => %s)
        RETURNING s.username, u.role, s.csrf_token, s.token_hash, s.expires_at
        """, (digest, IDLE_MINUTES),
    ).fetchone()


def authenticate(connect, credentials, previous_cookie):
    try:
        username = normalized_username(credentials.username)
    except ValueError:
        username = ""
    with connect() as connection:
        row = connection.execute(
            "SELECT password_hash FROM users WHERE username = %s AND enabled", (username,),
        ).fetchone()
    stored = row["password_hash"] if row else None
    if not verify_password(credentials.password, stored):
        return None
    with connect() as connection:
        row = connection.execute(
            "SELECT username, role FROM users WHERE username = %s AND password_hash = %s AND enabled FOR UPDATE",
            (username, stored),
        ).fetchone()
        if row is None:
            return None
        token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        old = token_hash(previous_cookie)
        connection.execute(
            """
            DELETE FROM user_sessions WHERE expires_at <= now() OR token_hash = %s OR
             (username = %s AND last_seen_at <= now() - make_interval(mins => %s))
            """, (old, username, IDLE_MINUTES),
        )
        connection.execute(
            """
            INSERT INTO user_sessions (token_hash, username, csrf_token, expires_at)
            VALUES (%s, %s, %s, now() + make_interval(secs => %s))
            """, (token_hash(token), username, csrf, SESSION_SECONDS),
        )
        return row, token, csrf


def consume(connection, bucket, limit):
    row = connection.execute(
        """
        INSERT INTO security_rate_limits AS counter (bucket, started_at, hits) VALUES (%s, now(), 1)
        ON CONFLICT (bucket) DO UPDATE SET
            hits = CASE WHEN counter.started_at <= now() - interval '1 minute' THEN 1 ELSE counter.hits + 1 END,
            started_at = CASE WHEN counter.started_at <= now() - interval '1 minute'
                              THEN now() ELSE counter.started_at END
        WHERE counter.hits < %s OR counter.started_at <= now() - interval '1 minute'
        RETURNING hits
        """, (bucket, limit),
    ).fetchone()
    return row is not None


def record(connection, actor, action, target, status):
    connection.execute(
        "INSERT INTO security_audit (actor, action, target, status) VALUES (%s, %s, %s, %s)",
        (actor, action, target, status),
    )


def provision(connection, username, role, password):
    name = normalized_username(username)
    connection.execute(
        """
        INSERT INTO users (username, role, password_hash) VALUES (%s, %s, %s)
        ON CONFLICT (username) DO UPDATE SET password_hash = excluded.password_hash,
            role = excluded.role, enabled = true
        """, (name, role, password_hash(password)),
    )
    connection.execute("DELETE FROM user_sessions WHERE username = %s", (name,))
    record(connection, "local-cli", "account_provisioned", name, 200)


def disable(connection, username):
    name = normalized_username(username)
    row = connection.execute(
        "UPDATE users SET enabled = false WHERE username = %s RETURNING username", (name,),
    ).fetchone()
    if row is None:
        raise ValueError("Account not found.")
    connection.execute("DELETE FROM user_sessions WHERE username = %s", (name,))
    record(connection, "local-cli", "account_disabled", name, 200)
