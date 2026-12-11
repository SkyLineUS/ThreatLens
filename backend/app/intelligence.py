"""Passive lookups against local demo data or an opt-in OTX report endpoint."""

import json
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from ipaddress import ip_address
from typing import Annotated, Literal
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import ProxyHandler, Request, build_opener

from pydantic import BaseModel, ConfigDict, StringConstraints

from .analyst import RefuseRedirect

Kind = Literal["ip", "domain", "hash"]
SOURCE = "AlienVault OTX"
BASE_URL = "https://otx.alienvault.com"
DEMO = {
    ("ip", "198.51.100.24"): "Synthetic source used by the related security activity scenario.",
    ("domain", "identity-01.test"): "Synthetic identity host used by ThreatLens simulations.",
    ("hash", "a" * 64): "Synthetic SHA-256 value for demonstrating hash lookups.",
}
RESERVED_SUFFIXES = {
    "example", "test", "invalid", "localhost", "local", "internal", "onion", "arpa",
    "example.com", "example.net", "example.org",
}


class LookupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Kind
    value: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=253)]
    source: Literal["local", "otx"] = "local"


class LookupResult(BaseModel):
    kind: Kind
    indicator: str
    source: str
    source_url: str | None = None
    status: Literal["demo", "listed", "no_match", "unavailable"]
    detail: str
    pulse_count: int | None = None
    fetched_at: datetime | None = None
    expires_at: datetime | None = None
    cache_state: Literal["none", "fresh", "stale"] = "none"


@dataclass(frozen=True)
class Indicator:
    kind: Kind
    value: str
    endpoint: str
    external: bool


def normalize(request: LookupRequest) -> Indicator:
    value = request.value
    if request.kind == "ip":
        if "%" in value:
            raise ValueError("Enter an IPv4 or IPv6 address without a zone.")
        try:
            address = ip_address(value)
        except ValueError:
            raise ValueError("Enter a valid IPv4 or IPv6 address.") from None
        address = getattr(address, "ipv4_mapped", None) or address
        return Indicator("ip", str(address), f"IPv{address.version}", address.is_global and not address.is_multicast)
    if request.kind == "hash":
        if len(value) not in {32, 40, 64} or not re.fullmatch(r"[0-9a-fA-F]+", value):
            raise ValueError("Enter a hexadecimal MD5, SHA-1, or SHA-256 hash.")
        value = value.lower()
        return Indicator("hash", value, "file", ("hash", value) not in DEMO)
    try:
        domain = value.removesuffix(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise ValueError("Enter a valid domain name.") from None
    labels = domain.split(".")
    if (len(domain) > 253 or len(labels) < 2 or labels[-1].isdigit()
            or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels)):
        raise ValueError("Enter a domain name without a URL, port, or path.")
    public = not any(domain == suffix or domain.endswith("." + suffix) for suffix in RESERVED_SUFFIXES)
    return Indicator("domain", domain, "domain", public)


def configured_key():
    return os.getenv("THREATLENS_OTX_API_KEY", "").strip() if os.getenv("THREATLENS_OTX_ENABLED") == "1" else ""


def otx_pulses(indicator: Indicator, key: str) -> int:
    endpoint = f"{BASE_URL}/api/v1/indicators/{indicator.endpoint}/{quote(indicator.value, safe='')}/general"
    request = Request(endpoint, method="GET", headers={"X-OTX-API-KEY": key, "Accept": "application/json"})
    try:
        with build_opener(ProxyHandler({}), RefuseRedirect()).open(request, timeout=7) as response:
            body = response.read(2 * 1024 * 1024 + 1)
    except HTTPError as exc:
        if exc.code == 404:
            return 0
        raise
    if len(body) > 2 * 1024 * 1024:
        raise ValueError("Intelligence response too large")
    count = json.loads(body)["pulse_info"]["count"]
    if type(count) is not int or not 0 <= count <= 2147483647:
        raise ValueError("Invalid pulse count")
    return count


def retry_after(value: str | None):
    if value and value.isascii() and value.isdigit():
        return timedelta(seconds=min(int(value[:12]), 86400 * 365))
    if value:
        try:
            return max(timedelta(seconds=15), parsedate_to_datetime(value) - datetime.now(UTC))
        except (ValueError, TypeError, OverflowError):
            pass
    return timedelta(minutes=1)


def lookup(connect, request: LookupRequest, api_key: str) -> LookupResult:
    indicator = normalize(request)
    fields = {"kind": indicator.kind, "indicator": indicator.value}
    demo = DEMO.get((indicator.kind, indicator.value))
    if demo:
        return LookupResult(**fields, source="ThreatLens simulation dataset", status="demo", detail=demo)

    cache_key = (SOURCE, indicator.kind, indicator.value)
    with connect() as connection:
        cached = connection.execute(
            """
            SELECT pulse_count, fetched_at, expires_at, expires_at > now() AS fresh
            FROM intelligence_cache WHERE source = %s AND kind = %s AND indicator = %s
            """, cache_key,
        ).fetchone()
        if cached and cached["fresh"]:
            return cached_result(fields, cached, fresh=True)
        if request.source == "local" or not api_key or not indicator.external:
            if cached:
                return cached_result(fields, cached, fresh=False)
            if not indicator.external:
                detail = "This indicator is reserved or non-public. External lookup is unavailable."
            elif request.source == "otx":
                detail = "The optional OTX provider is disabled."
            else:
                detail = "No local intelligence is available for this indicator."
            return LookupResult(**fields, source="ThreatLens local lookup", status="unavailable", detail=detail)

        # Reserve a provider slot across API workers before opening the outbound connection.
        reservation = connection.execute(
            """
            INSERT INTO intelligence_quota (source, next_request_at)
            VALUES (%s, now() + interval '15 seconds')
            ON CONFLICT (source) DO UPDATE SET next_request_at = excluded.next_request_at
            WHERE intelligence_quota.next_request_at <= now()
            RETURNING now() AS requested_at
            """, (SOURCE,),
        ).fetchone()

    if not reservation:
        return provider_failure(fields, cached, "Provider cooldown is active. Try again later.")

    try:
        count = otx_pulses(indicator, api_key)
    except HTTPError as exc:
        if exc.code == 429:
            wait = retry_after(exc.headers.get("Retry-After") if exc.headers else None)
            with connect() as connection:
                connection.execute(
                    """
                    UPDATE intelligence_quota SET next_request_at = greatest(next_request_at, now() + %s)
                    WHERE source = %s
                    """, (wait, SOURCE),
                )
        return provider_failure(fields, cached, "OTX is temporarily unavailable or rate limited.")
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return provider_failure(fields, cached, "OTX did not return usable intelligence.")

    with connect() as connection:
        row = connection.execute(
            """
            INSERT INTO intelligence_cache (source, kind, indicator, pulse_count, fetched_at, expires_at)
            VALUES (%s, %s, %s, %s, %s, now() + %s)
            ON CONFLICT (source, kind, indicator) DO UPDATE SET pulse_count = excluded.pulse_count,
                fetched_at = excluded.fetched_at, expires_at = excluded.expires_at
            WHERE intelligence_cache.fetched_at <= excluded.fetched_at
            RETURNING pulse_count, fetched_at, expires_at
            """, (*cache_key, count, reservation["requested_at"], timedelta(hours=24 if count else 1)),
        ).fetchone()
        if row is None:
            row = connection.execute(
                """SELECT pulse_count, fetched_at, expires_at FROM intelligence_cache
                   WHERE source = %s AND kind = %s AND indicator = %s""", cache_key,
            ).fetchone()
    return cached_result(fields, row, fresh=True)


def cached_result(fields, row, *, fresh):
    count = row["pulse_count"]
    return LookupResult(
        **fields, source=SOURCE, source_url=BASE_URL, status="listed" if count else "no_match",
        detail="OTX reports community pulse mentions." if count else "OTX returned no pulse matches. This does not establish safety.",
        pulse_count=count, fetched_at=row["fetched_at"], expires_at=row["expires_at"],
        cache_state="fresh" if fresh else "stale",
    )


def provider_failure(fields, cached, message):
    if cached:
        result = cached_result(fields, cached, fresh=False)
        return result.model_copy(update={"detail": message + " Showing the last cached result."})
    return LookupResult(**fields, source=SOURCE, source_url=BASE_URL, status="unavailable", detail=message)
