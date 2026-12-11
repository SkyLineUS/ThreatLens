"""Parse bounded, local log exports into the shared event representation."""

import csv
import io
import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from hashlib import sha256
from ipaddress import ip_address
from uuid import NAMESPACE_URL, UUID, uuid5
from xml.etree import ElementTree

MAX_BYTES = 2 * 1024 * 1024
MAX_RECORDS = 5000
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
FIELDS = {"occurred_at", "host", "account", "source_ip", "category", "outcome", "source_ref"}
TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?(?:Z|[+-]\d{2}:\d{2})")
SYSLOG = re.compile(
    r"(?P<stamp>[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2}|\S+) "
    r"(?P<host>\S+) (?P<service>[^:\s]+):\s*(?P<message>.*)"
)
SSH = re.compile(r"(Accepted|Failed) \S+ for (?:invalid user )?(\S+) from (\S+)(?: port \d+)?")
SUDO = re.compile(r"(\S+)\s*:\s*.*\bUSER=([^\s;]+)\s*;\s*COMMAND=")
WINDOWS_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
WINDOWS_CATEGORIES = {
    "4624": ("authentication", "success"),
    "4625": ("authentication", "failure"),
    "4648": ("authentication", "observed"),
    "4672": ("privilege_assignment", "observed"),
    "4728": ("privilege_change", "observed"),
    "4732": ("privilege_change", "observed"),
    "4756": ("privilege_change", "observed"),
}


class LogFormat(StrEnum):
    LINUX = "linux-auth"
    WINDOWS = "windows-security"
    JSON = "json"
    CSV = "csv"


class InvalidLog(ValueError):
    pass


@dataclass(frozen=True)
class ImportedEvent:
    id: UUID
    fingerprint: str
    occurred_at: datetime
    host: str
    account: str | None
    source_ip: str | None
    category: str
    outcome: str
    source_ref: str | None


def field(row, name, limit, *, required=False):
    value = row.get(name)
    if value is None or isinstance(value, str) and not value.strip():
        if required:
            raise InvalidLog(f"{name} is required")
        return None
    if not isinstance(value, str) or len(value) > limit or any(not c.isprintable() for c in value):
        raise InvalidLog(f"{name} must be printable text of at most {limit} characters")
    return value.strip()


def normalize(row) -> ImportedEvent:
    if not isinstance(row, dict) or row.keys() - FIELDS:
        raise InvalidLog("expected an event object containing only supported fields")
    stamp = field(row, "occurred_at", 40, required=True)
    if not TIMESTAMP.fullmatch(stamp):
        raise InvalidLog("occurred_at must be an ISO 8601 timestamp with a timezone")
    try:
        occurred_at = datetime.fromisoformat(stamp).astimezone(UTC)
    except (OverflowError, ValueError):
        raise InvalidLog("occurred_at is invalid") from None
    host = field(row, "host", 253, required=True).lower().rstrip(".")
    if not host or any(char.isspace() for char in host):
        raise InvalidLog("host must be a nonempty name without whitespace")
    account = field(row, "account", 256)
    source_ref = field(row, "source_ref", 256)
    address = field(row, "source_ip", 64)
    if address and address != "-":
        try:
            if "%" in address:
                raise ValueError
            parsed_ip = ip_address(address)
            address = str(getattr(parsed_ip, "ipv4_mapped", None) or parsed_ip)
        except ValueError:
            raise InvalidLog("source_ip must be an IPv4 or IPv6 address") from None
    else:
        address = None
    category = field(row, "category", 64, required=True).lower()
    if not re.fullmatch(r"[a-z][a-z0-9_]*", category):
        raise InvalidLog("category must use letters, digits and underscores")
    outcome = field(row, "outcome", 16, required=True).lower()
    if outcome not in {"success", "failure", "observed"}:
        raise InvalidLog("outcome must be success, failure or observed")
    canonical = [occurred_at.isoformat(), host, account, address, category, outcome, source_ref]
    fingerprint = sha256(json.dumps(canonical, ensure_ascii=True).encode()).hexdigest()
    return ImportedEvent(uuid5(NAMESPACE_URL, f"threatlens:import:{fingerprint}"), fingerprint,
                         occurred_at, host, account, address, category, outcome, source_ref)


def linux_rows(text: str, year: int | None):
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        record = SYSLOG.fullmatch(line)
        if not record:
            raise InvalidLog(f"line {number}: invalid syslog envelope")
        stamp, host, service, message = record.groups()
        program = service.split("[", 1)[0]
        ssh = SSH.match(message) if program in {"sshd", "sshd-session"} else None
        sudo = SUDO.match(message) if program == "sudo" else None
        if not ssh and not sudo:
            yield number, None
            continue
        if not TIMESTAMP.fullmatch(stamp):
            if year is None:
                raise InvalidLog(f"line {number}: year is required for traditional syslog timestamps")
            try:
                month, day, clock = stamp.split()
                month_number = MONTHS.index(month) + 1
                stamp = f"{year:04d}-{month_number:02d}-{int(day):02d}T{clock}Z"
            except ValueError:
                raise InvalidLog(f"line {number}: invalid syslog timestamp") from None
        row = {"occurred_at": stamp, "host": host}
        if ssh:
            action, account, address = ssh.groups()
            row.update(account=account, source_ip=address, category="authentication",
                       outcome="success" if action == "Accepted" else "failure")
        else:
            row.update(account=sudo[1], category="privilege_use", outcome="observed")
        yield number, row


def windows_rows(text: str):
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)", text, re.IGNORECASE):
        raise InvalidLog("XML declarations for DTDs and entities are prohibited")
    root = ElementTree.fromstring(text)
    event_tag = f"{WINDOWS_NS}Event"
    if root.tag == event_tag:
        events = [root]
    elif root.tag in {"Events", f"{WINDOWS_NS}Events"}:
        events = list(root)
    else:
        raise InvalidLog("expected a Windows Event or Events XML export")
    for number, event in enumerate(events, 1):
        system = event.find(f"{WINDOWS_NS}System")
        if event.tag != event_tag or system is None or system.findtext(f"{WINDOWS_NS}Channel") != "Security":
            raise InvalidLog(f"record {number}: expected a Windows Security channel event")
        event_id = system.findtext(f"{WINDOWS_NS}EventID", "")
        time = system.find(f"{WINDOWS_NS}TimeCreated")
        if not re.fullmatch(r"[0-9]{1,10}", event_id) or time is None:
            raise InvalidLog(f"record {number}: missing or invalid EventID or TimeCreated")
        record_id = system.findtext(f"{WINDOWS_NS}EventRecordID", "")
        if record_id and not re.fullmatch(r"[0-9]{1,20}", record_id):
            raise InvalidLog(f"record {number}: invalid EventRecordID")
        details = {
            item.get("Name"): item.text
            for item in event.findall(f"{WINDOWS_NS}EventData/{WINDOWS_NS}Data")
        }
        category, outcome = WINDOWS_CATEGORIES.get(event_id, ("windows_security", "observed"))
        account = details.get("TargetUserName") or details.get("SubjectUserName")
        yield number, {
            "occurred_at": time.get("SystemTime"), "host": system.findtext(f"{WINDOWS_NS}Computer"),
            "account": account if account != "-" else None, "source_ip": details.get("IpAddress"),
            "category": category, "outcome": outcome, "source_ref": f"windows:{event_id}:{record_id}",
        }


def unique_object(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise InvalidLog("JSON object contains duplicate fields")
        result[name] = value
    return result


def generic_rows(text: str, format: LogFormat):
    if format == LogFormat.JSON:
        records = json.loads(text, object_pairs_hook=unique_object)
        if isinstance(records, dict):
            records = [records]
        if not isinstance(records, list):
            raise InvalidLog("expected a JSON object or array of event objects")
        yield from enumerate(records, 1)
        return
    reader = csv.DictReader(io.StringIO(text, newline=""), strict=True)
    headers = reader.fieldnames or []
    if len(set(headers)) != len(headers) or set(headers) - FIELDS or not {
        "occurred_at", "host", "category", "outcome",
    }.issubset(headers):
        raise InvalidLog("CSV requires unique supported headers and all required fields")
    for row in reader:
        if None in row or None in row.values():
            raise InvalidLog(f"line {reader.line_num}: column count does not match headers")
        yield reader.line_num, row


def parse_import(body: bytes, format: LogFormat, year: int | None = None):
    try:
        utf16 = format == LogFormat.WINDOWS and body.startswith((b"\xff\xfe", b"\xfe\xff"))
        text = body.decode("utf-16" if utf16 else "utf-8-sig")
    except UnicodeError:
        raise InvalidLog("invalid text encoding") from None
    if "\x00" in text:
        raise InvalidLog("log exports cannot contain NUL characters")
    if format == LogFormat.LINUX:
        rows = linux_rows(text, year)
    elif format == LogFormat.WINDOWS:
        rows = windows_rows(text)
    else:
        rows = generic_rows(text, format)
    events = []
    skipped = 0
    try:
        for index, (record, row) in enumerate(rows, 1):
            if index > MAX_RECORDS:
                raise InvalidLog(f"upload exceeds {MAX_RECORDS} records")
            if row is None and format == LogFormat.LINUX:
                skipped += 1
                continue
            try:
                events.append(normalize(row))
            except InvalidLog as exc:
                raise InvalidLog(f"record {record}: {exc}") from None
    except (json.JSONDecodeError, csv.Error, ElementTree.ParseError, RecursionError, ValueError) as exc:
        if isinstance(exc, InvalidLog):
            raise
        raise InvalidLog("malformed log export") from None
    if not events:
        raise InvalidLog("no supported events in the export")
    return events, skipped
