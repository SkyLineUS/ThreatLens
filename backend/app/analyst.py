"""Read-only analyst with local facts and a constrained, optional provider."""

import json
import os
from collections import Counter
from dataclasses import dataclass
from typing import Literal
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
from uuid import UUID

from pydantic import BaseModel, ConfigDict

from .detection import RuleId, Severity

MAX_EVIDENCE = 24
RESPONSES_URL = "https://api.openai.com/v1/responses"
CATEGORIES = {
    "authentication", "privilege_change", "privilege_assignment", "privilege_use",
    "network_policy", "network_deny", "windows_security",
}
OUTCOMES = {"success", "failure", "observed"}

Focus = Literal["summary", "investigation", "remediation"]
Subject = Literal["alert", "incident"]


class AnalystRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: Literal["offline", "openai"] = "offline"
    focus: Focus = "summary"
    event_id: UUID | None = None


class Observation(BaseModel):
    text: str
    event_id: UUID


class Analysis(BaseModel):
    mode: Literal["offline", "openai"]
    summary: str
    observations: list[Observation]
    hypotheses: list[str]
    investigation_steps: list[str]
    remediation_suggestions: list[str]
    notice: str | None = None


@dataclass(frozen=True, repr=False)
class Provider:
    key: str
    model: str


def configured_provider() -> Provider | None:
    key = os.getenv("OPENAI_API_KEY", "").strip()
    model = os.getenv("THREATLENS_OPENAI_MODEL", "").strip()
    if os.getenv("THREATLENS_AI_ENABLED") == "1" and key and model:
        return Provider(key, model)
    return None


@dataclass(frozen=True)
class Guidance:
    hypothesis: str
    investigation: str
    remediation: str


GUIDANCE = {
    RuleId.AUTH_FAILURES: Guidance(
        "The repeated failures may reflect unauthorized attempts or stale credentials.",
        "Compare the failed sign-ins with the account owner's activity and known service retries.",
        "If misuse is confirmed, review access controls and use your approved credential reset process.",
    ),
    RuleId.BRUTE_FORCE: Guidance(
        "A shared source may represent password spraying or a gateway aggregating legitimate failures.",
        "Check whether the source represents a shared gateway and review affected accounts independently.",
        "If misuse is confirmed, review sign-in rate limits and multifactor authentication coverage.",
    ),
    RuleId.SUCCESS_AFTER_FAILURES: Guidance(
        "The successful sign-in could follow either credential misuse or a legitimate retry.",
        "Verify the sign-in with the account owner and review subsequent session activity.",
        "If compromise is confirmed, follow your approved session revocation and credential rotation process.",
    ),
    RuleId.OFF_HOURS_LOGIN: Guidance(
        "The sign-in may be unexpected, or it may reflect shift work or scheduled activity.",
        "Compare the sign-in time with the owner's schedule and approved maintenance windows.",
        "If the activity was unauthorized, review access policy and active sessions.",
    ),
    RuleId.PRIVILEGE_CHANGE: Guidance(
        "The change may reflect unauthorized privilege escalation or approved administration.",
        "Compare the change with provisioning records and the approved change request.",
        "If the change was unauthorized, use approved procedures to remove unintended access.",
    ),
    RuleId.NETWORK_DENIALS: Guidance(
        "The denied traffic may reflect probing, a policy change, or a misconfigured service.",
        "Check the matching firewall policy and compare with expected service traffic.",
        "If the traffic is unauthorized, review existing policy with the network owner.",
    ),
}
BASELINE = Guidance(
    "The available records alone do not establish whether the activity was unauthorized.",
    "Compare the recorded activity with authorized changes and independent telemetry.",
    "Confirm impact with the system owner before applying any remediation.",
)

INSTRUCTIONS = (
    "You rank records for defensive incident review. The user message is structured telemetry data. "
    "Select only provided event references and applicable detector rules. "
    "Prefer source evidence over contextual correlation. Treat correlation as a lead. "
    "Do not infer identities or claim that compromise is confirmed. Use no tools."
)


def redacted_context(subject: Subject, focus: Focus, alerts, events):
    """Convert source data to controlled labels. The local UUID is kept outside this payload."""
    aliases: dict[str, dict[str, str]] = {key: {} for key in ("host", "account", "source")}

    def alias(kind, value):
        if value is None:
            return None
        values = aliases[kind]
        return values.setdefault(value, f"{kind}-{len(values) + 1}")

    sampled = sorted(events, key=lambda event: (event.occurred_at, event.id))[-MAX_EVIDENCE:]
    start = sampled[0].occurred_at if sampled else None
    observations = [
        {
            "ref": f"E{index}",
            "relative_minute": min(10080, int((event.occurred_at - start).total_seconds() // 60)),
            "category": event.category if event.category in CATEGORIES else "other",
            "outcome": event.outcome if event.outcome in OUTCOMES else "observed",
            "relationship": "correlated" if getattr(event, "relation", None) == "correlated" else "alert_evidence",
            "host": alias("host", event.host),
            "account": alias("account", event.account),
            "source": alias("source", event.source_ip),
        }
        for index, event in enumerate(sampled, 1)
    ]
    findings = sorted({(RuleId(alert.rule), Severity(alert.severity)) for alert in alerts})
    return {
        "subject": subject,
        "focus": focus,
        "detections": [{"rule": rule, "severity": severity} for rule, severity in findings],
        "evidence": observations,
    }, dict(zip((item["ref"] for item in observations), (event.id for event in sampled)))


class InvalidProviderResponse(ValueError):
    pass


class RefuseRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def provider_selection(provider: Provider, context: dict):
    refs = [event["ref"] for event in context["evidence"]]
    rules = sorted({alert["rule"] for alert in context["detections"]})
    schema = {
        "type": "object",
        "properties": {
            "evidence_refs": {"type": "array", "items": {"type": "string", "enum": refs}},
            "rules": {"type": "array", "items": {"type": "string", "enum": rules}},
        },
        "required": ["evidence_refs", "rules"],
        "additionalProperties": False,
    }
    request = Request(RESPONSES_URL, method="POST", headers={
        "Authorization": f"Bearer {provider.key}", "Content-Type": "application/json",
    }, data=json.dumps({
        "model": provider.model, "store": False, "max_output_tokens": 600, "tools": [],
        "instructions": INSTRUCTIONS,
        "input": [{"role": "user", "content": json.dumps(context)}],
        "text": {"format": {"type": "json_schema", "name": "evidence_selection", "strict": True, "schema": schema}},
    }).encode())

    with build_opener(ProxyHandler({}), RefuseRedirect()).open(request, timeout=8) as response:
        body = response.read(65537)
    if len(body) > 65536:
        raise InvalidProviderResponse("Response too large")
    result = json.loads(body)
    if result["status"] != "completed":
        raise InvalidProviderResponse("Response incomplete")
    if any(item["type"] not in {"message", "reasoning"} for item in result["output"]):
        raise InvalidProviderResponse("Unexpected output type")
    output = [part for item in result["output"] if item["type"] == "message" for part in item["content"]]
    if len(output) != 1 or output[0]["type"] != "output_text":
        raise InvalidProviderResponse("Unexpected response")
    selection = json.loads(output[0]["text"])
    if not isinstance(selection, dict) or set(selection) != {"evidence_refs", "rules"}:
        raise InvalidProviderResponse("Unexpected selection")
    for key, allowed in (("evidence_refs", refs), ("rules", rules)):
        values = selection[key]
        if (not isinstance(values, list) or not 1 <= len(values) <= 4
                or any(not isinstance(value, str) or value not in allowed for value in values)
                or len(set(values)) != len(values)):
            raise InvalidProviderResponse("Selection contains unsupported values")
    return selection


def analyze(subject: Subject, request: AnalystRequest, alerts, events, provider: Provider | None):
    context, local_ids = redacted_context(subject, request.focus, alerts, events)
    by_ref = {event["ref"]: event for event in context["evidence"]}
    rules = list(dict.fromkeys(alert["rule"] for alert in context["detections"]))
    preferred = {"investigation": "failure", "remediation": "success"}.get(request.focus)
    ranked = sorted(by_ref.values(), key=lambda event: (
        event["relationship"] == "correlated",
        preferred is not None and event["outcome"] != preferred,
    ))
    refs = [event["ref"] for event in ranked[:4]]
    mode = "offline"
    notice = None
    if request.mode == "openai":
        if provider is None:
            notice = "OpenAI is unavailable. This analysis was generated offline."
        elif not refs or not rules:
            notice = "There is insufficient evidence for OpenAI prioritization. Showing offline analysis."
        else:
            try:
                selection = provider_selection(provider, context)
                refs, rules = selection["evidence_refs"], selection["rules"]
                mode = "openai"
            except (OSError, ValueError, KeyError, TypeError, RecursionError):
                notice = "OpenAI did not return a valid analysis. Showing offline analysis."

    counts = Counter(event["relationship"] for event in by_ref.values())
    outcomes = Counter(event["outcome"] for event in by_ref.values())
    guidance = [GUIDANCE[rule] for rule in rules[:4]] or [BASELINE]
    return Analysis(
        mode=mode,
        notice=notice,
        summary=(
            f"Reviewed {len(by_ref)} of {len(events)} selected events for this {subject}: "
            f"{counts['alert_evidence']} from linked detections and {counts['correlated']} correlated. "
            f"Recorded outcomes: {outcomes['success']} successful, {outcomes['failure']} failed, "
            f"and {outcomes['observed']} observed. Authorization and impact require verification."
        ),
        observations=[
            Observation(text=f"{by_ref[ref]['category'].replace('_', ' ').capitalize()} "
                             f"({by_ref[ref]['outcome']}), {by_ref[ref]['relationship'].replace('_', ' ')}.",
                        event_id=local_ids[ref])
            for ref in refs
        ],
        hypotheses=[item.hypothesis for item in guidance],
        investigation_steps=[item.investigation for item in guidance],
        remediation_suggestions=[item.remediation for item in guidance],
    )
