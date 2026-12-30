"""Action-specific synthetic SRE tools with strict JSON schemas & guided errors.

All telemetry, runbooks, tickets, and rollbacks operate exclusively on synthetic
in-memory/SQLite sandbox fixtures for the fictional company "Nimbus Retail Labs".
"""

from __future__ import annotations

import logging
import uuid
from typing import Any, Optional

from pydantic import ValidationError

from nimbusops.guardrails.hitl import DEFAULT_HITL_GATE
from nimbusops.memory.async_memory import AsyncMemoryConsolidator, MemoryWriteJob
from nimbusops.memory.session_store import PersistentIncidentMemoryStore
from nimbusops.observability.logging_config import configure_structured_logging, log_structured
from nimbusops.observability.tracing import traced_span
from nimbusops.schemas import (
    IncidentTicketRequest,
    IncidentTicketResponse,
    RollbackActionRequest,
    RollbackActionResponse,
    RunbookLookupRequest,
    RunbookLookupResponse,
    ServiceHealthRequest,
    ServiceHealthResponse,
    ServiceName,
    Severity,
    ToolErrorResponse,
)
from nimbusops.security.pii_redactor import PIIRedactor

try:
    from google.adk.tools.tool_context import ToolContext
except ImportError:  # pragma: no cover - allows offline unit testing without ADK installed
    ToolContext = Any  # type: ignore[misc, assignment]

_REDACTOR = PIIRedactor()
_LOGGER = configure_structured_logging(redactor=_REDACTOR)
_DEFAULT_MEMORY_STORE = PersistentIncidentMemoryStore(redactor=_REDACTOR)
_DEFAULT_CONSOLIDATOR = AsyncMemoryConsolidator(
    _DEFAULT_MEMORY_STORE,
    redactor=_REDACTOR,
    logger=_LOGGER,
)

# Strictly synthetic sandbox telemetry fixtures (Nimbus Retail Labs).
_SYNTHETIC_SERVICE_TELEMETRY: dict[ServiceName, dict[str, Any]] = {
    ServiceName.CHECKOUT_API: {
        "health_state": "CRITICAL",
        "error_rate_pct": 12.4,
        "p99_latency_ms": 2840,
        "active_version": "v2.15.0",
        "previous_stable_version": "v2.14.3",
        "recent_alerts": [
            "HTTP 503 spike on /v2/cart/finalize after v2.15.0 rollout",
            "Connection pool saturation on synthetic-payments-db-primary",
        ],
    },
    ServiceName.INVENTORY_SYNC: {
        "health_state": "DEGRADED",
        "error_rate_pct": 3.8,
        "p99_latency_ms": 1450,
        "active_version": "v1.9.2",
        "previous_stable_version": "v1.9.1",
        "recent_alerts": [
            "Pub/Sub dead-letter queue backlog > 500 messages",
        ],
    },
    ServiceName.AUTH_GATEWAY: {
        "health_state": "HEALTHY",
        "error_rate_pct": 0.04,
        "p99_latency_ms": 48,
        "active_version": "v4.3.0",
        "previous_stable_version": "v4.2.9",
        "recent_alerts": [],
    },
    ServiceName.SEARCH_INDEXER: {
        "health_state": "DEGRADED",
        "error_rate_pct": 2.1,
        "p99_latency_ms": 980,
        "active_version": "v3.1.4",
        "previous_stable_version": "v3.1.3",
        "recent_alerts": [
            "Batch re-index lag exceeded 15-minute SLO threshold",
        ],
    },
}

_SYNTHETIC_RUNBOOKS: dict[ServiceName, dict[str, Any]] = {
    ServiceName.CHECKOUT_API: {
        "runbook_id": "RB-CHECKOUT-503",
        "title": "Checkout API 503 Error Spike & DB Pool Exhaustion",
        "recommended_steps": [
            "Verify recent deployment version and error rate trend across regions.",
            "Confirm connection-pool saturation metric in synthetic telemetry.",
            "If error_rate_pct > 5% after a new rollout, request HITL approval to "
            "roll back to previous_stable_version.",
            "Open a P1 incident ticket (after HITL approval) for post-mortem tracking.",
        ],
        "rollback_eligible": True,
        "escalation_team": "synthetic-checkout-sre",
    },
    ServiceName.INVENTORY_SYNC: {
        "runbook_id": "RB-INVENTORY-DLQ",
        "title": "Inventory Sync Dead-Letter Queue Backlog Remediation",
        "recommended_steps": [
            "Inspect malformed payload rate in synthetic dead-letter topic.",
            "Scale worker concurrency and replay poison-free batches.",
            "Create a P2 incident ticket if backlog persists > 30 minutes.",
        ],
        "rollback_eligible": True,
        "escalation_team": "synthetic-supply-platform",
    },
    ServiceName.AUTH_GATEWAY: {
        "runbook_id": "RB-AUTH-LATENCY",
        "title": "Auth Gateway Token Validation & Edge Latency Triage",
        "recommended_steps": [
            "Validate JWKS cache hit ratio and edge certificate expiry.",
            "Escalate to synthetic-identity-sre only if error rate exceeds 0.5%.",
        ],
        "rollback_eligible": False,
        "escalation_team": "synthetic-identity-sre",
    },
    ServiceName.SEARCH_INDEXER: {
        "runbook_id": "RB-SEARCH-LAG",
        "title": "Search Indexer Ingestion Lag Recovery",
        "recommended_steps": [
            "Check incremental batch queue depth and memory pressure.",
            "Trigger graceful worker restart or create a P3 follow-up ticket.",
        ],
        "rollback_eligible": True,
        "escalation_team": "synthetic-discovery-sre",
    },
}


def _validation_error_payload(
    exc: ValidationError,
    hint: str,
    examples: list[str],
) -> dict[str, Any]:
    """Convert Pydantic validation errors into guided recovery instructions."""
    details = "; ".join(
        f"{'.'.join(str(loc) for loc in err['loc'])}: {err['msg']}"
        for err in exc.errors()
    )
    return ToolErrorResponse(
        error_code="INVALID_INPUT_SCHEMA",
        message=f"Input validation failed: {details}",
        recovery_instructions=hint,
        valid_examples=examples,
    ).model_dump()


def diagnose_service_health(
    service_name: str,
    region: str = "us-central1",
) -> dict[str, Any]:
    """Inspect real-time synthetic health metrics, alerts, and versions for a service.

    Call this tool FIRST whenever an engineer reports latency, errors, or outages
    on any Nimbus Retail Labs service. Never guess version numbers or error rates.

    Args:
        service_name: Exact synthetic service ID. Must be one of:
            `checkout-api`, `inventory-sync`, `auth-gateway`, or `search-indexer`.
        region: Cloud region formatted like `us-central1` or `us-east1`.

    Returns:
        Strict JSON dictionary matching `ServiceHealthResponse` containing
        `health_state`, `error_rate_pct`, `p99_latency_ms`, `active_version`,
        `previous_stable_version`, and `recent_alerts` — or a guided
        `ToolErrorResponse` with valid examples if arguments are invalid.
    """
    with traced_span(
        "tool.diagnose_service_health",
        attributes={"service_name": service_name, "region": region},
        redactor=_REDACTOR,
    ):
        try:
            req = ServiceHealthRequest(service_name=service_name, region=region)
        except ValidationError as exc:
            return _validation_error_payload(
                exc,
                hint=(
                    "Pass one of the four valid synthetic service names and a lowercase "
                    "region like 'us-central1', then retry diagnose_service_health."
                ),
                examples=[
                    "diagnose_service_health(service_name='checkout-api', region='us-central1')",
                    "diagnose_service_health(service_name='inventory-sync', region='us-east1')",
                ],
            )

        fixture = _SYNTHETIC_SERVICE_TELEMETRY[req.service_name]
        resp = ServiceHealthResponse(
            service_name=req.service_name,
            region=req.region,
            **fixture,
        )
        return resp.model_dump(mode="json")


def lookup_synthetic_runbook(
    service_name: str,
    symptom_keywords: str,
) -> dict[str, Any]:
    """Retrieve the matching Nimbus Retail Labs incident response runbook.

    Use this tool right after `diagnose_service_health` to get approved mitigation
    steps, rollback eligibility, and the owning escalation queue.

    Args:
        service_name: Exact synthetic service ID (`checkout-api`, `inventory-sync`,
            `auth-gateway`, or `search-indexer`).
        symptom_keywords: Short description of the observed alert or failure mode
            (2–200 characters, e.g., `'503 spike'` or `'dead-letter backlog'`).

    Returns:
        Strict JSON dictionary matching `RunbookLookupResponse` with `runbook_id`,
        `recommended_steps`, `rollback_eligible`, and `escalation_team`, or a
        guided `ToolErrorResponse` on schema error.
    """
    with traced_span(
        "tool.lookup_synthetic_runbook",
        attributes={"service_name": service_name, "symptom_keywords": symptom_keywords},
        redactor=_REDACTOR,
    ):
        try:
            req = RunbookLookupRequest(
                service_name=service_name,
                symptom_keywords=symptom_keywords,
            )
        except ValidationError as exc:
            return _validation_error_payload(
                exc,
                hint=(
                    "Provide a supported synthetic service_name and a concise 2-200 char "
                    "symptom_keywords string, then retry lookup_synthetic_runbook."
                ),
                examples=[
                    "lookup_synthetic_runbook("
                    "service_name='checkout-api', symptom_keywords='503 error spike')"
                ],
            )

        entry = _SYNTHETIC_RUNBOOKS[req.service_name]
        resp = RunbookLookupResponse(service_name=req.service_name, **entry)
        return resp.model_dump(mode="json")


def retrieve_prior_incident_memories(
    query: str,
    service_name: str = "",
    user_id: str = "default-oncall",
) -> dict[str, Any]:
    """Search persistent, PII-scrubbed long-term memories of past synthetic incidents.

    Use this tool to check whether similar alerts, tickets, or rollbacks occurred in
    previous sessions for the requesting user/team.

    Args:
        query: Natural-language search query (e.g., `'checkout-api 503 rollback'`).
        service_name: Optional synthetic service filter to narrow memory retrieval.
        user_id: Logical user/team namespace enforcing strict per-user memory isolation.

    Returns:
        Dictionary with `status`, `matches` (ranked by Relevance + Recency + Importance),
        and `count` — or a guided `ToolErrorResponse` if the query is empty.
    """
    with traced_span(
        "tool.retrieve_prior_incident_memories",
        attributes={"service_name": service_name or "all", "query": query},
        redactor=_REDACTOR,
    ):
        cleaned_query = _REDACTOR.redact_text(query.strip())
        if len(cleaned_query) < 2:
            return ToolErrorResponse(
                error_code="QUERY_TOO_SHORT",
                message="Search query must contain at least 2 non-whitespace characters.",
                recovery_instructions=(
                    "Pass a descriptive query naming the service or symptom "
                    "(e.g., 'checkout-api 503 spike') and retry."
                ),
                valid_examples=[
                    "retrieve_prior_incident_memories("
                    "query='checkout-api rollback', service_name='checkout-api')"
                ],
            ).model_dump()

        matches = _DEFAULT_MEMORY_STORE.search_memories(
            user_id=user_id,
            query=cleaned_query,
            service_name=service_name or None,
            top_k=5,
        )
        return {"status": "ok", "count": len(matches), "matches": matches}


def create_critical_incident_ticket(
    service_name: str,
    severity: str,
    title: str,
    summary: str,
    human_approved: bool = False,
    approval_token: str = "",
    tool_context: Optional[ToolContext] = None,
) -> dict[str, Any]:
    """Create a synthetic incident ticket and asynchronously archive it in long-term memory.

    For `P1` (Critical) tickets, this action is gated by a mandatory Human-in-the-Loop
    (HITL) confirmation hook: first call with `human_approved=False` to obtain an
    `approval_token`, present the summary to the engineer, and only re-call with
    `human_approved=True` and that token after explicit confirmation.

    Args:
        service_name: Affected synthetic service ID (`checkout-api`, `inventory-sync`,
            `auth-gateway`, or `search-indexer`).
        severity: Incident severity (`P1`, `P2`, `P3`, or `P4`).
        title: Concise 8–120 character headline (auto-scrubbed for PII).
        summary: 15–1000 character diagnostic impact summary (auto-scrubbed for PII).
        human_approved: Set True ONLY after the human engineer confirms a P1 escalation.
        approval_token: One-time HITL token returned on the initial P1 dry-run call.
        tool_context: Injected automatically by ADK runtime (never supplied by LLM).

    Returns:
        Strict JSON matching `IncidentTicketResponse` (`status='ok'` or
        `'approval_required'`), or a guided `ToolErrorResponse` on validation failure.
    """
    with traced_span(
        "tool.create_critical_incident_ticket",
        attributes={"service_name": service_name, "severity": severity},
        redactor=_REDACTOR,
    ):
        try:
            req = IncidentTicketRequest(
                service_name=service_name,
                severity=str(severity).upper(),
                title=_REDACTOR.redact_text(title),
                summary=_REDACTOR.redact_text(summary),
                human_approved=human_approved,
                approval_token=approval_token or None,
            )
        except ValidationError as exc:
            return _validation_error_payload(
                exc,
                hint=(
                    "Ensure service_name is valid, severity is P1-P4, title is 8-120 chars, "
                    "and summary is 15-1000 chars, then retry."
                ),
                examples=[
                    "create_critical_incident_ticket(service_name='checkout-api', severity='P1', "
                    "title='Checkout API 503 spike on v2.15.0', "
                    "summary='Error rate reached 12.4% after v2.15.0 rollout; rollback advised.')"
                ],
            )

        # Direct HITL enforcement for P1 when invoked outside ADK before_tool_callback.
        state = getattr(tool_context, "state", None)
        already_verified = (
            hasattr(state, "get")
            and req.approval_token is not None
            and state.get("_hitl_verified_token") == req.approval_token
        )
        if req.severity == Severity.P1 and not already_verified:
            allowed, pending, msg = DEFAULT_HITL_GATE.require_approval(
                tool_name="create_critical_incident_ticket",
                target_service=req.service_name.value,
                action_summary=f"Create P1 ticket '{req.title}'",
                human_approved=req.human_approved,
                approval_token=req.approval_token,
            )
            if not allowed:
                return IncidentTicketResponse(
                    status="approval_required",
                    severity=req.severity,
                    service_name=req.service_name,
                    assigned_queue=_SYNTHETIC_RUNBOOKS[req.service_name]["escalation_team"],
                    approval_token=pending.approval_token if pending else None,
                    message=msg,
                ).model_dump(mode="json")

        ticket_id = f"NIM-{uuid.uuid4().hex[:6].upper()}"
        queue = _SYNTHETIC_RUNBOOKS[req.service_name]["escalation_team"]

        # Schedule non-blocking background memory consolidation (zero hot-path latency).
        user_id = (
            str(state.get("user_id", "default-oncall"))
            if hasattr(state, "get")
            else "default-oncall"
        )
        _DEFAULT_CONSOLIDATOR.enqueue_non_blocking(
            MemoryWriteJob(
                user_id=user_id,
                service_name=req.service_name.value,
                fact_key=f"ticket:{ticket_id}",
                fact_summary=f"[{req.severity.value}] {req.title} — {req.summary}",
                importance=0.95 if req.severity == Severity.P1 else 0.75,
            )
        )
        log_structured(
            _LOGGER,
            logging.INFO,
            "SYNTHETIC_TICKET_CREATED",
            f"Created synthetic ticket {ticket_id} for {req.service_name.value}",
            ticket_id=ticket_id,
            service_name=req.service_name.value,
            severity=req.severity.value,
        )
        return IncidentTicketResponse(
            status="ok",
            ticket_id=ticket_id,
            severity=req.severity,
            service_name=req.service_name,
            assigned_queue=queue,
            message=f"Synthetic {req.severity.value} ticket {ticket_id} assigned to {queue}.",
        ).model_dump(mode="json")


def execute_service_rollback_action(
    service_name: str,
    target_version: str,
    reason: str,
    human_approved: bool = False,
    approval_token: str = "",
    tool_context: Optional[ToolContext] = None,
) -> dict[str, Any]:
    """Roll back a synthetic production service to a verified prior stable version.

    HIGH-STAKES ACTION: Always requires explicit Human-in-the-Loop (HITL) approval.
    First invoke with `human_approved=False` to generate a one-time `approval_token`,
    present the rollback plan to the engineer, and only re-invoke with
    `human_approved=True` and the matching `approval_token` after confirmation.

    Args:
        service_name: Synthetic service to roll back (`checkout-api`, `inventory-sync`,
            `auth-gateway`, or `search-indexer`).
        target_version: Semantic version tag matching `vX.Y.Z` (use
            `previous_stable_version` returned by `diagnose_service_health`).
        reason: 10–500 character root-cause justification (auto-scrubbed for PII).
        human_approved: Must be True only after explicit human confirmation.
        approval_token: One-time HITL token generated on the initial dry-run call.
        tool_context: Injected automatically by ADK runtime (never supplied by LLM).

    Returns:
        Strict JSON matching `RollbackActionResponse`, or a guided `ToolErrorResponse`
        if validation fails or the service is not rollback-eligible.
    """
    with traced_span(
        "tool.execute_service_rollback_action",
        attributes={"service_name": service_name, "target_version": target_version},
        redactor=_REDACTOR,
    ):
        try:
            req = RollbackActionRequest(
                service_name=service_name,
                target_version=target_version,
                reason=_REDACTOR.redact_text(reason),
                human_approved=human_approved,
                approval_token=approval_token or None,
            )
        except ValidationError as exc:
            return _validation_error_payload(
                exc,
                hint=(
                    "Call diagnose_service_health first to obtain previous_stable_version "
                    "(format 'vX.Y.Z') and provide a 10+ character reason."
                ),
                examples=[
                    "execute_service_rollback_action(service_name='checkout-api', "
                    "target_version='v2.14.3', reason='Mitigate 12.4% 503 spike from v2.15.0')"
                ],
            )

        if not _SYNTHETIC_RUNBOOKS[req.service_name]["rollback_eligible"]:
            return ToolErrorResponse(
                error_code="ROLLBACK_NOT_PERMITTED",
                message=(
                    f"Automated rollback is disabled for '{req.service_name.value}' "
                    "per synthetic runbook policy."
                ),
                recovery_instructions=(
                    "Do not retry rollback for this service. Instead follow the runbook "
                    "steps and open an incident ticket with create_critical_incident_ticket."
                ),
                valid_examples=[
                    f"create_critical_incident_ticket(service_name='{req.service_name.value}', "
                    "severity='P2', title='Manual escalation required', "
                    "summary='Automated rollback blocked by runbook policy.')"
                ],
            ).model_dump()

        state = getattr(tool_context, "state", None)
        already_verified = (
            hasattr(state, "get")
            and req.approval_token is not None
            and state.get("_hitl_verified_token") == req.approval_token
        )
        if not already_verified:
            allowed, pending, msg = DEFAULT_HITL_GATE.require_approval(
                tool_name="execute_service_rollback_action",
                target_service=req.service_name.value,
                action_summary=f"Rollback {req.service_name.value} to {req.target_version}",
                human_approved=req.human_approved,
                approval_token=req.approval_token,
            )
            if not allowed:
                return RollbackActionResponse(
                    status="approval_required",
                    service_name=req.service_name,
                    target_version=req.target_version,
                    approval_token=pending.approval_token if pending else None,
                    message=msg,
                ).model_dump(mode="json")

        deployment_id = f"ROLLBACK-{uuid.uuid4().hex[:8].upper()}"
        user_id = (
            str(state.get("user_id", "default-oncall"))
            if hasattr(state, "get")
            else "default-oncall"
        )
        _DEFAULT_CONSOLIDATOR.enqueue_non_blocking(
            MemoryWriteJob(
                user_id=user_id,
                service_name=req.service_name.value,
                fact_key=f"rollback:{req.target_version}",
                fact_summary=(
                    f"Rolled back {req.service_name.value} to {req.target_version} "
                    f"(deployment {deployment_id}): {req.reason}"
                ),
                importance=0.95,
            )
        )
        log_structured(
            _LOGGER,
            logging.INFO,
            "SYNTHETIC_ROLLBACK_EXECUTED",
            f"Executed synthetic rollback {deployment_id} for {req.service_name.value}",
            deployment_id=deployment_id,
            service_name=req.service_name.value,
            target_version=req.target_version,
        )
        return RollbackActionResponse(
            status="ok",
            service_name=req.service_name,
            target_version=req.target_version,
            deployment_id=deployment_id,
            message=(
                f"Synthetic rollback {deployment_id} succeeded: "
                f"{req.service_name.value} restored to {req.target_version}."
            ),
        ).model_dump(mode="json")
