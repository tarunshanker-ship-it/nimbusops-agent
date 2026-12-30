"""Strict Pydantic v2 JSON schemas for NimbusOps tools and guardrails."""

from __future__ import annotations

from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class Severity(str, Enum):
    """Standardized incident severity levels."""

    P1 = "P1"
    P2 = "P2"
    P3 = "P3"
    P4 = "P4"


class ServiceName(str, Enum):
    """Synthetic services managed by Nimbus Retail Labs."""

    CHECKOUT_API = "checkout-api"
    INVENTORY_SYNC = "inventory-sync"
    AUTH_GATEWAY = "auth-gateway"
    SEARCH_INDEXER = "search-indexer"


class ToolErrorResponse(BaseModel):
    """Structured, guided error response returned to the LLM for self-recovery."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["error"] = "error"
    error_code: str = Field(..., description="Machine-readable error category.")
    message: str = Field(..., description="Human-readable explanation of what failed.")
    recovery_instructions: str = Field(
        ...,
        description="Explicit next-step guidance the agent should follow to recover.",
    )
    valid_examples: list[str] = Field(
        default_factory=list,
        description="Valid argument values or example calls for immediate retry.",
    )


class ServiceHealthRequest(BaseModel):
    """Validated input schema for diagnosing a synthetic service's health."""

    model_config = ConfigDict(extra="forbid")

    service_name: ServiceName = Field(
        ...,
        description="Target synthetic service identifier.",
    )
    region: str = Field(
        default="us-central1",
        pattern=r"^[a-z]+-[a-z]+[0-9]+$",
        description="Cloud region in standard format (e.g., us-central1, us-east1).",
    )


class ServiceHealthResponse(BaseModel):
    """Validated output schema returned by diagnose_service_health."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ok"] = "ok"
    service_name: ServiceName
    region: str
    health_state: Literal["HEALTHY", "DEGRADED", "CRITICAL"]
    error_rate_pct: float = Field(..., ge=0.0, le=100.0)
    p99_latency_ms: int = Field(..., ge=0)
    active_version: str
    previous_stable_version: str
    recent_alerts: list[str] = Field(default_factory=list)


class RunbookLookupRequest(BaseModel):
    """Validated input schema for searching synthetic incident runbooks."""

    model_config = ConfigDict(extra="forbid")

    service_name: ServiceName = Field(
        ...,
        description="Synthetic service whose runbook should be retrieved.",
    )
    symptom_keywords: str = Field(
        ...,
        min_length=2,
        max_length=200,
        description="Short symptom description (e.g., '503 error spike', 'token timeout').",
    )


class RunbookLookupResponse(BaseModel):
    """Validated output schema returned by lookup_synthetic_runbook."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ok"] = "ok"
    service_name: ServiceName
    runbook_id: str
    title: str
    recommended_steps: list[str]
    rollback_eligible: bool
    escalation_team: str


class IncidentTicketRequest(BaseModel):
    """Validated input schema for creating a synthetic incident ticket."""

    model_config = ConfigDict(extra="forbid")

    service_name: ServiceName = Field(..., description="Affected synthetic service.")
    severity: Severity = Field(..., description="Incident severity (P1 through P4).")
    title: str = Field(
        ...,
        min_length=8,
        max_length=120,
        description="Concise incident headline without raw PII.",
    )
    summary: str = Field(
        ...,
        min_length=15,
        max_length=1000,
        description="Diagnostic evidence and impact summary.",
    )
    human_approved: bool = Field(
        default=False,
        description="Required to be True (with approval_token) for P1 escalations.",
    )
    approval_token: str | None = Field(
        default=None,
        description="Confirmation token issued by the HITL gate for high-stakes actions.",
    )


class IncidentTicketResponse(BaseModel):
    """Validated output schema returned by create_critical_incident_ticket."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ok", "approval_required"]
    ticket_id: str | None = None
    severity: Severity
    service_name: ServiceName
    assigned_queue: str
    approval_token: str | None = None
    message: str


class RollbackActionRequest(BaseModel):
    """Validated input schema for rolling back a synthetic production service."""

    model_config = ConfigDict(extra="forbid")

    service_name: ServiceName = Field(..., description="Service to roll back.")
    target_version: str = Field(
        ...,
        pattern=r"^v[0-9]+\.[0-9]+\.[0-9]+$",
        description="Target semantic version tag (e.g., v2.14.1).",
    )
    reason: str = Field(
        ...,
        min_length=10,
        max_length=500,
        description="Root-cause justification referencing diagnostic findings.",
    )
    human_approved: bool = Field(
        default=False,
        description="Must be True after explicit human confirmation.",
    )
    approval_token: str | None = Field(
        default=None,
        description="HITL approval token generated on the initial dry-run request.",
    )


class RollbackActionResponse(BaseModel):
    """Validated output schema returned by execute_service_rollback_action."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ok", "approval_required"]
    service_name: ServiceName
    target_version: str
    deployment_id: str | None = None
    approval_token: str | None = None
    message: str


class SelfEvalVerdict(BaseModel):
    """Structured output for the response self-evaluation safety/quality guardrail."""

    model_config = ConfigDict(extra="forbid")

    passed: bool
    violations: list[str] = Field(default_factory=list)
    redacted_text: str
    metadata: dict[str, Any] = Field(default_factory=dict)
