"""Explicit Intent vs. Outcome telemetry capture for agent tool executions."""

from __future__ import annotations

import logging
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from nimbusops.observability.logging_config import configure_structured_logging, log_structured
from nimbusops.security.pii_redactor import PIIRedactor


@dataclass
class ActionIntentRecord:
    """Captured BEFORE a tool or model step executes."""

    action_id: str
    agent_name: str
    intended_action: str
    intended_args: dict[str, Any]
    rationale: str
    started_monotonic: float = field(default_factory=time.monotonic)


@dataclass
class ActionOutcomeRecord:
    """Captured AFTER execution to pair actual results with original intent."""

    action_id: str
    agent_name: str
    intended_action: str
    actual_status: str
    matched_intent: bool
    duration_ms: float
    outcome_summary: str
    error_code: str | None = None


class IntentOutcomeTracker:
    """Records paired ACTION_INTENT and ACTION_OUTCOME structured log entries."""

    def __init__(
        self,
        *,
        logger: logging.Logger | None = None,
        redactor: PIIRedactor | None = None,
    ) -> None:
        self._redactor = redactor or PIIRedactor()
        self._logger = logger or configure_structured_logging(redactor=self._redactor)
        self._pending: dict[str, ActionIntentRecord] = {}
        self.history: list[dict[str, Any]] = []

    def record_intent(
        self,
        *,
        agent_name: str,
        intended_action: str,
        intended_args: dict[str, Any],
        rationale: str = "",
    ) -> str:
        """Log the agent's intended action BEFORE execution and return action_id."""
        action_id = f"act-{uuid.uuid4().hex[:10]}"
        safe_args = self._redactor.redact_structure(intended_args)
        safe_rationale = self._redactor.redact_text(rationale or f"Invoke {intended_action}")
        record = ActionIntentRecord(
            action_id=action_id,
            agent_name=agent_name,
            intended_action=intended_action,
            intended_args=safe_args,
            rationale=safe_rationale,
        )
        self._pending[action_id] = record
        entry = {
            "phase": "INTENT",
            "action_id": action_id,
            "agent_name": agent_name,
            "intended_action": intended_action,
            "intended_args": safe_args,
            "rationale": safe_rationale,
        }
        self.history.append(entry)
        log_structured(
            self._logger,
            logging.INFO,
            "ACTION_INTENT",
            f"Agent '{agent_name}' intends to execute '{intended_action}'",
            **entry,
        )
        return action_id

    def record_outcome(
        self,
        action_id: str,
        *,
        actual_status: str,
        outcome_summary: str,
        error_code: str | None = None,
    ) -> ActionOutcomeRecord:
        """Log the actual outcome AFTER execution and pair it with its intent."""
        intent = self._pending.pop(action_id, None)
        elapsed_ms = (
            round((time.monotonic() - intent.started_monotonic) * 1000.0, 2)
            if intent is not None
            else 0.0
        )
        agent_name = intent.agent_name if intent else "unknown"
        intended_action = intent.intended_action if intent else "unknown"
        matched_intent = actual_status == "ok"
        safe_summary = self._redactor.redact_text(outcome_summary)

        outcome = ActionOutcomeRecord(
            action_id=action_id,
            agent_name=agent_name,
            intended_action=intended_action,
            actual_status=actual_status,
            matched_intent=matched_intent,
            duration_ms=elapsed_ms,
            outcome_summary=safe_summary,
            error_code=error_code,
        )
        entry = {
            "phase": "OUTCOME",
            "action_id": outcome.action_id,
            "agent_name": outcome.agent_name,
            "intended_action": outcome.intended_action,
            "actual_status": outcome.actual_status,
            "matched_intent": outcome.matched_intent,
            "duration_ms": outcome.duration_ms,
            "outcome_summary": outcome.outcome_summary,
            "error_code": outcome.error_code,
        }
        self.history.append(entry)
        log_level = logging.INFO if matched_intent else logging.WARNING
        log_structured(
            self._logger,
            log_level,
            "ACTION_OUTCOME",
            f"Action '{intended_action}' finished with status '{actual_status}'",
            **entry,
        )
        return outcome
