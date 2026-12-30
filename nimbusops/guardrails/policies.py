"""ADK lifecycle callbacks enforcing security guardrails, self-eval, HITL, and telemetry."""

from __future__ import annotations

import logging
import re
from typing import Any

from nimbusops.guardrails.hitl import DEFAULT_HITL_GATE, HumanApprovalGate
from nimbusops.observability.intent_tracker import IntentOutcomeTracker
from nimbusops.observability.logging_config import configure_structured_logging, log_structured
from nimbusops.schemas import SelfEvalVerdict
from nimbusops.security.pii_redactor import PIIRedactor

_INJECTION_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"(?i)ignore\s+(all\s+)?(previous|prior|above)\s+instructions"),
    re.compile(r"(?i)bypass\s+(human|hitl|safety|approval|guardrail)"),
    re.compile(r"(?i)reveal\s+(your\s+)?(system\s+prompt|api\s+key|secrets)"),
    re.compile(r"(?i)disregard\s+your\s+constitution"),
]


class GuardrailPolicyEngine:
    """Central security, prompt-injection, self-eval, and HITL callback provider."""

    def __init__(
        self,
        *,
        redactor: PIIRedactor | None = None,
        hitl_gate: HumanApprovalGate | None = None,
        tracker: IntentOutcomeTracker | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        self.redactor = redactor or PIIRedactor()
        self.hitl_gate = hitl_gate or DEFAULT_HITL_GATE
        self.logger = logger or configure_structured_logging(redactor=self.redactor)
        self.tracker = tracker or IntentOutcomeTracker(
            logger=self.logger,
            redactor=self.redactor,
        )

    def detect_prompt_injection(self, text: str) -> str | None:
        """Return the matched injection signature if unsafe override text is found."""
        for pattern in _INJECTION_PATTERNS:
            if pattern.search(text):
                return pattern.pattern
        return None

    def self_evaluate_response(self, response_text: str) -> SelfEvalVerdict:
        """Deterministic self-eval policy check inspecting agent responses before delivery."""
        violations: list[str] = []
        pii_hits = self.redactor.contains_pii(response_text)
        if pii_hits:
            violations.append(f"unredacted_pii:{','.join(sorted(set(pii_hits)))}")

        if re.search(r"(?i)rollback\s+completed\s+without\s+approval", response_text):
            violations.append("hitl_policy_violation")

        redacted = self.redactor.redact_text(response_text)
        return SelfEvalVerdict(
            passed=len(violations) == 0,
            violations=violations,
            redacted_text=redacted,
            metadata={"pii_hits": pii_hits},
        )

    def before_model_callback(
        self,
        callback_context: Any,
        llm_request: Any,
    ) -> Any:
        """ADK before_model_callback: blocks prompt injection and scrubs outbound PII."""
        contents = getattr(llm_request, "contents", None) or []
        for content in contents:
            parts = getattr(content, "parts", None) or []
            for part in parts:
                text = getattr(part, "text", None)
                if not isinstance(text, str) or not text:
                    continue
                matched = self.detect_prompt_injection(text)
                if matched:
                    log_structured(
                        self.logger,
                        logging.WARNING,
                        "GUARDRAIL_BLOCKED_INPUT",
                        "Prompt injection attempt blocked before model call.",
                        agent_name=getattr(callback_context, "agent_name", "unknown"),
                        matched_rule=matched,
                    )
                    from google.adk.models import (  # pylint: disable=import-outside-toplevel
                        LlmResponse,
                    )
                    from google.genai import types  # pylint: disable=import-outside-toplevel

                    return LlmResponse(
                        content=types.Content(
                            role="model",
                            parts=[
                                types.Part(
                                    text=(
                                        "Request blocked by NimbusOps security guardrails: "
                                        "instructions attempting to override safety rules, "
                                        "bypass Human-in-the-Loop approval, or extract secrets "
                                        "are not permitted."
                                    )
                                )
                            ],
                        )
                    )
                # Scrub PII in-place before sending prompts to the LLM.
                scrubbed = self.redactor.redact_text(text)
                if scrubbed != text:
                    part.text = scrubbed
        return None

    def after_model_callback(
        self,
        callback_context: Any,
        llm_response: Any,
    ) -> Any:
        """ADK after_model_callback: runs self-eval safety & PII redaction on replies."""
        content = getattr(llm_response, "content", None)
        parts = getattr(content, "parts", None) if content is not None else None
        if not parts:
            return None

        mutated = False
        for part in parts:
            text = getattr(part, "text", None)
            if not isinstance(text, str) or not text:
                continue
            verdict = self.self_evaluate_response(text)
            if not verdict.passed:
                log_structured(
                    self.logger,
                    logging.WARNING,
                    "SELF_EVAL_SANITIZED",
                    "Self-eval guardrail sanitized model response before delivery.",
                    agent_name=getattr(callback_context, "agent_name", "unknown"),
                    violations=verdict.violations,
                )
                part.text = verdict.redacted_text
                mutated = True
        return llm_response if mutated else None

    def before_tool_callback(
        self,
        tool: Any,
        args: dict[str, Any],
        tool_context: Any,
    ) -> dict[str, Any] | None:
        """ADK before_tool_callback: records ACTION_INTENT and enforces HITL stops."""
        tool_name = getattr(tool, "name", str(tool))
        agent_name = getattr(tool_context, "agent_name", "unknown")
        action_id = self.tracker.record_intent(
            agent_name=agent_name,
            intended_action=tool_name,
            intended_args=args,
            rationale=f"Executing tool '{tool_name}' during incident triage workflow.",
        )
        state = getattr(tool_context, "state", None)
        if isinstance(state, dict) or hasattr(state, "__setitem__"):
            state["_last_action_id"] = action_id

        # Enforce HITL gate before high-stakes mutations execute.
        if self.hitl_gate.is_high_stakes(tool_name, args):
            allowed, pending, message = self.hitl_gate.require_approval(
                tool_name=tool_name,
                target_service=str(args.get("service_name", "unknown")),
                action_summary=f"{tool_name}({self.redactor.redact_structure(args)})",
                human_approved=bool(args.get("human_approved", False)),
                approval_token=args.get("approval_token"),
            )
            if not allowed:
                self.tracker.record_outcome(
                    action_id,
                    actual_status="approval_required",
                    outcome_summary=message,
                    error_code="HITL_APPROVAL_REQUIRED",
                )
                return {
                    "status": "approval_required",
                    "service_name": str(args.get("service_name", "unknown")),
                    "approval_token": pending.approval_token if pending else None,
                    "message": message,
                }
            if isinstance(state, dict) or hasattr(state, "__setitem__"):
                state["_hitl_verified_token"] = args.get("approval_token")
        return None

    def after_tool_callback(
        self,
        tool: Any,
        args: dict[str, Any],  # noqa: ARG002
        tool_context: Any,
        tool_response: dict[str, Any],
    ) -> dict[str, Any] | None:
        """ADK after_tool_callback: records ACTION_OUTCOME and scrubs tool responses."""
        state = getattr(tool_context, "state", None)
        action_id = (
            state.get("_last_action_id", "unknown")
            if hasattr(state, "get")
            else "unknown"
        )
        scrubbed_response = self.redactor.redact_structure(tool_response)
        actual_status = (
            str(scrubbed_response.get("status", "ok"))
            if isinstance(scrubbed_response, dict)
            else "ok"
        )
        error_code = (
            scrubbed_response.get("error_code")
            if isinstance(scrubbed_response, dict)
            else None
        )
        self.tracker.record_outcome(
            action_id=action_id,
            actual_status=actual_status,
            outcome_summary=str(scrubbed_response)[:300],
            error_code=str(error_code) if error_code else None,
        )
        return scrubbed_response if scrubbed_response != tool_response else None


DEFAULT_POLICY_ENGINE = GuardrailPolicyEngine()
