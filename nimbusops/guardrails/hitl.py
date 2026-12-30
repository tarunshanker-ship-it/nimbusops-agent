"""Explicit Human-in-the-Loop (HITL) confirmation gate for high-stakes actions."""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class PendingApproval:
    """Represents a high-stakes tool invocation paused for human confirmation."""

    approval_token: str
    tool_name: str
    target_service: str
    action_summary: str


class HumanApprovalGate:
    """Enforces two-step confirmation tokens before destructive or P1 actions execute."""

    def __init__(self) -> None:
        self._pending: dict[str, PendingApproval] = {}

    def require_approval(
        self,
        *,
        tool_name: str,
        target_service: str,
        action_summary: str,
        human_approved: bool,
        approval_token: str | None,
    ) -> tuple[bool, PendingApproval | None, str]:
        """Verify explicit human confirmation or pause and issue a one-time token.

        Returns:
            Tuple of `(is_allowed, pending_approval, guidance_message)`.
        """
        if human_approved and approval_token:
            pending = self._pending.get(approval_token)
            if (
                pending is not None
                and pending.tool_name == tool_name
                and pending.target_service == target_service
            ):
                # Consume the single-use confirmation token.
                self._pending.pop(approval_token, None)
                return True, pending, "Human confirmation verified."
            return (
                False,
                None,
                (
                    "Invalid or expired approval_token. Re-request approval with "
                    "human_approved=False and ask the human engineer to confirm the "
                    "newly issued token."
                ),
            )

        token = f"HITL-{secrets.token_hex(4).upper()}"
        pending = PendingApproval(
            approval_token=token,
            tool_name=tool_name,
            target_service=target_service,
            action_summary=action_summary,
        )
        self._pending[token] = pending
        message = (
            f"HUMAN APPROVAL REQUIRED before running '{tool_name}' on '{target_service}'. "
            f"Proposed action: {action_summary}. Ask the human engineer to confirm, then "
            f"re-invoke with human_approved=True and approval_token='{token}'."
        )
        return False, pending, message

    def is_high_stakes(self, tool_name: str, args: dict[str, Any]) -> bool:
        """Return True if the tool invocation requires explicit HITL approval."""
        if tool_name == "execute_service_rollback_action":
            return True
        if tool_name == "create_critical_incident_ticket":
            return str(args.get("severity", "")).upper() == "P1"
        return False


DEFAULT_HITL_GATE = HumanApprovalGate()
