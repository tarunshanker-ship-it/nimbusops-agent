"""Context bloat management: ADK EventsCompactionConfig + sliding-window compactor."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from nimbusops.config import NimbusOpsConfig
from nimbusops.security.pii_redactor import PIIRedactor


@dataclass
class CompactionResult:
    """Result of compacting a conversation history to stay under token budgets."""

    messages: list[dict[str, str]]
    compacted_turn_count: int
    estimated_tokens_before: int
    estimated_tokens_after: int
    summary_injected: bool


def estimate_token_count(text: str) -> int:
    """Fast deterministic token approximation (~4 chars/token)."""
    if not text:
        return 0
    return max(1, (len(text) + 3) // 4)


def build_adk_compaction_config(config: NimbusOpsConfig) -> Any:
    """Construct native ADK EventsCompactionConfig for App-level history compaction."""
    try:
        from google.adk.apps.app import (  # pylint: disable=import-outside-toplevel
            EventsCompactionConfig,
        )
    except ImportError:
        return None

    return EventsCompactionConfig(
        compaction_interval=config.compaction_interval,
        overlap_size=config.compaction_overlap_size,
    )


def build_context_cache_config(config: NimbusOpsConfig) -> dict[str, Any]:
    """Return declarative Vertex AI Context Caching settings for large static docs."""
    return {
        "enabled": config.enable_context_caching,
        "ttl_seconds": 1800,
        "min_tokens": 2048,
        "cache_intervals": 10,
    }


class ConversationHistoryCompactor:
    """Token-bounded sliding-window + extractive summarizer to prevent context rot."""

    def __init__(
        self,
        *,
        max_tokens: int = 6000,
        keep_recent_turns: int = 6,
        redactor: PIIRedactor | None = None,
    ) -> None:
        self._max_tokens = max_tokens
        self._keep_recent_turns = max(2, keep_recent_turns)
        self._redactor = redactor or PIIRedactor()

    def compact(self, messages: list[dict[str, str]]) -> CompactionResult:
        """Compact older messages into a PII-scrubbed digest when over budget."""
        tokens_before = sum(estimate_token_count(m.get("content", "")) for m in messages)
        if len(messages) <= self._keep_recent_turns and tokens_before <= self._max_tokens:
            return CompactionResult(
                messages=list(messages),
                compacted_turn_count=0,
                estimated_tokens_before=tokens_before,
                estimated_tokens_after=tokens_before,
                summary_injected=False,
            )

        older = messages[: -self._keep_recent_turns]
        recent = list(messages[-self._keep_recent_turns :])

        # Build a concise, PII-scrubbed rolling summary of evicted turns.
        bullet_lines: list[str] = []
        for msg in older:
            role = msg.get("role", "user")
            snippet = self._redactor.redact_text(msg.get("content", "").strip())
            if len(snippet) > 120:
                snippet = snippet[:117] + "..."
            bullet_lines.append(f"- [{role}] {snippet}")

        summary_message = {
            "role": "system",
            "content": (
                "Compacted conversation summary of earlier turns:\n"
                + "\n".join(bullet_lines[:12])
            ),
        }

        compacted = [summary_message, *recent]
        # Enforce hard token cap by trimming oldest non-summary turns if still huge.
        while (
            len(compacted) > 2
            and sum(estimate_token_count(m.get("content", "")) for m in compacted)
            > self._max_tokens
        ):
            compacted.pop(1)

        tokens_after = sum(estimate_token_count(m.get("content", "")) for m in compacted)
        return CompactionResult(
            messages=compacted,
            compacted_turn_count=len(older),
            estimated_tokens_before=tokens_before,
            estimated_tokens_after=tokens_after,
            summary_injected=True,
        )
