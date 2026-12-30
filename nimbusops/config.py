"""Configuration and strategic model routing for NimbusOps."""

from __future__ import annotations

import os
from dataclasses import dataclass
from enum import Enum


class TaskComplexity(str, Enum):
    """Task complexity tier used for strategic Flash vs. Pro model routing."""

    FAST_TRIAGE = "fast_triage"
    DEEP_REASONING = "deep_reasoning"


@dataclass(frozen=True)
class NimbusOpsConfig:
    """Central runtime configuration loaded strictly from environment variables."""

    app_name: str = "nimbusops"
    gcp_project: str = ""
    gcp_location: str = "us-central1"
    use_vertex_ai: bool = True

    # Strategic model routing: Flash for high-volume triage, Pro for deep reasoning
    fast_model: str = "gemini-2.5-flash"
    reasoning_model: str = "gemini-2.5-pro"

    # History compaction & context caching controls
    compaction_interval: int = 4
    compaction_overlap_size: int = 1
    max_history_tokens: int = 6000
    sliding_window_turns: int = 8
    enable_context_caching: bool = True

    # Persistent session & memory stores
    session_db_url: str = "sqlite+aiosqlite:///./data/nimbusops_sessions.db"
    memory_db_path: str = "./data/nimbusops_memory.db"
    enable_vertex_memory_bank: bool = False
    agent_engine_id: str = ""

    # Security & observability toggles
    enable_secret_manager: bool = False
    gemini_api_key_secret_name: str = "nimbusops-gemini-api-key"
    enable_cloud_trace: bool = False
    enable_cloud_dlp: bool = False

    @classmethod
    def from_env(cls) -> "NimbusOpsConfig":
        """Build configuration from environment variables with safe defaults."""
        return cls(
            gcp_project=os.getenv("GOOGLE_CLOUD_PROJECT", ""),
            gcp_location=os.getenv("GOOGLE_CLOUD_LOCATION", "us-central1"),
            use_vertex_ai=os.getenv("GOOGLE_GENAI_USE_VERTEXAI", "true").lower() == "true",
            fast_model=os.getenv("NIMBUSOPS_FAST_MODEL", "gemini-2.5-flash"),
            reasoning_model=os.getenv("NIMBUSOPS_REASONING_MODEL", "gemini-2.5-pro"),
            compaction_interval=int(os.getenv("NIMBUSOPS_COMPACTION_INTERVAL", "4")),
            compaction_overlap_size=int(os.getenv("NIMBUSOPS_COMPACTION_OVERLAP", "1")),
            max_history_tokens=int(os.getenv("NIMBUSOPS_MAX_HISTORY_TOKENS", "6000")),
            sliding_window_turns=int(os.getenv("NIMBUSOPS_SLIDING_WINDOW_TURNS", "8")),
            session_db_url=os.getenv(
                "NIMBUSOPS_SESSION_DB_URL",
                "sqlite+aiosqlite:///./data/nimbusops_sessions.db",
            ),
            memory_db_path=os.getenv("NIMBUSOPS_MEMORY_DB_PATH", "./data/nimbusops_memory.db"),
            enable_vertex_memory_bank=(
                os.getenv("NIMBUSOPS_ENABLE_VERTEX_MEMORY_BANK", "false").lower() == "true"
            ),
            agent_engine_id=os.getenv("NIMBUSOPS_AGENT_ENGINE_ID", ""),
            enable_secret_manager=(
                os.getenv("NIMBUSOPS_ENABLE_SECRET_MANAGER", "false").lower() == "true"
            ),
            gemini_api_key_secret_name=os.getenv(
                "GEMINI_API_KEY_SECRET_NAME",
                "nimbusops-gemini-api-key",
            ),
            enable_cloud_trace=(
                os.getenv("NIMBUSOPS_ENABLE_CLOUD_TRACE", "false").lower() == "true"
            ),
            enable_cloud_dlp=os.getenv("NIMBUSOPS_ENABLE_CLOUD_DLP", "false").lower() == "true",
        )


class ModelRouter:
    """Routes requests strategically between fast (Flash) and reasoning (Pro) models."""

    def __init__(self, config: NimbusOpsConfig) -> None:
        self._config = config

    def select_model(
        self,
        complexity: TaskComplexity,
        severity: str | None = None,
    ) -> str:
        """Select Flash for low-latency triage or Pro for complex/P1-P2 planning.

        Args:
            complexity: Requested task complexity tier.
            severity: Optional incident severity (P1, P2, P3, P4). P1 and P2
                incidents automatically escalate to the reasoning model.

        Returns:
            Canonical Gemini model identifier string.
        """
        normalized_severity = (severity or "").strip().upper()
        if complexity == TaskComplexity.DEEP_REASONING or normalized_severity in {"P1", "P2"}:
            return self._config.reasoning_model
        return self._config.fast_model
