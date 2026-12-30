"""Persistent session state and vector-indexed incident memory store.

Uses ADK `DatabaseSessionService` for durable cross-turn conversational sessions
(SQLite via aiosqlite locally, Cloud SQL PostgreSQL in production), paired with
a lightweight SQLite-backed vector-similarity memory store (with optional Vertex
AI Agent Engine Memory Bank backend toggle).
"""

from __future__ import annotations

import json
import math
import os
import re
import sqlite3
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from nimbusops.config import NimbusOpsConfig
from nimbusops.security.pii_redactor import PIIRedactor


def build_session_service(config: NimbusOpsConfig) -> Any:
    """Create a persistent ADK DatabaseSessionService for multi-turn state.

    Ensures the local SQLite directory exists when using a local `sqlite+aiosqlite`
    connection string, or connects directly to Cloud SQL / PostgreSQL in production.
    """
    if config.session_db_url.startswith("sqlite"):
        db_file = config.session_db_url.split("///", maxsplit=1)[-1]
        if db_file and db_file != ":memory:":
            Path(db_file).parent.mkdir(parents=True, exist_ok=True)

    from google.adk.sessions import (  # pylint: disable=import-outside-toplevel
        DatabaseSessionService,
    )

    return DatabaseSessionService(db_url=config.session_db_url)


def build_memory_service(config: NimbusOpsConfig) -> Any:
    """Create a Vertex AI Memory Bank service in GCP or InMemoryMemoryService locally."""
    if config.enable_vertex_memory_bank and config.gcp_project and config.agent_engine_id:
        from google.adk.memory import (  # pylint: disable=import-outside-toplevel
            VertexAiMemoryBankService,
        )

        return VertexAiMemoryBankService(
            project=config.gcp_project,
            location=config.gcp_location,
            agent_engine_id=config.agent_engine_id,
        )

    from google.adk.memory import InMemoryMemoryService  # pylint: disable=import-outside-toplevel

    return InMemoryMemoryService()


def _tokenize(text: str) -> Counter[str]:
    tokens = re.findall(r"[a-z0-9_-]{2,}", text.lower())
    return Counter(tokens)


def _cosine_similarity(a: Counter[str], b: Counter[str]) -> float:
    if not a or not b:
        return 0.0
    common = set(a) & set(b)
    dot = sum(a[k] * b[k] for k in common)
    norm_a = math.sqrt(sum(v * v for v in a.values()))
    norm_b = math.sqrt(sum(v * v for v in b.values()))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return dot / (norm_a * norm_b)


class PersistentIncidentMemoryStore:
    """SQLite-persisted long-term incident memory with semantic scoring & PII scrubbing."""

    def __init__(
        self,
        db_path: str = "./data/nimbusops_memory.db",
        *,
        redactor: PIIRedactor | None = None,
    ) -> None:
        self._db_path = db_path
        self._redactor = redactor or PIIRedactor()
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._init_schema()

    def _init_schema(self) -> None:
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS incident_memories (
                memory_id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                service_name TEXT NOT NULL,
                fact_key TEXT NOT NULL,
                fact_summary TEXT NOT NULL,
                importance REAL NOT NULL DEFAULT 0.7,
                vector_json TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                UNIQUE(user_id, service_name, fact_key)
            )
            """
        )
        self._conn.commit()

    def upsert_memory(
        self,
        *,
        memory_id: str,
        user_id: str,
        service_name: str,
        fact_key: str,
        fact_summary: str,
        importance: float = 0.8,
    ) -> dict[str, Any]:
        """Scrub PII and atomically CREATE or UPDATE a consolidated memory fact."""
        scrubbed_summary = self._redactor.redact_text(fact_summary)
        scrubbed_key = self._redactor.redact_text(fact_key)
        tokens = _tokenize(f"{service_name} {scrubbed_key} {scrubbed_summary}")
        vector_json = json.dumps(dict(tokens))
        now = datetime.now(timezone.utc).isoformat()

        existing = self._conn.execute(
            """
            SELECT memory_id FROM incident_memories
            WHERE user_id = ? AND service_name = ? AND fact_key = ?
            """,
            (user_id, service_name, scrubbed_key),
        ).fetchone()

        operation = "UPDATE" if existing else "CREATE"
        effective_id = existing[0] if existing else memory_id

        self._conn.execute(
            """
            INSERT INTO incident_memories (
                memory_id, user_id, service_name, fact_key, fact_summary,
                importance, vector_json, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(user_id, service_name, fact_key) DO UPDATE SET
                fact_summary = excluded.fact_summary,
                importance = excluded.importance,
                vector_json = excluded.vector_json,
                updated_at = excluded.updated_at
            """,
            (
                effective_id,
                user_id,
                service_name,
                scrubbed_key,
                scrubbed_summary,
                float(max(0.0, min(1.0, importance))),
                vector_json,
                now,
            ),
        )
        self._conn.commit()
        return {
            "operation": operation,
            "memory_id": effective_id,
            "service_name": service_name,
            "fact_key": scrubbed_key,
            "fact_summary": scrubbed_summary,
            "updated_at": now,
        }

    def delete_memory(self, *, user_id: str, memory_id: str) -> bool:
        """Delete a user-scoped memory record (supports right-to-be-forgotten)."""
        cursor = self._conn.execute(
            "DELETE FROM incident_memories WHERE user_id = ? AND memory_id = ?",
            (user_id, memory_id),
        )
        self._conn.commit()
        return cursor.rowcount > 0

    def search_memories(
        self,
        *,
        user_id: str,
        query: str,
        service_name: str | None = None,
        top_k: int = 5,
    ) -> list[dict[str, Any]]:
        """Retrieve user-isolated memories scored by Relevance + Recency + Importance."""
        query_vec = _tokenize(query)
        sql = (
            "SELECT memory_id, service_name, fact_key, fact_summary, importance, "
            "vector_json, updated_at FROM incident_memories WHERE user_id = ?"
        )
        params: list[Any] = [user_id]
        if service_name:
            sql += " AND service_name = ?"
            params.append(service_name)

        rows = self._conn.execute(sql, params).fetchall()
        now = datetime.now(timezone.utc)
        scored: list[tuple[float, dict[str, Any]]] = []
        for row in rows:
            mem_id, svc, key, summary, importance, vec_json, updated_at = row
            doc_vec = Counter(json.loads(vec_json))
            relevance = _cosine_similarity(query_vec, doc_vec)
            age_days = max(
                0.0,
                (now - datetime.fromisoformat(updated_at)).total_seconds() / 86400.0,
            )
            recency = 1.0 / (1.0 + 0.1 * age_days)
            composite = 0.6 * relevance + 0.25 * recency + 0.15 * float(importance)
            scored.append(
                (
                    composite,
                    {
                        "memory_id": mem_id,
                        "service_name": svc,
                        "fact_key": key,
                        "fact_summary": summary,
                        "score": round(composite, 4),
                        "updated_at": updated_at,
                    },
                )
            )

        scored.sort(key=lambda item: item[0], reverse=True)
        return [entry for _score, entry in scored[:top_k]]

    def close(self) -> None:
        """Close the underlying SQLite connection cleanly."""
        self._conn.close()
        if self._db_path != ":memory:" and not os.path.exists(self._db_path):
            return
