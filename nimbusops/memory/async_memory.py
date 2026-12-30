"""Asynchronous background memory extraction and consolidation worker.

Prevents expensive memory ETL and deduplication from blocking the user-facing
hot path. All memories are scrubbed for PII prior to persistence.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from dataclasses import dataclass
from typing import Any

from nimbusops.memory.session_store import PersistentIncidentMemoryStore
from nimbusops.observability.logging_config import configure_structured_logging, log_structured
from nimbusops.observability.tracing import traced_span
from nimbusops.security.pii_redactor import PIIRedactor


@dataclass(frozen=True)
class MemoryWriteJob:
    """Queued background job representing an incident fact to consolidate."""

    user_id: str
    service_name: str
    fact_key: str
    fact_summary: str
    importance: float = 0.8


class AsyncMemoryConsolidator:
    """Non-blocking background asyncio queue for memory extraction & consolidation."""

    def __init__(
        self,
        store: PersistentIncidentMemoryStore,
        *,
        redactor: PIIRedactor | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        self._store = store
        self._redactor = redactor or PIIRedactor()
        self._logger = logger or configure_structured_logging(redactor=self._redactor)
        self._queue: asyncio.Queue[MemoryWriteJob] = asyncio.Queue()
        self._worker_task: asyncio.Task[None] | None = None
        self.processed_count: int = 0

    def start(self) -> None:
        """Start the background asyncio consumer task if not already running."""
        if self._worker_task is None or self._worker_task.done():
            self._worker_task = asyncio.create_task(
                self._worker_loop(),
                name="nimbusops-async-memory-worker",
            )

    def enqueue_non_blocking(self, job: MemoryWriteJob) -> None:
        """Schedule memory consolidation asynchronously without blocking the turn."""
        try:
            asyncio.get_running_loop()
            self.start()
            self._queue.put_nowait(job)
        except RuntimeError:
            # No running event loop (e.g., synchronous unit test): persist safely.
            self._consolidate_single(job)

    async def flush(self, timeout_seconds: float = 5.0) -> None:
        """Wait until all queued background memory jobs have been persisted."""
        if self._worker_task is not None and not self._worker_task.done():
            await asyncio.wait_for(self._queue.join(), timeout=timeout_seconds)

    async def stop(self) -> None:
        """Drain queued jobs and shut down the background worker cleanly."""
        if self._worker_task is not None and not self._worker_task.done():
            await self.flush()
            self._worker_task.cancel()
            try:
                await self._worker_task
            except asyncio.CancelledError:
                pass

    async def _worker_loop(self) -> None:
        while True:
            job = await self._queue.get()
            try:
                await asyncio.to_thread(self._consolidate_single, job)
            finally:
                self._queue.task_done()

    def _consolidate_single(self, job: MemoryWriteJob) -> dict[str, Any]:
        """Scrub PII and execute CREATE/UPDATE consolidation inside an OTel span."""
        with traced_span(
            "memory.async_consolidate",
            attributes={
                "nimbusops.service": job.service_name,
                "nimbusops.fact_key": job.fact_key,
            },
            redactor=self._redactor,
        ):
            result = self._store.upsert_memory(
                memory_id=f"mem-{uuid.uuid4().hex[:10]}",
                user_id=job.user_id,
                service_name=job.service_name,
                fact_key=job.fact_key,
                fact_summary=job.fact_summary,
                importance=job.importance,
            )
            self.processed_count += 1
            log_structured(
                self._logger,
                logging.INFO,
                "MEMORY_CONSOLIDATED",
                f"Background memory {result['operation']} for {job.service_name}",
                memory_id=result["memory_id"],
                operation=result["operation"],
                service_name=job.service_name,
            )
            return result
