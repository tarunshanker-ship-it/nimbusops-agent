"""Structured JSON logging with automatic PII scrubbing and OTel trace correlation."""

from __future__ import annotations

import json
import logging
import sys
from datetime import datetime, timezone
from typing import Any

from nimbusops.security.pii_redactor import PIIRedactor


class StructuredJsonFormatter(logging.Formatter):
    """Formats every log record as single-line Cloud Logging-compatible JSON."""

    def __init__(self, redactor: PIIRedactor | None = None) -> None:
        super().__init__()
        self._redactor = redactor or PIIRedactor()

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
            "severity": record.levelname,
            "logger": record.name,
            "message": self._redactor.redact_text(record.getMessage()),
        }

        # Attach OpenTelemetry trace/span correlation when an active span exists.
        try:
            from opentelemetry import trace  # pylint: disable=import-outside-toplevel

            span_ctx = trace.get_current_span().get_span_context()
            if span_ctx and span_ctx.is_valid:
                payload["trace_id"] = format(span_ctx.trace_id, "032x")
                payload["span_id"] = format(span_ctx.span_id, "016x")
        except ImportError:
            pass

        structured_fields = getattr(record, "structured_fields", None)
        if isinstance(structured_fields, dict):
            payload.update(self._redactor.redact_structure(structured_fields))

        if record.exc_info:
            payload["exception"] = self._redactor.redact_text(
                self.formatException(record.exc_info)
            )

        return json.dumps(payload, default=str, sort_keys=True)


def configure_structured_logging(
    level: int = logging.INFO,
    redactor: PIIRedactor | None = None,
) -> logging.Logger:
    """Configure the root `nimbusops` structured JSON logger."""
    logger = logging.getLogger("nimbusops")
    logger.setLevel(level)
    logger.propagate = False

    if not logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(StructuredJsonFormatter(redactor=redactor))
        logger.addHandler(handler)
    return logger


def log_structured(
    logger: logging.Logger,
    level: int,
    event_type: str,
    message: str,
    **fields: Any,
) -> None:
    """Emit a structured JSON log event with typed metadata fields."""
    logger.log(
        level,
        message,
        extra={"structured_fields": {"event_type": event_type, **fields}},
    )
