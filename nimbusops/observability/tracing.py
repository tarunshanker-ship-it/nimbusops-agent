"""OpenTelemetry distributed tracing with Cloud Trace exporter support."""

from __future__ import annotations

from contextlib import contextmanager
from typing import Any, Iterator

from nimbusops.security.pii_redactor import PIIRedactor


class _NoOpSpan:
    """Lightweight fallback span when opentelemetry-sdk is unavailable."""

    def set_attribute(self, key: str, value: Any) -> None:  # noqa: ARG002
        return None

    def set_status(self, status: Any) -> None:  # noqa: ARG002
        return None

    def record_exception(self, exc: BaseException) -> None:  # noqa: ARG002
        return None


_TRACING_INITIALIZED = False


def configure_tracing(
    *,
    service_name: str = "nimbusops-agent",
    enable_cloud_trace: bool = False,
    gcp_project: str = "",
) -> Any:
    """Initialize OpenTelemetry TracerProvider with GCP Cloud Trace or local export.

    Args:
        service_name: Logical service name attached to OTel Resource attributes.
        enable_cloud_trace: Export spans to Google Cloud Trace when True.
        gcp_project: Target Google Cloud project ID for Cloud Trace export.

    Returns:
        Configured OpenTelemetry Tracer (or None if opentelemetry is uninstalled).
    """
    global _TRACING_INITIALIZED  # noqa: PLW0603
    try:
        from opentelemetry import trace
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import (
            BatchSpanProcessor,
            SimpleSpanProcessor,
        )
        from opentelemetry.sdk.trace.export.in_memory_span_exporter import (
            InMemorySpanExporter,
        )
    except ImportError:
        return None

    if not _TRACING_INITIALIZED:
        resource = Resource.create(
            {
                "service.name": service_name,
                "service.version": "1.0.0",
                "gen_ai.system": "google_adk",
            }
        )
        provider = TracerProvider(resource=resource)
        if enable_cloud_trace and gcp_project:
            try:
                from opentelemetry.exporter.cloud_trace import (
                    CloudTraceSpanExporter,
                )

                exporter = CloudTraceSpanExporter(project_id=gcp_project)
                provider.add_span_processor(BatchSpanProcessor(exporter))
            except ImportError:
                provider.add_span_processor(SimpleSpanProcessor(InMemorySpanExporter()))
        else:
            # In-memory exporter keeps traces inspectable without polluting stdout.
            provider.add_span_processor(SimpleSpanProcessor(InMemorySpanExporter()))

        trace.set_tracer_provider(provider)
        _TRACING_INITIALIZED = True

    return trace.get_tracer(service_name)


@contextmanager
def traced_span(
    span_name: str,
    *,
    attributes: dict[str, Any] | None = None,
    redactor: PIIRedactor | None = None,
) -> Iterator[Any]:
    """Context manager creating a PII-scrubbed OpenTelemetry child span."""
    scrub = redactor or PIIRedactor()
    try:
        from opentelemetry import trace  # pylint: disable=import-outside-toplevel

        tracer = trace.get_tracer("nimbusops-agent")
        with tracer.start_as_current_span(span_name) as span:
            if attributes:
                for key, val in attributes.items():
                    safe_val = scrub.redact_text(str(val))
                    span.set_attribute(key, safe_val)
            yield span
    except ImportError:
        yield _NoOpSpan()
