"""NimbusOps: Synthetic Enterprise IT & Cloud Incident Triage Multi-Agent System."""

try:
    from . import agent
except ImportError:  # pragma: no cover - allows submodule checks before ADK install
    agent = None  # type: ignore[assignment]

__all__ = ["agent"]
