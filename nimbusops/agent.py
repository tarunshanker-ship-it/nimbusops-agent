"""Multi-agent ADK orchestration for NimbusOps (Coordinator + Sequential + Specialists).

Architecture:
    nimbusops_coordinator (LlmAgent, Gemini Flash — fast routing & user dialogue)
      ├── triage_pipeline (SequentialAgent)
      │     ├── diagnostics_specialist (LlmAgent, Gemini Flash — health/runbook/memory tools)
      │     └── remediation_planner (LlmAgent, Gemini Pro — deep root-cause & plan reasoning)
      └── incident_commander (LlmAgent, Gemini Pro — HITL-gated P1 tickets & rollbacks)

Wrapped in an ADK `App` with `EventsCompactionConfig` for automatic history compaction,
paired with `DatabaseSessionService` for persistent cross-turn sessions, OpenTelemetry
distributed tracing, Secret Manager secret loading, and ADK security/HITL callbacks.
"""

from __future__ import annotations

import os
from typing import Any

from nimbusops.config import ModelRouter, NimbusOpsConfig, TaskComplexity
from nimbusops.context_manager import build_adk_compaction_config
from nimbusops.guardrails.policies import GuardrailPolicyEngine
from nimbusops.memory.session_store import build_memory_service, build_session_service
from nimbusops.observability.logging_config import configure_structured_logging
from nimbusops.observability.tracing import configure_tracing
from nimbusops.prompts import (
    COORDINATOR_CONSTITUTION,
    DIAGNOSTICS_SPECIALIST_CONSTITUTION,
    INCIDENT_COMMANDER_CONSTITUTION,
    REMEDIATION_PLANNER_CONSTITUTION,
)
from nimbusops.security.pii_redactor import PIIRedactor
from nimbusops.security.secrets import SecretManagerLoader
from nimbusops.tools.incident_tools import (
    create_critical_incident_ticket,
    diagnose_service_health,
    execute_service_rollback_action,
    lookup_synthetic_runbook,
    retrieve_prior_incident_memories,
)


def _bootstrap_runtime(config: NimbusOpsConfig) -> tuple[PIIRedactor, GuardrailPolicyEngine]:
    """Initialize structured logging, OTel tracing, secrets, and policy guardrails."""
    redactor = PIIRedactor(
        enable_cloud_dlp=config.enable_cloud_dlp,
        gcp_project=config.gcp_project,
    )
    logger = configure_structured_logging(redactor=redactor)
    configure_tracing(
        service_name="nimbusops-agent",
        enable_cloud_trace=config.enable_cloud_trace,
        gcp_project=config.gcp_project,
    )

    # Resolve optional Gemini API key via Google Cloud Secret Manager (never hardcoded).
    if not config.use_vertex_ai:
        secret_loader = SecretManagerLoader(
            gcp_project=config.gcp_project,
            enable_secret_manager=config.enable_secret_manager,
        )
        api_key = secret_loader.get_secret(
            config.gemini_api_key_secret_name,
            env_fallback="GEMINI_API_KEY",
            required=False,
        )
        if api_key and not os.getenv("GEMINI_API_KEY"):
            os.environ["GEMINI_API_KEY"] = api_key

    policy_engine = GuardrailPolicyEngine(redactor=redactor, logger=logger)
    return redactor, policy_engine


def build_nimbusops_agents(config: NimbusOpsConfig | None = None) -> tuple[Any, Any]:
    """Construct the multi-agent ADK hierarchy and compacted ADK App.

    Returns:
        Tuple of `(root_agent, app)` ready for `adk web`, `adk eval`, or `agents-cli deploy`.
    """
    from google.adk.agents import (  # pylint: disable=import-outside-toplevel
        LlmAgent,
        SequentialAgent,
    )
    from google.adk.apps.app import App  # pylint: disable=import-outside-toplevel

    cfg = config or NimbusOpsConfig.from_env()
    _redactor, policy = _bootstrap_runtime(cfg)
    router = ModelRouter(cfg)

    # 1. Fast Flash specialist: gathers live synthetic telemetry, runbooks, & prior memory.
    diagnostics_specialist = LlmAgent(
        name="diagnostics_specialist",
        model=router.select_model(TaskComplexity.FAST_TRIAGE),
        description=(
            "Fast triage specialist that checks synthetic service health metrics, "
            "retrieves runbooks, and searches prior incident memories."
        ),
        instruction=DIAGNOSTICS_SPECIALIST_CONSTITUTION,
        tools=[
            diagnose_service_health,
            lookup_synthetic_runbook,
            retrieve_prior_incident_memories,
        ],
        output_key="diagnostics_report",
        before_model_callback=policy.before_model_callback,
        after_model_callback=policy.after_model_callback,
        before_tool_callback=policy.before_tool_callback,
        after_tool_callback=policy.after_tool_callback,
    )

    # 2. Reasoning Pro specialist: analyzes evidence and designs safe remediation steps.
    remediation_planner = LlmAgent(
        name="remediation_planner",
        model=router.select_model(TaskComplexity.DEEP_REASONING, severity="P1"),
        description=(
            "Deep-reasoning specialist that evaluates diagnostics_report, classifies "
            "incident severity, and prepares an ordered remediation plan."
        ),
        instruction=REMEDIATION_PLANNER_CONSTITUTION,
        output_key="remediation_plan",
        before_model_callback=policy.before_model_callback,
        after_model_callback=policy.after_model_callback,
    )

    # 3. Sequential pipeline: guarantees diagnostics ALWAYS precede remediation planning.
    triage_pipeline = SequentialAgent(
        name="triage_pipeline",
        description=(
            "Two-stage sequential pipeline: collects live diagnostics/runbooks first, "
            "then synthesizes a prioritized remediation plan."
        ),
        sub_agents=[diagnostics_specialist, remediation_planner],
    )

    # 4. Pro-tier Incident Commander: executes HITL-gated tickets & production rollbacks.
    incident_commander = LlmAgent(
        name="incident_commander",
        model=router.select_model(TaskComplexity.DEEP_REASONING, severity="P1"),
        description=(
            "Handles formal incident ticket creation and Human-in-the-Loop gated "
            "service rollbacks after diagnostics confirm root cause."
        ),
        instruction=INCIDENT_COMMANDER_CONSTITUTION,
        tools=[
            create_critical_incident_ticket,
            execute_service_rollback_action,
        ],
        before_model_callback=policy.before_model_callback,
        after_model_callback=policy.after_model_callback,
        before_tool_callback=policy.before_tool_callback,
        after_tool_callback=policy.after_tool_callback,
    )

    # 5. Root Coordinator (Flash-tier): manages dialogue, memory lookup, & delegation.
    coordinator = LlmAgent(
        name="nimbusops_coordinator",
        model=router.select_model(TaskComplexity.FAST_TRIAGE),
        description=(
            "Front-door NimbusOps Coordinator routing incident triage to "
            "triage_pipeline and HITL-gated actions to incident_commander."
        ),
        instruction=COORDINATOR_CONSTITUTION,
        tools=[retrieve_prior_incident_memories],
        sub_agents=[triage_pipeline, incident_commander],
        before_model_callback=policy.before_model_callback,
        after_model_callback=policy.after_model_callback,
        before_tool_callback=policy.before_tool_callback,
        after_tool_callback=policy.after_tool_callback,
    )

    # Wrap in ADK App with automatic conversation history compaction.
    adk_app = App(
        name=cfg.app_name,
        root_agent=coordinator,
        events_compaction_config=build_adk_compaction_config(cfg),
    )
    return coordinator, adk_app


def build_runner(config: NimbusOpsConfig | None = None) -> Any:
    """Create a production ADK Runner wired with persistent sessions and memory."""
    from google.adk.runners import Runner  # pylint: disable=import-outside-toplevel

    cfg = config or NimbusOpsConfig.from_env()
    _root_agent, adk_app = build_nimbusops_agents(cfg)
    return Runner(
        app=adk_app,
        session_service=build_session_service(cfg),
        memory_service=build_memory_service(cfg),
    )


# Expose `root_agent` and `app` at module top level for `adk web`, `adk eval`, & `agents-cli`.
root_agent, app = build_nimbusops_agents()
