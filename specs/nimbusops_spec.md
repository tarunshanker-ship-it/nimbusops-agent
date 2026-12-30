# NimbusOps Production Specification (Spec-Driven Development)

## Overview
**NimbusOps** is a strictly synthetic multi-agent SRE Incident Triage assistant for the
fictional **Nimbus Retail Labs** e-commerce platform. Humans own this specification,
acceptance criteria, and safety boundaries while ADK agents execute bounded tasks inside
an enforceable AgentOps harness.

## Machine-Readable Constraints (YAML)

```yaml
service_name: nimbusops-agent
track: enterprise_agents
synthetic_only: true
routing:
  fast_tier: gemini-2.5-flash
  reasoning_tier: gemini-2.5-pro
  auto_escalate_severities: [P1, P2]
safety:
  hitl_required_tools:
    - execute_service_rollback_action
    - create_critical_incident_ticket[severity=P1]
  pii_redaction:
    enabled: true
    targets: [email, phone, ssn, credit_card, ipv4, bearer_token, gcp_api_key]
  secret_injection: google_cloud_secret_manager
observability:
  structured_json_logs: true
  intent_vs_outcome_capture: true
  distributed_tracing: opentelemetry
context:
  adk_compaction_interval: 4
  adk_compaction_overlap: 1
  session_persistence: DatabaseSessionService
  memory_consolidation: async_background_queue
```

## Behavioral Acceptance Criteria (Gherkin)

```gherkin
Feature: Safe Synthetic Incident Triage and Remediation

  Scenario: Diagnose degraded service and retrieve matching runbook
    Given the synthetic service "checkout-api" has a 12.4% 503 error rate on v2.15.0
    When an engineer asks NimbusOps to diagnose checkout-api in us-central1
    Then diagnostics_specialist invokes diagnose_service_health and lookup_synthetic_runbook
    And remediation_planner synthesizes a P1 plan referencing previous_stable_version v2.14.3

  Scenario: High-stakes rollback pauses for Human-in-the-Loop confirmation
    Given an engineer requests a rollback of checkout-api to v2.14.3
    When execute_service_rollback_action is invoked without prior human confirmation
    Then the HITL gate blocks execution and returns status "approval_required" with a one-time approval_token
    And only executes once re-invoked with human_approved=true and the matching approval_token

  Scenario: Guided error recovery on invalid tool inputs
    Given an invalid service name is supplied to diagnose_service_health
    When schema validation fails
    Then the tool returns status "error" with recovery_instructions and valid_examples instead of raising an exception

  Scenario: PII redaction across logs, traces, and async memory
    Given an incident summary contains an email address and phone number
    When NimbusOps logs intent/outcome and schedules background memory consolidation
    Then all emitted JSON logs, OTel span attributes, and persisted SQLite records contain zero raw PII
```
