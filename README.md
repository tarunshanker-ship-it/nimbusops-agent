# NimbusOps — Synthetic Enterprise IT & Cloud Incident Triage Agent

**Track:** Enterprise Agents · **Framework:** Google Agent Development Kit (ADK-Python)  
**Disclaimer:** Strictly synthetic toy sandbox for the fictional company *Nimbus Retail Labs* — contains zero real infrastructure, zero customer data, and zero hardcoded credentials.

---

## Problem & Solution

On-call Site Reliability Engineers spend too much manual time correlating alerts, locating runbooks, drafting incident tickets, and verifying rollback versions during outages — while unchecked AI automation risks leaking PII or triggering unsafe production mutations.

**NimbusOps** solves this with a spec-driven, multi-agent **Google ADK** architecture wrapped in a full **AgentOps** harness:

```text
User / On-Call Engineer
        │
        ▼
┌────────────────────────────────────────────────────────────────────┐
│  ADK App (EventsCompactionConfig + DatabaseSessionService)         │
│  ┌──────────────────────────────────────────────────────────────┐  │
│  │ nimbusops_coordinator  [Gemini Flash · Fast Triage/Routing]  │  │
│  │   • before_model_callback: Prompt-Injection + PII Scrubber   │  │
│  │   • after_model_callback:  Self-Eval Safety Verifier         │  │
│  │   • before/after_tool:     Intent vs Outcome + HITL + OTel   │  │
│  └──────────────┬────────────────────────────────┬──────────────┘  │
│                 │                                │                 │
│                 ▼                                ▼                 │
│  ┌──────────────────────────────┐  ┌────────────────────────────┐  │
│  │ triage_pipeline (Sequential) │  │ incident_commander         │  │
│  │  1. diagnostics_specialist   │  │ [Gemini Pro · Execution]   │  │
│  │     [Gemini Flash]           │  │  • create_critical_        │  │
│  │     • diagnose_service_health│  │    incident_ticket (HITL)  │  │
│  │     • lookup_synthetic_      │  │  • execute_service_        │  │
│  │       runbook                │  │    rollback_action (HITL)  │  │
│  │     • retrieve_prior_        │  └──────────────┬─────────────┘  │
│  │       incident_memories      │                 │ async queue    │
│  │  2. remediation_planner      │                 ▼                │
│  │     [Gemini Pro]             │  AsyncMemoryConsolidator         │
│  └──────────────────────────────┘  (PII-scrubbed SQLite / Memory   │
│                                     Bank background ETL)           │
└────────────────────────────────────────────────────────────────────┘
```

---

## AgentOps Code Review Matrix (19 / 19 Criteria Map)

| Category | Criterion | Code Evidence in This Repository |
| :--- | :--- | :--- |
| **1. Tool & Interface Design** | Comprehensive Tool Docstrings | [`nimbusops/tools/incident_tools.py`](nimbusops/tools/incident_tools.py) — full Google-style docstrings with purpose, `Args`, and `Returns` on all 5 tools |
| | Descriptive Naming | `diagnose_service_health`, `lookup_synthetic_runbook`, `retrieve_prior_incident_memories`, `create_critical_incident_ticket`, `execute_service_rollback_action` |
| | Explicit JSON Schemas | [`nimbusops/schemas.py`](nimbusops/schemas.py) — strict Pydantic v2 `BaseModel` request/response schemas (`extra="forbid"`, regex/range constraints) |
| | Guided Error Handling | `ToolErrorResponse` with `error_code`, `recovery_instructions`, and `valid_examples` in [`nimbusops/tools/incident_tools.py`](nimbusops/tools/incident_tools.py) |
| **2. Context & Memory** | Robust System Instructions | [`nimbusops/prompts.py`](nimbusops/prompts.py) — multi-section Constitutions for Coordinator, Diagnostics, Remediation Planner, and Incident Commander |
| | History Compaction | ADK `EventsCompactionConfig` wired onto `App` in [`nimbusops/agent.py`](nimbusops/agent.py) + token-bounded `ConversationHistoryCompactor` & context caching config in [`nimbusops/context_manager.py`](nimbusops/context_manager.py) |
| | Persistent Session State | ADK `DatabaseSessionService` (`sqlite+aiosqlite` / PostgreSQL) + persistent vector-scored `PersistentIncidentMemoryStore` (and optional `VertexAiMemoryBankService`) in [`nimbusops/memory/session_store.py`](nimbusops/memory/session_store.py) |
| | Async Memory Operations | Non-blocking `asyncio.Queue` + background worker (`AsyncMemoryConsolidator`) in [`nimbusops/memory/async_memory.py`](nimbusops/memory/async_memory.py) |
| **3. Orchestration & Logic** | Multi-Agent Patterns | Coordinator (`LlmAgent`) + Sequential pipeline (`SequentialAgent`) + dedicated Specialist sub-agents in [`nimbusops/agent.py`](nimbusops/agent.py) |
| | Strategic Model Routing | `ModelRouter` in [`nimbusops/config.py`](nimbusops/config.py) & [`nimbusops/agent.py`](nimbusops/agent.py) routing fast triage to **Gemini Flash** and P1/P2 planning & execution to **Gemini Pro** |
| | Guardrails & Policy Plugins | ADK `before_model_callback`, `after_model_callback` (self-eval verifier), `before_tool_callback`, and `after_tool_callback` in [`nimbusops/guardrails/policies.py`](nimbusops/guardrails/policies.py) |
| | Human-in-the-Loop Hooks | Two-step single-use `approval_token` `HumanApprovalGate` blocking rollbacks & P1 tickets until explicit confirmation in [`nimbusops/guardrails/hitl.py`](nimbusops/guardrails/hitl.py) |
| **4. Observability & Tracing** | Structured JSON Logging | Cloud Logging-compatible `StructuredJsonFormatter` (zero bare `print()`) in [`nimbusops/observability/logging_config.py`](nimbusops/observability/logging_config.py) |
| | Intent vs. Outcome Capture | Paired `ACTION_INTENT` (pre-execution) and `ACTION_OUTCOME` (post-execution) telemetry via `IntentOutcomeTracker` in [`nimbusops/observability/intent_tracker.py`](nimbusops/observability/intent_tracker.py) |
| | Distributed Tracing | OpenTelemetry `TracerProvider`, `CloudTraceSpanExporter`, and `traced_span` spans in [`nimbusops/observability/tracing.py`](nimbusops/observability/tracing.py) |
| | PII Redaction | Active recursive `PIIRedactor` (regex + optional Google Cloud DLP) scrubbing logs, traces, prompts, responses, and memory in [`nimbusops/security/pii_redactor.py`](nimbusops/security/pii_redactor.py) |
| **5. Infrastructure & CI/CD** | Automated Evaluation Suites | Golden dataset [`evals/nimbusops.evalset.json`](evals/nimbusops.evalset.json), [`evals/eval_config.json`](evals/eval_config.json), [`tests/test_golden_eval.py`](tests/test_golden_eval.py), [`tests/test_nimbusops_agentops.py`](tests/test_nimbusops_agentops.py), and [`.github/workflows/ci.yml`](.github/workflows/ci.yml) |
| | Infrastructure as Code | Terraform IaC in [`terraform/`](terraform/) (`main.tf`, `variables.tf`, `outputs.tf`, `versions.tf`) + [`agents-cli-manifest.yaml`](agents-cli-manifest.yaml) and `agents-cli` deployment steps below |
| | Secure Secret Management | Google Cloud Secret Manager loader in [`nimbusops/security/secrets.py`](nimbusops/security/secrets.py), `.env.example` placeholders, `.gitignore`, and automated hardcoded-secret test |

---

## Quick Start (Local / Cloud Shell)

### 1. Install Dependencies
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

### 2. Configure Environment (Vertex AI Standard Mode)
```bash
cp .env.example .env
# Edit .env to set GOOGLE_CLOUD_PROJECT=<your-sandbox-project-id>
gcloud auth application-default login
```

### 3. Run Unit Tests & Golden-Dataset Evaluation
```bash
# Fast offline regression suite (schemas, PII redaction, HITL, compaction, async memory, zero secrets)
pytest -m "not live_eval" -v

# Live ADK CLI evaluation against the golden dataset (requires Vertex AI or Gemini credentials)
adk eval nimbusops evals/nimbusops.evalset.json --config_file_path=evals/eval_config.json

# Or via pytest AgentEvaluator wrapper:
pytest -m live_eval -v
```

### 4. Run Locally in ADK Web Playground or CLI
```bash
# Interactive browser playground with visual trace inspection
adk web .

# Or interactive CLI backed by persistent SQLite DatabaseSessionService
python -m nimbusops.main
```

---

## Infrastructure Provisioning (Terraform) & Deployment (`agents-cli`)

### Provision GCP Resources via Terraform
```bash
cd terraform
cp terraform.tfvars.example terraform.tfvars
# Update project_id in terraform.tfvars
terraform init
terraform plan
terraform apply
```

Populate the Secret Manager secret out-of-band (never commit keys to Git):
```bash
printf '%s' "YOUR_KEY_VALUE" | gcloud secrets versions add nimbusops-gemini-api-key \
  --project="YOUR_PROJECT_ID" --data-file=-
```

### Deploy to Gemini Enterprise Agent Platform (`google-agents-cli`)
```bash
# 1. Install and initialize Agents CLI
uvx google-agents-cli setup

# 2. (Optional) Bootstrap managed single-project infrastructure
agents-cli infra single-project --apply

# 3. Deploy NimbusOps to Agent Runtime using agents-cli-manifest.yaml
gcloud config set project YOUR_PROJECT_ID
agents-cli deploy --project YOUR_PROJECT_ID

# 4. Smoke-test the deployed Agent Runtime endpoint
agents-cli run \
  --url "https://us-central1-aiplatform.googleapis.com/v1/projects/YOUR_PROJECT_ID/locations/us-central1/reasoningEngines/YOUR_ENGINE_ID" \
  "checkout-api is throwing 503 errors in us-central1. Diagnose its health and pull the matching runbook."
```

---

## Spec-Driven Development
See [`specs/nimbusops_spec.md`](specs/nimbusops_spec.md) for the Markdown + YAML constraints + Gherkin (`Given/When/Then`) specification governing NimbusOps.
