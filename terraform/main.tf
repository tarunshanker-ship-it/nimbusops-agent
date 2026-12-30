locals {
  required_apis = toset([
    "aiplatform.googleapis.com",
    "secretmanager.googleapis.com",
    "cloudtrace.googleapis.com",
    "logging.googleapis.com",
    "monitoring.googleapis.com",
    "dlp.googleapis.com",
    "artifactregistry.googleapis.com",
    "cloudbuild.googleapis.com",
    "run.googleapis.com",
  ])

  common_labels = {
    app         = "nimbusops-agent"
    environment = var.environment
    managed_by  = "terraform"
  }
}

# 1. Enable required Google Cloud APIs for Agent Platform, Secrets, OTel Trace, & DLP.
resource "google_project_service" "enabled_apis" {
  for_each           = local.required_apis
  project            = var.project_id
  service            = each.value
  disable_on_destroy = false
}

# 2. Dedicated least-privilege Service Account for the NimbusOps Agent Runtime.
resource "google_service_account" "nimbusops_runtime" {
  account_id   = var.agent_service_account_id
  display_name = "NimbusOps Synthetic Incident Triage Agent Runtime"
  description  = "Least-privilege identity for NimbusOps ADK agent execution."
  depends_on   = [google_project_service.enabled_apis]
}

# 3. Granular IAM role bindings (never Owner/Editor).
resource "google_project_iam_member" "runtime_roles" {
  for_each = toset([
    "roles/aiplatform.user",
    "roles/cloudtrace.agent",
    "roles/logging.logWriter",
    "roles/monitoring.metricWriter",
    "roles/dlp.user",
  ])
  project = var.project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.nimbusops_runtime.email}"
}

# 4. Secret Manager container (populate secret version out-of-band; never in Terraform state).
resource "google_secret_manager_secret" "gemini_api_key" {
  secret_id = var.gemini_api_key_secret_id
  labels    = local.common_labels

  replication {
    auto {}
  }

  depends_on = [google_project_service.enabled_apis]
}

resource "google_secret_manager_secret_iam_member" "runtime_secret_accessor" {
  secret_id = google_secret_manager_secret.gemini_api_key.id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.nimbusops_runtime.email}"
}

# 5. Artifact Registry repository for container images packaged via `agents-cli deploy`.
resource "google_artifact_registry_repository" "agent_containers" {
  location      = var.region
  repository_id = "nimbusops-agents-${var.environment}"
  description   = "Container images for NimbusOps ADK agent deployments."
  format        = "DOCKER"
  labels        = local.common_labels

  depends_on = [google_project_service.enabled_apis]
}

# 6. Dedicated GCS staging bucket for ADK evaluation reports & compacted artifacts.
resource "google_storage_bucket" "eval_artifacts" {
  name                        = "${var.project_id}-nimbusops-artifacts-${var.environment}"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  labels                      = local.common_labels

  lifecycle_rule {
    condition {
      age = 30
    }
    action {
      type = "Delete"
    }
  }

  depends_on = [google_project_service.enabled_apis]
}

resource "google_storage_bucket_iam_member" "runtime_artifacts_access" {
  bucket = google_storage_bucket.eval_artifacts.name
  role   = "roles/storage.objectUser"
  member = "serviceAccount:${google_service_account.nimbusops_runtime.email}"
}
