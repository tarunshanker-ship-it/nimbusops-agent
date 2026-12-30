output "runtime_service_account_email" {
  description = "Least-privilege service account email for NimbusOps Agent Runtime."
  value       = google_service_account.nimbusops_runtime.email
}

output "secret_manager_resource_id" {
  description = "Secret Manager resource ID for runtime credential injection."
  value       = google_secret_manager_secret.gemini_api_key.id
}

output "artifact_registry_repo" {
  description = "Docker Artifact Registry repository used by agents-cli deploy."
  value       = "${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.agent_containers.repository_id}"
}

output "eval_artifacts_bucket" {
  description = "GCS bucket storing ADK evaluation reports and compacted session artifacts."
  value       = google_storage_bucket.eval_artifacts.url
}
