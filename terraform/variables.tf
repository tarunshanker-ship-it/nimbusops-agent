variable "project_id" {
  description = "Google Cloud project ID hosting the synthetic NimbusOps agent sandbox."
  type        = string
}

variable "region" {
  description = "Google Cloud region for Agent Runtime, Artifact Registry, and Secret Manager."
  type        = string
  default     = "us-central1"
}

variable "environment" {
  description = "Deployment environment label (dev, staging, prod)."
  type        = string
  default     = "staging"
}

variable "agent_service_account_id" {
  description = "Account ID for the least-privilege NimbusOps runtime service account."
  type        = string
  default     = "nimbusops-agent-runtime"
}

variable "gemini_api_key_secret_id" {
  description = "Secret Manager secret ID holding optional Express Mode credentials."
  type        = string
  default     = "nimbusops-gemini-api-key"
}
