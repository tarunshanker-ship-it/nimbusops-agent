"""Secure secret loading backed by Google Cloud Secret Manager.

Never hardcode API keys or database credentials in code or config files.
In production, secrets are fetched from Google Cloud Secret Manager via IAM
and cached in memory. In local development, environment variables may be used
only when Secret Manager is explicitly disabled.
"""

from __future__ import annotations

import os
from functools import lru_cache
from typing import Any


class SecretResolutionError(RuntimeError):
    """Raised when a required secret cannot be resolved securely."""


class SecretManagerLoader:
    """Fetches secrets from Google Cloud Secret Manager with safe local fallback."""

    def __init__(
        self,
        *,
        gcp_project: str = "",
        enable_secret_manager: bool = False,
        client: Any = None,
    ) -> None:
        self._gcp_project = gcp_project
        self._enable_secret_manager = enable_secret_manager
        self._client = client

    def _get_client(self) -> Any:
        if self._client is None:
            from google.cloud import secretmanager  # pylint: disable=import-outside-toplevel

            self._client = secretmanager.SecretManagerServiceClient()
        return self._client

    def get_secret(
        self,
        secret_name: str,
        *,
        env_fallback: str | None = None,
        version: str = "latest",
        required: bool = False,
    ) -> str | None:
        """Resolve a secret from Google Cloud Secret Manager or local env.

        Args:
            secret_name: Secret ID in Google Cloud Secret Manager.
            env_fallback: Environment variable name used only when Secret Manager
                is disabled for local development.
            version: Secret Manager version label (default: "latest").
            required: Raise SecretResolutionError if no value is found.

        Returns:
            Resolved secret string, or None when optional and unset.
        """
        if self._enable_secret_manager:
            if not self._gcp_project:
                raise SecretResolutionError(
                    "GOOGLE_CLOUD_PROJECT must be set when Secret Manager is enabled."
                )
            resource_name = (
                f"projects/{self._gcp_project}/secrets/{secret_name}/versions/{version}"
            )
            client = self._get_client()
            response = client.access_secret_version(request={"name": resource_name})
            value = response.payload.data.decode("utf-8").strip()
            if value:
                return value

        if env_fallback:
            env_value = os.getenv(env_fallback, "").strip()
            if env_value:
                return env_value

        if required:
            raise SecretResolutionError(
                f"Secret '{secret_name}' could not be loaded from Secret Manager "
                f"or environment variable '{env_fallback}'."
            )
        return None


@lru_cache(maxsize=1)
def get_default_secret_loader() -> SecretManagerLoader:
    """Return a cached SecretManagerLoader configured from runtime environment."""
    return SecretManagerLoader(
        gcp_project=os.getenv("GOOGLE_CLOUD_PROJECT", ""),
        enable_secret_manager=(
            os.getenv("NIMBUSOPS_ENABLE_SECRET_MANAGER", "false").lower() == "true"
        ),
    )
