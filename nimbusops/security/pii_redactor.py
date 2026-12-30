"""Active PII and credential scrubbing for logs, traces, sessions, and memory.

Provides deterministic regex-based redaction locally and optional integration
with Google Cloud Sensitive Data Protection (Cloud DLP) in GCP environments.
"""

from __future__ import annotations

import re
from typing import Any

# Ordered from most specific credentials/identifiers to broader patterns.
_REDACTION_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "gcp_api_key",
        re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b"),
        "[REDACTED_API_KEY]",
    ),
    (
        "gcp_auth_key",
        re.compile(r"\bAQ\.[0-9A-Za-z\-_.]{16,}\b"),
        "[REDACTED_AUTH_KEY]",
    ),
    (
        "bearer_token",
        re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*"),
        r"\1[REDACTED_TOKEN]",
    ),
    (
        "ssn",
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        "[REDACTED_SSN]",
    ),
    (
        "credit_card",
        re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b"),
        "[REDACTED_CARD]",
    ),
    (
        "email",
        re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
    (
        "phone",
        re.compile(r"(?<!\w)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b"),
        "[REDACTED_PHONE]",
    ),
    (
        "ipv4",
        re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
        "[REDACTED_IP]",
    ),
]


class PIIRedactor:
    """Scrubs PII and secret tokens before text reaches logs, traces, or memory."""

    def __init__(
        self,
        *,
        enable_cloud_dlp: bool = False,
        gcp_project: str = "",
    ) -> None:
        self._enable_cloud_dlp = enable_cloud_dlp and bool(gcp_project)
        self._gcp_project = gcp_project
        self._dlp_client: Any = None

    def _get_dlp_client(self) -> Any:
        """Lazily initialize Google Cloud DLP client when enabled."""
        if not self._enable_cloud_dlp:
            return None
        if self._dlp_client is None:
            from google.cloud import dlp_v2  # pylint: disable=import-outside-toplevel

            self._dlp_client = dlp_v2.DlpServiceClient()
        return self._dlp_client

    def redact_text(self, text: str) -> str:
        """Redact sensitive patterns from a string.

        Always applies local deterministic redaction first, then optionally runs
        Google Cloud DLP de-identification when enabled in GCP.
        """
        if not text:
            return text

        scrubbed = text
        for _name, pattern, replacement in _REDACTION_PATTERNS:
            scrubbed = pattern.sub(replacement, scrubbed)

        if self._enable_cloud_dlp:
            scrubbed = self._redact_with_cloud_dlp(scrubbed)

        return scrubbed

    def _redact_with_cloud_dlp(self, text: str) -> str:
        """De-identify PII via Google Cloud Sensitive Data Protection (DLP)."""
        client = self._get_dlp_client()
        if client is None:
            return text
        parent = f"projects/{self._gcp_project}/locations/global"
        inspect_config = {
            "info_types": [
                {"name": "EMAIL_ADDRESS"},
                {"name": "PHONE_NUMBER"},
                {"name": "US_SOCIAL_SECURITY_NUMBER"},
                {"name": "CREDIT_CARD_NUMBER"},
                {"name": "GCP_API_KEY"},
            ]
        }
        deidentify_config = {
            "info_type_transformations": {
                "transformations": [
                    {
                        "primitive_transformation": {
                            "replace_with_info_type_config": {}
                        }
                    }
                ]
            }
        }
        response = client.deidentify_content(
            request={
                "parent": parent,
                "inspect_config": inspect_config,
                "deidentify_config": deidentify_config,
                "item": {"value": text},
            }
        )
        return str(response.item.value)

    def redact_structure(self, payload: Any) -> Any:
        """Recursively scrub PII from dicts, lists, tuples, and strings."""
        if isinstance(payload, str):
            return self.redact_text(payload)
        if isinstance(payload, dict):
            return {
                str(k): (
                    "[REDACTED_SECRET]"
                    if any(
                        tok in str(k).lower()
                        for tok in ("password", "secret", "api_key", "token")
                    )
                    and str(k).lower() != "approval_token"
                    else self.redact_structure(v)
                )
                for k, v in payload.items()
            }
        if isinstance(payload, list):
            return [self.redact_structure(item) for item in payload]
        if isinstance(payload, tuple):
            return tuple(self.redact_structure(item) for item in payload)
        return payload

    def contains_pii(self, text: str) -> list[str]:
        """Return names of any sensitive patterns detected in the input text."""
        hits: list[str] = []
        for name, pattern, _replacement in _REDACTION_PATTERNS:
            if pattern.search(text):
                hits.append(name)
        return hits
