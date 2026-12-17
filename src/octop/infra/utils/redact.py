"""Compatibility re-export for credential redaction helpers."""

from octop.infra.security.redact import REDACTED, redact_secrets, redact_text

__all__ = ["REDACTED", "redact_secrets", "redact_text"]
