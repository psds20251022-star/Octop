"""Credential redaction for messages, trajectories, exports, and share payloads.

The helpers redact structurally sensitive keys (authorization, token, api_key,
secret, password, cookie, credential) and well-known bearer/API-key token
shapes. Regular prose is left intact so redaction does not corrupt transcripts.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

REDACTED = "[redacted]"

_SENSITIVE_KEY_PARTS = (
    "authorization",
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "id_token",
    "client_secret",
    "private_key",
    "secret",
    "password",
    "passwd",
    "cookie",
    "credential",
)
_SENSITIVE_EXACT_KEYS = frozenset(
    {
        "token",
        "auth",
        "bearer",
        "session",
        "session_id",
        "sessionid",
        "key",
        "api-key",
        "x-api-key",
        "set-cookie",
    }
)

_BEARER_RE = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")
_ASSIGNMENT_RE = re.compile(
    r"(?i)\b(api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|"
    r"password|passwd|secret|authorization|cookie)\b(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;]+)"
)
_TOKEN_SHAPES_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16})\b"
)
_URL_CRED_RE = re.compile(r"(?i)([a-z][a-z0-9+.-]*://[^/\s:@]+:)[^/\s@]+(@)")


def _is_sensitive_key(key: object) -> bool:
    name = str(key).strip().lower()
    if name in _SENSITIVE_EXACT_KEYS:
        return True
    if name.endswith("_id") and name in {"session_id"}:
        return True
    return any(part in name for part in _SENSITIVE_KEY_PARTS)


def redact_text(text: str) -> str:
    """Redact known credential shapes from a string."""
    if not text:
        return text
    out = _URL_CRED_RE.sub(rf"\1{REDACTED}\2", text)
    out = _BEARER_RE.sub(lambda m: f"{m.group(1)} {REDACTED}", out)
    out = _ASSIGNMENT_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", out)
    out = _TOKEN_SHAPES_RE.sub(REDACTED, out)
    return out


def redact_secrets(value: Any) -> Any:
    """Return a copy of *value* with credentials removed.

    Dict keys that look like secrets replace their entire value; strings met
    anywhere else get token-shape redaction.
    """
    if isinstance(value, Mapping):
        cleaned: dict[Any, Any] = {}
        for key, item in value.items():
            if _is_sensitive_key(key):
                cleaned[key] = REDACTED
            else:
                cleaned[key] = redact_secrets(item)
        return cleaned
    if isinstance(value, list):
        return [redact_secrets(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_secrets(item) for item in value)
    if isinstance(value, str):
        return redact_text(value)
    return value


__all__ = ["REDACTED", "redact_secrets", "redact_text"]
