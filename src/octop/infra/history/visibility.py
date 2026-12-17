"""View-level filtering for messages, trajectories, artifacts, and metadata."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from typing import Any

_REDACTED_SCOPE = frozenset({"personal", "mixed"})
_VISIBLE_SCOPES = frozenset({"none", "project_default"})
_COMPOSER_SENSITIVE_KEYS = (
    "knowledgeBaseIds",
    "connectors",
    "skills",
    "targetAgents",
)
_PLACEHOLDER_TEXT = "This turn used resources only visible to its author."


def _field(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _scope_of_message(message: Any) -> str:
    raw = _field(message, "_resource_scope") or _field(message, "resource_scope")
    if isinstance(raw, str) and raw.strip():
        return raw.strip().lower()
    return ""


def _turn_of_message(message: Any) -> str:
    raw = _field(message, "_turn_id") or _field(message, "turn_id")
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    return ""


def _composer_context(message: Any) -> dict[str, Any] | None:
    for key in ("composer_context", "_composer_context"):
        raw = _field(message, key)
        if isinstance(raw, dict) and raw:
            return raw
    return None


def _has_sensitive_composer(message: Any) -> bool:
    ctx = _composer_context(message)
    if not ctx:
        return False
    return any(ctx.get(key) for key in _COMPOSER_SENSITIVE_KEYS)


def _message_content_blocks(message: Any) -> list[Any]:
    content = _field(message, "content")
    if isinstance(content, list):
        return content
    return []


def _has_tool_or_attachment(message: Any) -> bool:
    if str(_field(message, "role") or "").lower() == "tool":
        return True
    for key in ("inbound_attachments", "edited_files", "artifact_refs", "artifacts"):
        raw = _field(message, key)
        if raw:
            return True
    for block in _message_content_blocks(message):
        if isinstance(block, Mapping):
            btype = str(block.get("type") or "").lower()
            if btype in {
                "tool_use",
                "tool_result",
                "attachment",
                "image",
                "image_url",
                "file",
            }:
                return True
            if block.get("workspace_path"):
                return True
    return any(_field(message, key) for key in ("tool_calls", "tool_call_id"))


class ThreadViewFilter:
    """Filter one thread's content for a viewer.

    Authors and admins keep the complete view. Non-authors get personal/mixed
    turns replaced by an information-free placeholder and suspicious legacy
    turns hidden (failure closed).
    """

    def __init__(
        self,
        *,
        ledger: Any,
        access: Any,
        public: bool = False,
        thread_id: str | None = None,
    ) -> None:
        self._ledger = ledger
        self._access = access
        self._public = public
        self.thread_id = str(
            thread_id
            or _field(access, "thread_id", None)
            or _field(access, "_thread_id", None)
            or ""
        )
        self._scopes: dict[str, str] = {}
        if ledger is not None and hasattr(ledger, "get_scopes"):
            try:
                scopes = ledger.get_scopes(self.thread_id)
                if isinstance(scopes, Mapping):
                    self._scopes = {
                        str(key): str(value).strip().lower()
                        for key, value in scopes.items()
                        if str(key).strip()
                    }
            except Exception:
                self._scopes = {}

    @property
    def _redacted(self) -> bool:
        if self._public:
            return True
        if bool(_field(self._access, "redacted", False)):
            return True
        return not bool(
            _field(self._access, "is_author", False) or _field(self._access, "is_admin", False)
        )

    @property
    def redacted(self) -> bool:
        return self._redacted

    def _ledger_scope(self, turn_id: str) -> str:
        if not turn_id:
            return ""
        return self._scopes.get(turn_id, "")

    def _group_messages(self, messages: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
        groups: list[list[dict[str, Any]]] = []
        current: list[dict[str, Any]] = []
        current_turn = ""
        current_group_turn = ""
        for message in messages:
            role = str(_field(message, "role") or "").lower()
            turn_id = _turn_of_message(message)
            starts_user_turn = role == "user" and (
                not current
                or not current_turn
                or turn_id != current_turn
                or not any(str(_field(m, "role") or "").lower() == "user" for m in current)
            )
            if turn_id and current and current_group_turn and turn_id != current_group_turn:
                groups.append(current)
                current = []
                current_turn = ""
                current_group_turn = ""
                starts_user_turn = True
            if (
                starts_user_turn
                and current
                and any(str(_field(m, "role") or "").lower() == "user" for m in current)
            ):
                groups.append(current)
                current = []
            if turn_id:
                current_turn = turn_id
                if not current_group_turn:
                    current_group_turn = turn_id
            current.append(message)
        if current:
            groups.append(current)
        return groups

    def _group_scope(self, group: list[dict[str, Any]]) -> str:
        explicit: list[str] = []
        turn_ids: list[str] = []
        for message in group:
            turn_id = _turn_of_message(message)
            if turn_id:
                turn_ids.append(turn_id)
            scope = _scope_of_message(message)
            if scope:
                explicit.append(scope)
            ledger_scope = self._ledger_scope(turn_id)
            if ledger_scope:
                explicit.append(ledger_scope)
        if any(scope in _REDACTED_SCOPE for scope in explicit):
            return "personal"
        if any(scope == "project_default" for scope in explicit):
            return "project_default"
        if any(scope == "none" for scope in explicit):
            return "none"
        if explicit:
            return explicit[-1]
        # No persisted source marker: failure closed when the turn touched
        # tools, attachments, context, or any per-user resource selection.
        if any(_has_sensitive_composer(m) or _has_tool_or_attachment(m) for m in group):
            return "legacy"
        return "none"

    def _turn_visible(self, scope: str) -> bool:
        if scope in _REDACTED_SCOPE:
            return False
        if self._public:
            # Public links keep only plain dialogue; tools/context/attachments
            # are stripped because they can carry personal resource metadata.
            return scope in {"none", "project_default"} and scope != "project_default"
        # legacy / unknown fails closed for non-author views.
        return scope in _VISIBLE_SCOPES

    def _clean_message(self, message: dict[str, Any], *, redacted: bool) -> dict[str, Any]:
        out = {key: value for key, value in message.items() if not str(key).startswith("_")}
        if redacted:
            ctx = out.get("composer_context")
            if isinstance(ctx, dict):
                kept = {key: value for key, value in ctx.items() if key == "model"}
                if kept:
                    out["composer_context"] = kept
                else:
                    out.pop("composer_context", None)
            # Never expose private resource identifiers on non-author views.
            for key in ("inbound_attachments", "edited_files", "artifact_refs", "artifacts"):
                out.pop(key, None)
        return out

    def filter_messages(
        self,
        messages: Sequence[Mapping[str, Any] | Any],
    ) -> list[dict[str, Any]]:
        rows = [dict(m) if isinstance(m, Mapping) else m for m in messages]
        if not self._redacted:
            return [
                {key: value for key, value in row.items() if not str(key).startswith("_")}
                if isinstance(row, dict)
                else row
                for row in rows
            ]
        out: list[dict[str, Any]] = []
        for group in self._group_messages([r for r in rows if isinstance(r, dict)]):
            scope = self._group_scope(group)
            if not self._turn_visible(scope):
                out.append(
                    {
                        "role": "system",
                        "kind": "redacted_turn",
                        "text": _PLACEHOLDER_TEXT,
                        "redacted": True,
                    }
                )
                continue
            for message in group:
                if self._public and (
                    _has_sensitive_composer(message) or _has_tool_or_attachment(message)
                ):
                    continue
                out.append(self._clean_message(message, redacted=True))
        return out

    def _hidden_message_blob(self, messages: Sequence[Any]) -> str:
        hidden_parts: list[str] = []
        rows = [dict(m) if isinstance(m, Mapping) else m for m in messages]
        group_source = (
            [r for r in rows if isinstance(r, dict)]
            if all(isinstance(r, dict) for r in rows)
            else []
        )
        if group_source and len(group_source) == len(rows):
            groups = self._group_messages(group_source)
        else:
            groups = [group_source]
        for group in groups:
            scope = self._group_scope(group)
            if not self._turn_visible(scope) or (
                self._public
                and any(_has_sensitive_composer(m) or _has_tool_or_attachment(m) for m in group)
            ):
                hidden_parts.append(json.dumps(group, ensure_ascii=False, default=str))
        return "\n".join(hidden_parts)

    def filter_events(self, events: Sequence[Any]) -> list[Any]:
        if not self._redacted:
            return list(events)
        out: list[Any] = []
        for event in events:
            turn_id = str(_field(event, "turn_id", "") or "")
            scope = self._ledger_scope(turn_id)
            if not scope:
                scope = "legacy"
            if scope in _REDACTED_SCOPE or scope == "legacy":
                continue
            if self._public and scope != "none":
                continue
            if scope not in _VISIBLE_SCOPES:
                continue
            out.append(event)
        return out

    def filter_artifacts(
        self, artifacts: Sequence[Any], *, messages: Sequence[Any] = ()
    ) -> list[Any]:
        if not self._redacted:
            return list(artifacts)
        hidden_blob = self._hidden_message_blob(messages)
        out: list[Any] = []
        effective_id = _field(self._access, "effective_user_id", None)
        for artifact in artifacts:
            raw_path = _field(artifact, "path", artifact if isinstance(artifact, str) else "")
            path = str(raw_path or "")
            if not path:
                continue
            if hidden_blob and path in hidden_blob:
                continue
            scope = str(_field(artifact, "scope", "legacy") or "legacy").lower()
            owner_id = _field(artifact, "owner_user_id", None)
            turn_id = str(_field(artifact, "turn_id", "") or "")
            if turn_id and self._ledger_scope(turn_id) in _REDACTED_SCOPE:
                continue
            if scope in {"user", "thread"} and not (
                isinstance(effective_id, int)
                and isinstance(owner_id, int)
                and owner_id == effective_id
            ):
                continue
            if scope in {"agent", "legacy"}:
                # Agent/legacy artifacts predate ownership stamping and belong
                # to the workspace owner — fail closed for redacted viewers
                # regardless of path depth (design 5.2.5).
                continue
            # Thread/user private namespace never belongs to another viewer.
            if path.startswith("scopes/users/") or path.startswith("scopes/threads/"):
                continue
            out.append(artifact)
        return out

    def filter_composer_context(self, ctx: Mapping[str, Any]) -> dict[str, Any]:
        if not self._redacted:
            return dict(ctx)
        return {key: value for key, value in ctx.items() if key == "model"}

    def redact_tool_payload(self, payload: Any) -> Any:
        if not self._redacted:
            return payload
        from octop.infra.security.redact import redact_secrets  # noqa: PLC0415

        return redact_secrets(payload)


__all__ = ["ThreadViewFilter"]
