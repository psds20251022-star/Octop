"""Thread artifact ref — leaf type for ``threads.artifacts`` JSON.

No gateway / workspace imports: safe for ``infra.db.repos`` and API layers.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

MAX_THREAD_ARTIFACTS = 200


@dataclass(frozen=True)
class ThreadArtifact:
    """One workspace file produced during a thread (optionally stamped by agent)."""

    path: str
    agent_id: str = ""
    scope: str = "legacy"
    owner_user_id: int | None = None
    turn_id: str = ""

    def dedupe_key(self) -> str:
        path_key = self.path.casefold() if os.name == "nt" else self.path
        return f"{self.agent_id}\0{path_key}"

    def as_ref(self) -> dict[str, object]:
        """Structured API item (always includes path; metadata when set)."""
        item: dict[str, object] = {"path": self.path}
        if self.agent_id:
            item["agent_id"] = self.agent_id
        if self.scope and self.scope != "legacy":
            item["scope"] = self.scope
        if self.owner_user_id is not None:
            item["owner_user_id"] = self.owner_user_id
        if self.turn_id:
            item["turn_id"] = self.turn_id
        return item


def coerce_thread_artifact(item: object) -> ThreadArtifact | None:
    if isinstance(item, ThreadArtifact):
        path = item.path.strip()
        if not path:
            return None
        return ThreadArtifact(
            path=path,
            agent_id=(item.agent_id or "").strip(),
            scope=(item.scope or "legacy").strip(),
            owner_user_id=item.owner_user_id,
            turn_id=(item.turn_id or "").strip(),
        )
    if isinstance(item, str):
        path = item.strip()
        return ThreadArtifact(path=path) if path else None
    if isinstance(item, Mapping):
        raw_path = item.get("path")
        if not isinstance(raw_path, str) or not raw_path.strip():
            return None
        raw_agent = item.get("agent_id")
        agent_id = raw_agent.strip() if isinstance(raw_agent, str) else ""
        raw_scope = item.get("scope")
        scope = raw_scope.strip() if isinstance(raw_scope, str) and raw_scope.strip() else "legacy"
        raw_owner = item.get("owner_user_id")
        owner = (
            int(raw_owner)
            if isinstance(raw_owner, int) and not isinstance(raw_owner, bool)
            else None
        )
        raw_turn = item.get("turn_id")
        turn_id = raw_turn.strip() if isinstance(raw_turn, str) else ""
        return ThreadArtifact(
            path=raw_path.strip(),
            agent_id=agent_id,
            scope=scope,
            owner_user_id=owner,
            turn_id=turn_id,
        )
    return None


def parse_thread_artifacts(raw: object) -> list[ThreadArtifact]:
    """Decode the threads.artifacts JSON column into unique entries.

    Legacy rows are plain path strings. Newer rows may be
    ``{"path": "...", "agent_id": "..."}``.
    """
    if raw is None:
        return []
    if isinstance(raw, (list, tuple)):
        parsed: object = list(raw)
    elif isinstance(raw, str):
        text = raw.strip()
        if not text:
            return []
        try:
            parsed = json.loads(text)
        except (ValueError, TypeError):
            return []
    else:
        return []
    if not isinstance(parsed, list):
        return []
    out: list[ThreadArtifact] = []
    seen: set[str] = set()
    for item in parsed:
        entry = coerce_thread_artifact(item)
        if entry is None:
            continue
        key = entry.dedupe_key()
        if key in seen:
            continue
        seen.add(key)
        out.append(entry)
    return out


def serialize_thread_artifacts(
    entries: Sequence[ThreadArtifact],
) -> list[str | dict[str, object]]:
    """Encode artifacts for the JSON column (strings when only path is set)."""
    payload: list[str | dict[str, object]] = []
    for entry in entries:
        if (
            entry.agent_id
            or entry.scope != "legacy"
            or entry.owner_user_id is not None
            or entry.turn_id
        ):
            item: dict[str, object] = {"path": entry.path}
            if entry.agent_id:
                item["agent_id"] = entry.agent_id
            if entry.scope and entry.scope != "legacy":
                item["scope"] = entry.scope
            if entry.owner_user_id is not None:
                item["owner_user_id"] = entry.owner_user_id
            if entry.turn_id:
                item["turn_id"] = entry.turn_id
            payload.append(item)
        else:
            payload.append(entry.path)
    return payload


def merge_thread_artifacts(
    existing: Sequence[ThreadArtifact | str | Mapping[str, object]],
    incoming: Sequence[ThreadArtifact | str | Mapping[str, object]],
) -> list[ThreadArtifact]:
    """Append new entries, keeping insertion order and capping length."""
    merged = parse_thread_artifacts([*existing, *incoming])
    if len(merged) <= MAX_THREAD_ARTIFACTS:
        return merged
    return merged[-MAX_THREAD_ARTIFACTS:]


__all__ = [
    "MAX_THREAD_ARTIFACTS",
    "ThreadArtifact",
    "coerce_thread_artifact",
    "merge_thread_artifacts",
    "parse_thread_artifacts",
    "serialize_thread_artifacts",
]
