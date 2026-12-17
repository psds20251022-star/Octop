"""Per-turn resource source layer ledger."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from octop.infra.db.pool import DatabasePool
from octop.infra.db.repos._base import DbRow, bool_int, now_ts

_LAYERS = frozenset({"none", "project_default", "personal", "mixed"})
_PERSONAL_LAYERS = frozenset({"personal", "mixed"})


@dataclass(frozen=True)
class TurnResourceRow:
    thread_id: str
    turn_id: str
    actor_user_id: int
    layer: str
    has_personal: bool
    sources_json: str
    created_at: int

    @classmethod
    def from_row(cls, row: DbRow) -> TurnResourceRow:
        return cls(
            thread_id=str(row["thread_id"]),
            turn_id=str(row["turn_id"]),
            actor_user_id=int(row["actor_user_id"]),
            layer=str(row["layer"]),
            has_personal=bool(row["has_personal"]),
            sources_json=str(row["sources_json"] or "{}"),
            created_at=int(row["created_at"]),
        )

    def sources(self) -> dict[str, Any]:
        try:
            parsed = json.loads(self.sources_json)
        except (TypeError, ValueError):
            return {}
        return parsed if isinstance(parsed, dict) else {}


class TurnResourceRepo:
    def __init__(self, db: DatabasePool) -> None:
        self._db = db

    def record_start(
        self,
        *,
        thread_id: str,
        turn_id: str,
        actor_user_id: int,
        layer: str,
        sources: dict[str, Any] | None = None,
    ) -> TurnResourceRow:
        clean = str(layer).strip().lower()
        if clean not in _LAYERS:
            clean = "personal"
        effective = "personal" if clean in _PERSONAL_LAYERS else clean
        ts = now_ts()
        payload = json.dumps(sources or {}, ensure_ascii=False)
        with self._db.transaction() as conn:
            conn.execute(
                "INSERT INTO thread_turn_resources("
                "thread_id, turn_id, actor_user_id, layer, has_personal, sources_json, created_at"
                ") VALUES (?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(thread_id, turn_id) DO UPDATE SET "
                "actor_user_id = excluded.actor_user_id, layer = excluded.layer, "
                "has_personal = excluded.has_personal, sources_json = excluded.sources_json",
                (
                    thread_id,
                    turn_id,
                    int(actor_user_id),
                    effective,
                    bool_int(effective in _PERSONAL_LAYERS),
                    payload,
                    ts,
                ),
            )
            row = conn.execute(
                "SELECT * FROM thread_turn_resources WHERE thread_id = ? AND turn_id = ?",
                (thread_id, turn_id),
            ).fetchone()
        assert row is not None
        return TurnResourceRow.from_row(row)

    def add_source(
        self,
        *,
        thread_id: str,
        turn_id: str,
        actor_user_id: int = 0,
        source: Mapping[str, Any] | Any,
        layer: str | None = None,
    ) -> TurnResourceRow:
        existing = self.get(thread_id, turn_id)
        sources: dict[str, Any] = dict(existing.sources()) if existing is not None else {}
        raw = (
            source
            if isinstance(source, dict)
            else {
                "kind": getattr(source, "kind", ""),
                "resource_id": getattr(source, "resource_id", ""),
                "layer": getattr(source, "layer", "personal"),
            }
        )
        kind = str(raw.get("kind") or "unknown")
        rid = str(raw.get("resource_id") or "")
        source_layer = str(layer or raw.get("layer") or "personal").lower()
        bucket = sources.setdefault(kind, {})
        if isinstance(bucket, dict):
            layer_map = bucket.setdefault("layers", {})
            if isinstance(layer_map, dict):
                layer_map[rid] = source_layer
        base_layer = existing.layer if existing is not None else "none"
        layers = {base_layer, source_layer}
        if base_layer in _PERSONAL_LAYERS or source_layer in _PERSONAL_LAYERS:
            merged = "personal"
        elif "project_default" in layers:
            merged = "project_default"
        else:
            merged = "none"
        return self.record_start(
            thread_id=thread_id,
            turn_id=turn_id,
            actor_user_id=actor_user_id or (existing.actor_user_id if existing else 0),
            layer=merged,
            sources=sources,
        )

    def get(self, thread_id: str, turn_id: str) -> TurnResourceRow | None:
        with self._db.connect() as conn:
            row = conn.execute(
                "SELECT * FROM thread_turn_resources WHERE thread_id = ? AND turn_id = ?",
                (thread_id, turn_id),
            ).fetchone()
        return TurnResourceRow.from_row(row) if row else None

    def get_scopes(self, thread_id: str) -> dict[str, str]:
        with self._db.connect() as conn:
            rows = conn.execute(
                "SELECT turn_id, layer FROM thread_turn_resources WHERE thread_id = ?",
                (thread_id,),
            ).fetchall()
        return {str(row["turn_id"]): str(row["layer"]) for row in rows}

    def list_for_thread(self, thread_id: str) -> list[TurnResourceRow]:
        with self._db.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM thread_turn_resources WHERE thread_id = ? ORDER BY created_at, turn_id",
                (thread_id,),
            ).fetchall()
        return [TurnResourceRow.from_row(row) for row in rows]

    def delete_for_thread(self, thread_id: str) -> int:
        with self._db.transaction() as conn:
            cursor = conn.execute(
                "DELETE FROM thread_turn_resources WHERE thread_id = ?", (thread_id,)
            )
        return int(cursor.rowcount or 0)


__all__ = ["TurnResourceRepo", "TurnResourceRow"]
