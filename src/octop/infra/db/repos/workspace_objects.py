"""Ownership records for files inside an agent workspace."""

from __future__ import annotations

from dataclasses import dataclass

from octop.infra.db.pool import DatabasePool
from octop.infra.db.repos._base import DbRow, now_ts
from octop.infra.utils.ulid import new_ulid

_SCOPES = frozenset({"agent", "project", "user", "thread"})


@dataclass(frozen=True)
class WorkspaceObjectRow:
    id: int
    agent_id: str
    rel_path: str
    scope: str
    scope_key: str
    owner_user_id: int | None
    thread_id: str | None
    kind: str
    source_turn_id: str
    source_message_id: str
    created_at: int
    updated_at: int

    @classmethod
    def from_row(cls, row: DbRow) -> WorkspaceObjectRow:
        owner = row["owner_user_id"]
        return cls(
            id=int(row["id"]),
            agent_id=str(row["agent_id"]),
            rel_path=str(row["rel_path"]),
            scope=str(row["scope"]),
            scope_key=str(row["scope_key"]),
            owner_user_id=int(owner) if owner is not None else None,
            thread_id=str(row["thread_id"]) if row["thread_id"] else None,
            kind=str(row["kind"]),
            source_turn_id=str(row["source_turn_id"] or ""),
            source_message_id=str(row["source_message_id"] or ""),
            created_at=int(row["created_at"]),
            updated_at=int(row["updated_at"]),
        )


def scope_key(scope: str, *, owner_user_id: int | None, thread_id: str | None) -> str:
    if scope == "project":
        return "project"
    if scope == "user":
        return f"user:{int(owner_user_id) if owner_user_id is not None else 0}"
    if scope == "thread":
        return f"thread:{thread_id or ''}"
    return "agent"


class WorkspaceObjectRepo:
    """Upsert and query file ownership; unknown paths are handled fail-closed."""

    def __init__(self, db: DatabasePool) -> None:
        self._db = db

    def register(
        self,
        *,
        agent_id: str,
        rel_path: str,
        scope: str,
        kind: str,
        owner_user_id: int | None = None,
        thread_id: str | None = None,
        source_turn_id: str = "",
        source_message_id: str = "",
    ) -> WorkspaceObjectRow:
        clean_scope = str(scope).strip().lower()
        if clean_scope not in _SCOPES:
            clean_scope = "agent"
        key = scope_key(clean_scope, owner_user_id=owner_user_id, thread_id=thread_id)
        ts = now_ts()
        with self._db.transaction() as conn:
            existing = conn.execute(
                "SELECT * FROM workspace_objects "
                "WHERE agent_id = ? AND rel_path = ? AND scope_key = ?",
                (agent_id, rel_path, key),
            ).fetchone()
            if existing is not None:
                conn.execute(
                    "UPDATE workspace_objects SET kind = ?, owner_user_id = ?, "
                    "thread_id = ?, source_turn_id = ?, source_message_id = ?, updated_at = ? "
                    "WHERE id = ?",
                    (
                        kind,
                        owner_user_id,
                        thread_id,
                        source_turn_id,
                        source_message_id,
                        ts,
                        int(existing["id"]),
                    ),
                )
            else:
                conn.execute(
                    "INSERT INTO workspace_objects("
                    "agent_id, rel_path, scope, scope_key, owner_user_id, thread_id, "
                    "kind, source_turn_id, source_message_id, created_at, updated_at"
                    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        agent_id,
                        rel_path,
                        clean_scope,
                        key,
                        owner_user_id,
                        thread_id,
                        kind,
                        source_turn_id,
                        source_message_id,
                        ts,
                        ts,
                    ),
                )
            row = conn.execute(
                "SELECT * FROM workspace_objects "
                "WHERE agent_id = ? AND rel_path = ? AND scope_key = ?",
                (agent_id, rel_path, key),
            ).fetchone()
        assert row is not None
        return WorkspaceObjectRow.from_row(row)

    # Compatibility alias used by callers/tests.
    upsert = register

    def find_for_path(self, agent_id: str, rel_path: str) -> list[WorkspaceObjectRow]:
        path = rel_path.replace("\\", "/").lstrip("/")
        if not path:
            return []
        with self._db.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM workspace_objects "
                "WHERE agent_id = ? AND rel_path = ? ORDER BY id ASC",
                (agent_id, path),
            ).fetchall()
        return [WorkspaceObjectRow.from_row(row) for row in rows]

    def list_for_agent(
        self, agent_id: str, *, thread_id: str | None = None
    ) -> list[WorkspaceObjectRow]:
        with self._db.connect() as conn:
            if thread_id is None:
                rows = conn.execute(
                    "SELECT * FROM workspace_objects WHERE agent_id = ? ORDER BY id ASC",
                    (agent_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM workspace_objects WHERE agent_id = ? AND thread_id = ? "
                    "ORDER BY id ASC",
                    (agent_id, thread_id),
                ).fetchall()
        return [WorkspaceObjectRow.from_row(row) for row in rows]

    def delete_for_thread(self, thread_id: str) -> int:
        with self._db.transaction() as conn:
            cursor = conn.execute("DELETE FROM workspace_objects WHERE thread_id = ?", (thread_id,))
        return int(cursor.rowcount or 0)

    def new_attachment_id(self) -> str:
        return f"att_{new_ulid()}"


__all__ = ["WorkspaceObjectRepo", "WorkspaceObjectRow", "scope_key"]
