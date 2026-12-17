"""Share-link scope helpers (personal / shared_expert / project)."""

from __future__ import annotations

from typing import Any

from octop.infra.access.thread_access import ThreadAudience, derive_audience

SHARE_SCOPES = frozenset({"personal", "shared_expert", "project"})


def derive_share_scope(agent_row: Any, thread_row: Any) -> str:
    """Return the persisted share scope for the thread's current audience."""
    return str(derive_audience(agent_row, thread_row))


class ThreadShareService:
    """Small wrapper around ``ThreadShareRepo`` for scope-aware link lifecycle."""

    def __init__(
        self,
        *,
        repo: Any | None = None,
        server: Any | None = None,
        agent_repo: Any | None = None,
        thread_repo: Any | None = None,
    ) -> None:
        services = getattr(server, "services", None) if server is not None else None
        repos = getattr(services, "repos", None) if services is not None else None
        self._repo = repo or (getattr(repos, "thread_share_repo", None) if repos else None)
        self._agent_repo = agent_repo or (
            getattr(repos, "agent_repo", None) if repos is not None else None
        )
        self._thread_repo = thread_repo or (
            getattr(repos, "thread_repo", None) if repos is not None else None
        )

    def scope_for_thread(self, thread_id: str) -> str:
        if self._thread_repo is None or self._agent_repo is None:
            return "personal"
        thread = self._thread_repo.get(thread_id)
        if thread is None:
            return "personal"
        agent = self._agent_repo.get(getattr(thread, "agent_id", ""))
        if agent is None:
            return (
                str(ThreadAudience.PROJECT) if getattr(thread, "contributed", False) else "personal"
            )
        return derive_share_scope(agent, thread)

    def _require_repo(self) -> Any:
        if self._repo is None:
            raise RuntimeError("thread share repository unavailable")
        return self._repo

    def ensure(
        self,
        *,
        thread_id: str,
        agent_id: str,
        created_by: int,
        scope: str | None = None,
    ) -> Any:
        chosen = scope or self.scope_for_thread(thread_id)
        return self._require_repo().ensure(
            thread_id=thread_id,
            agent_id=agent_id,
            created_by=created_by,
            scope=chosen,
        )

    def rotate(
        self,
        *,
        thread_id: str,
        agent_id: str,
        created_by: int,
        scope: str | None = None,
    ) -> Any:
        chosen = scope or self.scope_for_thread(thread_id)
        return self._require_repo().rotate(
            thread_id=thread_id,
            agent_id=agent_id,
            created_by=created_by,
            scope=chosen,
        )

    def revoke(self, thread_id: str) -> None:
        self._require_repo().revoke(thread_id)

    def get_active_by_thread(self, thread_id: str) -> Any:
        return self._require_repo().get_active_by_thread(thread_id)

    def get_active_by_token(self, share_id: str) -> Any:
        return self._require_repo().get_active_by_token(share_id)


__all__ = ["SHARE_SCOPES", "ThreadShareService", "derive_share_scope"]
