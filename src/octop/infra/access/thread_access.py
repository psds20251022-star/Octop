"""Unified thread authorization for REST, WS, SSE, shares, files, and exports."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from octop.infra.errors import ErrorCode, OctopError
from octop.infra.users.access import (
    agent_is_shared,
    user_may_access_agent,
    user_owns_agent,
)

logger = logging.getLogger(__name__)


class ThreadAudience(StrEnum):
    PERSONAL = "personal"
    SHARED_EXPERT = "shared_expert"
    PROJECT = "project"


class ThreadAction(StrEnum):
    READ = "read"
    POST = "post"
    MANAGE = "manage"
    SHARE = "share"


@dataclass(frozen=True)
class ThreadAccess:
    thread_id: str
    agent_id: str
    audience: ThreadAudience
    effective_user_id: int
    is_author: bool
    is_admin: bool
    can_read: bool
    can_post: bool
    can_manage: bool
    can_share: bool

    def allows(self, action: ThreadAction | str) -> bool:
        key = ThreadAction(str(action))
        if key is ThreadAction.READ:
            return self.can_read
        if key is ThreadAction.POST:
            return self.can_post
        if key is ThreadAction.MANAGE:
            return self.can_manage
        if key is ThreadAction.SHARE:
            return self.can_share
        return False

    def require(self, action: ThreadAction | str) -> ThreadAccess:
        if self.allows(action):
            return self
        if not self.can_read:
            raise OctopError(ErrorCode.FORBIDDEN, "thread not accessible to user")
        raise OctopError(ErrorCode.FORBIDDEN, f"thread action {str(action)!r} not allowed")

    @property
    def redacted(self) -> bool:
        """Non-authors (and non-admins) must go through the content filter."""
        return not self.is_author and not self.is_admin

    @property
    def viewer_relation(self) -> str:
        if self.is_author:
            return "author"
        if not self.can_read:
            return "none"
        if self.audience is ThreadAudience.PROJECT:
            return "project_member"
        if self.audience is ThreadAudience.SHARED_EXPERT:
            return "shared_member"
        return "none"


def derive_audience(agent_row: Any, thread_row: Any) -> ThreadAudience:
    """Derive the audience from the live agent kind and thread contribution flag."""
    kind = str(getattr(agent_row, "kind", "expert") or "expert").strip().lower()
    if kind == "project":
        return ThreadAudience.PROJECT
    if bool(getattr(thread_row, "contributed", False)):
        return ThreadAudience.SHARED_EXPERT
    return ThreadAudience.PERSONAL


class ThreadAccessResolver:
    """Resolve current permission from fresh repository reads (no request cache)."""

    def __init__(
        self,
        *,
        repos: Any | None = None,
        agent_repo: Any | None = None,
        thread_repo: Any | None = None,
        user_repo: Any | None = None,
    ) -> None:
        self._repos = repos
        self._agent_repo = agent_repo or getattr(repos, "agent_repo", None)
        self._thread_repo = thread_repo or getattr(repos, "thread_repo", None)
        self._user_repo = user_repo or getattr(repos, "user_repo", None)

    @classmethod
    def from_server(cls, server: Any) -> ThreadAccessResolver:
        services = getattr(server, "services", None)
        repos = getattr(services, "repos", None)
        registry = getattr(getattr(server, "app_runtime", None), "agent_registry", None)
        agent_repo = getattr(repos, "agent_repo", None) if repos is not None else None
        thread_repo = getattr(repos, "thread_repo", None) if repos is not None else None
        user_repo = getattr(repos, "user_repo", None) if repos is not None else None
        if thread_repo is None:
            gateway = getattr(getattr(server, "app_runtime", None), "gateway", None)
            registry_obj = getattr(gateway, "thread_registry", None)
            thread_repo = getattr(registry_obj, "_threads", None) or registry_obj
        if user_repo is None:
            user_repo = getattr(services, "user_repo", None) if services is not None else None
        if agent_repo is None and registry is not None:
            agent_repo = registry
        return cls(
            repos=repos,
            agent_repo=agent_repo,
            thread_repo=thread_repo,
            user_repo=user_repo,
        )

    def _effective_user(self, user: Any, as_user: int | None) -> tuple[Any, int, bool]:
        if user is None:
            raise OctopError(ErrorCode.MISSING_CREDENTIALS, "missing credentials")
        user_id = int(getattr(user, "id", 0) or 0)
        is_admin = bool(getattr(user, "is_admin", False))
        if as_user is not None and int(as_user) != user_id:
            if not is_admin:
                raise OctopError(ErrorCode.FORBIDDEN, "as_user requires admin")
            target = self._lookup_user(int(as_user))
            if target is None:
                raise OctopError(ErrorCode.NOT_FOUND, f"user {as_user} not found")
            return target, int(as_user), True
        return user, user_id, is_admin

    def _lookup_user(self, user_id: int) -> Any | None:
        getter = getattr(self._user_repo, "get_by_id", None)
        if callable(getter):
            return getter(user_id)
        getter = getattr(self._user_repo, "get", None)
        if callable(getter):
            return getter(user_id)
        return None

    def _get_agent(self, agent_id: str) -> Any | None:
        getter = getattr(self._agent_repo, "get", None)
        if callable(getter):
            return getter(agent_id)
        getter = getattr(self._agent_repo, "get_row", None)
        if callable(getter):
            return getter(agent_id)
        return None

    def _agent_allowed(self, agent_row: Any, effective_user: Any, *, is_admin: bool) -> bool:
        if is_admin:
            return True
        if user_owns_agent(agent_row, effective_user):
            return True
        if not agent_is_shared(agent_row):
            return False
        if self._repos is None:
            return user_may_access_agent(agent_row, effective_user, repos=None)
        try:
            return bool(user_may_access_agent(agent_row, effective_user, repos=self._repos))
        except Exception:
            # Authorization must fail closed: a group-repository or database
            # error must not grant access to a shared agent.
            logger.warning(
                "user_may_access_agent failed for agent %s; denying access",
                getattr(agent_row, "agent_id", "?"),
                exc_info=True,
            )
            return False

    def resolve_agent(
        self,
        *,
        agent_id: str,
        user: Any,
        as_user: int | None = None,
    ) -> Any:
        effective, effective_id, is_admin = self._effective_user(user, as_user)
        del effective_id
        agent_row = self._get_agent(agent_id)
        if agent_row is None:
            raise OctopError(ErrorCode.AGENT_NOT_FOUND, f"agent {agent_id!r} not found")
        if as_user is not None and int(as_user) != int(getattr(user, "id", 0) or 0):
            # Preserve the historical as_user constraint: the target account
            # must own the agent (admins see the owner's view, not a bypass).
            owner_id = getattr(agent_row, "user_id", None)
            if owner_id is not None and int(owner_id) != int(as_user):
                raise OctopError(ErrorCode.FORBIDDEN, "agent not owned by as_user")
        if not self._agent_allowed(agent_row, effective, is_admin=is_admin):
            raise OctopError(ErrorCode.FORBIDDEN, "agent not accessible to user")
        return agent_row

    def resolve(
        self,
        *,
        agent_id: str,
        thread_id: str,
        user: Any,
        as_user: int | None = None,
        agent_row: Any | None = None,
        thread_row: Any | None = None,
    ) -> ThreadAccess:
        effective, effective_id, is_admin = self._effective_user(user, as_user)
        if agent_row is None:
            agent_row = self._get_agent(agent_id)
        if agent_row is None:
            raise OctopError(ErrorCode.AGENT_NOT_FOUND, f"agent {agent_id!r} not found")
        if as_user is not None and int(as_user) != int(getattr(user, "id", 0) or 0):
            owner_id = getattr(agent_row, "user_id", None)
            if owner_id is not None and int(owner_id) != int(as_user):
                raise OctopError(ErrorCode.FORBIDDEN, "agent not owned by as_user")
        if thread_row is None:
            getter = getattr(self._thread_repo, "get", None) or getattr(
                self._thread_repo, "get_thread", None
            )
            thread_row = getter(thread_id) if callable(getter) else None
        if thread_row is None or str(getattr(thread_row, "agent_id", "")) != str(agent_id):
            raise OctopError(ErrorCode.AGENT_NOT_FOUND, f"thread {thread_id!r} not found")

        audience = derive_audience(agent_row, thread_row)
        author_id = int(getattr(thread_row, "user_id", 0) or 0)
        is_author = author_id == effective_id
        agent_accessible = self._agent_allowed(agent_row, effective, is_admin=is_admin)

        if is_admin:
            can_read = can_post = can_manage = can_share = True
        elif audience is ThreadAudience.PERSONAL:
            can_read = can_post = can_manage = can_share = is_author and agent_accessible
        else:
            can_read = agent_accessible and (
                is_author
                or audience
                in {
                    ThreadAudience.SHARED_EXPERT,
                    ThreadAudience.PROJECT,
                }
            )
            can_post = can_read
            can_manage = is_author
            can_share = is_author
        return ThreadAccess(
            thread_id=str(getattr(thread_row, "thread_id", thread_id)),
            agent_id=str(agent_id),
            audience=audience,
            effective_user_id=effective_id,
            is_author=is_author,
            is_admin=is_admin,
            can_read=bool(can_read),
            can_post=bool(can_post),
            can_manage=bool(can_manage),
            can_share=bool(can_share),
        )


__all__ = [
    "ThreadAccess",
    "ThreadAccessResolver",
    "ThreadAction",
    "ThreadAudience",
    "derive_audience",
]
