"""Workspace path ownership policy (project / user / thread / legacy agent root)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, Literal

from octop.infra.access.thread_access import ThreadAccessResolver
from octop.infra.errors import ErrorCode, OctopError

_CONTROL_SEGMENTS = frozenset({".octop", "_builtin_skills", ".octop-auth", ".claude"})


class WorkspaceScope(StrEnum):
    AGENT = "agent"
    PROJECT = "project"
    USER = "user"
    THREAD = "thread"


@dataclass(frozen=True)
class WorkspaceRoot:
    path: str
    scope: WorkspaceScope
    owner_user_id: int | None = None
    thread_id: str | None = None
    can_write: bool = False


@dataclass(frozen=True)
class WorkspaceAccess:
    agent_id: str
    effective_user_id: int
    scope: WorkspaceScope
    owner_user_id: int | None
    thread_id: str | None
    can_read: bool
    can_write: bool
    rel_path: str = ""
    is_admin: bool = False
    agent_owner_id: int | None = None


def normalize_workspace_rel_path(rel_path: str) -> str:
    """Normalize a workspace-relative POSIX path; reject absolute/traversal paths."""
    raw = str(rel_path or "").strip().replace("\\", "/")
    if not raw:
        return ""
    if raw.startswith("/") or raw.startswith("~"):
        raise OctopError(ErrorCode.FORBIDDEN, "absolute path not allowed")
    lowered = raw.lower()
    if len(lowered) >= 2 and lowered[1] == ":" and lowered[0].isalpha():
        raise OctopError(ErrorCode.FORBIDDEN, "absolute path not allowed")
    if "\x00" in raw:
        raise OctopError(ErrorCode.FORBIDDEN, "invalid path")
    parts: list[str] = []
    for part in raw.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            raise OctopError(ErrorCode.FORBIDDEN, "path escapes workspace")
        parts.append(part)
    return "/".join(parts)


def _is_control_path(rel: str) -> bool:
    if not rel:
        return False
    parts = [part.lower() for part in rel.split("/") if part]
    return any(part in _CONTROL_SEGMENTS for part in parts)


class WorkspacePolicy:
    """Resolve ownership for one workspace path relative to current permissions."""

    def __init__(
        self,
        *,
        server: Any | None = None,
        repos: Any | None = None,
        agent_repo: Any | None = None,
        thread_repo: Any | None = None,
        user_repo: Any | None = None,
        workspace_object_repo: Any | None = None,
    ) -> None:
        services = getattr(server, "services", None) if server is not None else None
        if repos is None:
            repos = getattr(services, "repos", None) if services is not None else None
        if agent_repo is None:
            agent_repo = getattr(repos, "agent_repo", None) if repos is not None else None
            if agent_repo is None:
                registry = getattr(getattr(server, "app_runtime", None), "agent_registry", None)
                agent_repo = registry
        if thread_repo is None:
            thread_repo = getattr(repos, "thread_repo", None) if repos is not None else None
            if thread_repo is None:
                gateway = getattr(getattr(server, "app_runtime", None), "gateway", None)
                registry_obj = getattr(gateway, "thread_registry", None)
                thread_repo = getattr(registry_obj, "_threads", None) or registry_obj
        if user_repo is None:
            user_repo = getattr(repos, "user_repo", None) if repos is not None else None
            if user_repo is None and services is not None:
                user_repo = getattr(services, "user_repo", None)
        if workspace_object_repo is None:
            workspace_object_repo = (
                getattr(repos, "workspace_object_repo", None) if repos is not None else None
            )
            if workspace_object_repo is None and services is not None:
                workspace_object_repo = getattr(services, "workspace_object_repo", None)
        self._server = server
        self._repos = repos
        self._agent_repo = agent_repo
        self._thread_repo = thread_repo
        self._user_repo = user_repo
        self._objects = workspace_object_repo
        self._access = ThreadAccessResolver(
            repos=repos,
            agent_repo=agent_repo,
            thread_repo=thread_repo,
            user_repo=user_repo,
        )

    # -- identity / agent ---------------------------------------------------
    def _effective_user(self, user: Any, as_user: int | None) -> tuple[Any, int, bool]:
        if user is None:
            raise OctopError(ErrorCode.MISSING_CREDENTIALS, "missing credentials")
        uid = int(getattr(user, "id", 0) or 0)
        admin = bool(getattr(user, "is_admin", False))
        if as_user is not None and int(as_user) != uid:
            if not admin:
                raise OctopError(ErrorCode.FORBIDDEN, "as_user requires admin")
            target = None
            getter = getattr(self._user_repo, "get", None) or getattr(
                self._user_repo, "get_by_id", None
            )
            if callable(getter):
                target = getter(int(as_user))
            if target is None:
                raise OctopError(ErrorCode.NOT_FOUND, f"user {as_user} not found")
            return target, int(as_user), True
        return user, uid, admin

    def _agent_row(
        self, *, agent_id: str, user: Any, as_user: int | None
    ) -> tuple[Any, Any, int, bool]:
        effective, uid, admin = self._effective_user(user, as_user)
        row = self._access.resolve_agent(agent_id=agent_id, user=user, as_user=as_user)
        return row, effective, uid, admin

    # -- object records -----------------------------------------------------
    def _records_for(self, agent_id: str, rel: str) -> list[Any]:
        if self._objects is None or not rel:
            return []
        finder = getattr(self._objects, "find_for_path", None)
        if callable(finder):
            try:
                rows = finder(agent_id, rel)
            except Exception:
                return []
            return list(rows or [])
        return []

    def _thread_row(self, thread_id: str) -> Any | None:
        getter = getattr(self._thread_repo, "get", None) or getattr(
            self._thread_repo, "get_thread", None
        )
        if not callable(getter):
            return None
        try:
            return getter(thread_id)
        except Exception:
            return None

    def _record_allowed(
        self,
        record: Any,
        *,
        agent_row: Any,
        effective_id: int,
        is_admin: bool,
    ) -> tuple[bool, bool, WorkspaceScope, int | None, str | None]:
        """Return (can_read, can_write, scope, owner_user_id, thread_id)."""
        raw_scope = str(getattr(record, "scope", "agent") or "agent").lower()
        try:
            scope = WorkspaceScope(raw_scope)
        except ValueError:
            scope = WorkspaceScope.AGENT
        owner = getattr(record, "owner_user_id", None)
        owner_id = int(owner) if isinstance(owner, int) and owner > 0 else None
        thread_id = getattr(record, "thread_id", None)
        tid = str(thread_id) if isinstance(thread_id, str) and thread_id else None
        agent_owner = getattr(agent_row, "user_id", None)
        agent_owner_id = int(agent_owner) if isinstance(agent_owner, int) else None
        if is_admin:
            return True, True, scope, owner_id, tid
        if scope is WorkspaceScope.PROJECT:
            return True, agent_owner_id == effective_id, scope, owner_id, tid
        if scope is WorkspaceScope.USER:
            allowed = owner_id is None or owner_id == effective_id
            return allowed, allowed and (owner_id == effective_id), scope, owner_id, tid
        if scope is WorkspaceScope.THREAD:
            if owner_id is not None and owner_id == effective_id:
                return True, True, scope, owner_id, tid
            thread = self._thread_row(tid) if tid else None
            if thread is not None and int(getattr(thread, "user_id", 0) or 0) == effective_id:
                return True, True, scope, owner_id, tid
            return False, False, scope, owner_id, tid
        # Agent-scoped legacy files belong to the agent owner.
        allowed = agent_owner_id is not None and agent_owner_id == effective_id
        if owner_id is not None and owner_id != agent_owner_id:
            allowed = owner_id == effective_id
        return allowed, allowed, scope, owner_id, tid

    def _real_path_guard(
        self,
        *,
        rel: str,
        workspace_dir: Path | str | None,
    ) -> None:
        if not workspace_dir or not rel:
            return
        root = Path(workspace_dir).expanduser()
        try:
            root_real = os.path.realpath(os.fspath(root))
            candidate = root / rel
            # Walk the deepest existing parent so dangling paths are still checked.
            probe = candidate
            while not probe.exists() and probe.parent != probe:
                probe = probe.parent
            probe_real = os.path.realpath(os.fspath(probe))
            if probe_real != root_real and not probe_real.startswith(root_real + os.sep):
                raise OctopError(ErrorCode.FORBIDDEN, "path escapes workspace")
            if candidate.is_symlink() or candidate.exists():
                cand_real = os.path.realpath(os.fspath(candidate))
                if cand_real != root_real and not cand_real.startswith(root_real + os.sep):
                    raise OctopError(ErrorCode.FORBIDDEN, "path escapes workspace")
        except OctopError:
            raise
        except OSError:
            raise OctopError(ErrorCode.FORBIDDEN, "path not allowed") from None

    def _default_workspace_dir(self, agent_id: str) -> Path | None:
        runtime = getattr(self._server, "app_runtime", None)
        registry = getattr(runtime, "agent_registry", None)
        resolver = getattr(registry, "resolve_workspace_dir", None)
        if callable(resolver):
            try:
                return Path(resolver(agent_id, persist_if_missing=False))
            except TypeError:
                try:
                    return Path(resolver(agent_id))
                except Exception:
                    return None
            except Exception:
                return None
        return None

    # -- public API ---------------------------------------------------------
    def resolve_path(
        self,
        *,
        agent_id: str,
        user: Any,
        as_user: int | None,
        rel_path: str,
        thread_id: str | None = None,
        workspace_dir: Path | str | None = None,
    ) -> WorkspaceAccess:
        agent_row, _effective, effective_id, is_admin = self._agent_row(
            agent_id=agent_id, user=user, as_user=as_user
        )
        rel = normalize_workspace_rel_path(rel_path)
        if _is_control_path(rel):
            raise OctopError(ErrorCode.FORBIDDEN, "control-plane path not allowed")
        self._real_path_guard(
            rel=rel,
            workspace_dir=workspace_dir or self._default_workspace_dir(agent_id),
        )
        agent_owner = getattr(agent_row, "user_id", None)
        agent_owner_id = int(agent_owner) if isinstance(agent_owner, int) else None

        records = self._records_for(agent_id, rel)
        if records:
            allowed_rows = [
                self._record_allowed(
                    rec,
                    agent_row=agent_row,
                    effective_id=effective_id,
                    is_admin=is_admin,
                )
                for rec in records
            ]
            # Ambiguous ownership (another user's private record) fails closed.
            if any(not can_read for can_read, *_ in allowed_rows):
                raise OctopError(ErrorCode.FORBIDDEN, "workspace path not accessible")
            readable = [row for row in allowed_rows if row[0]]
            can_write = any(row[1] for row in readable)
            scope, owner_id, tid = readable[0][2], readable[0][3], readable[0][4]
            if thread_id is not None and tid is not None and tid != thread_id:
                raise OctopError(ErrorCode.FORBIDDEN, "workspace path belongs to another thread")
            if scope is WorkspaceScope.PROJECT and not can_write and thread_id:
                thread = self._thread_row(thread_id)
                if thread is not None and getattr(thread, "agent_id", None) == agent_id:
                    if int(getattr(thread, "user_id", 0) or 0) == effective_id:
                        can_write = True
                    else:
                        try:
                            access = self._access.resolve(
                                agent_id=agent_id,
                                thread_id=thread_id,
                                user=user,
                                as_user=as_user,
                                agent_row=agent_row,
                                thread_row=thread,
                            )
                            can_write = bool(access.can_manage)
                        except OctopError:
                            can_write = False
            return WorkspaceAccess(
                agent_id=agent_id,
                effective_user_id=effective_id,
                scope=scope,
                owner_user_id=owner_id,
                thread_id=tid,
                can_read=True,
                can_write=can_write,
                rel_path=rel,
                is_admin=is_admin,
                agent_owner_id=agent_owner_id,
            )

        # Canonical scope prefixes are authoritative even before a record exists.
        if rel == "scopes/project" or rel.startswith("scopes/project/"):
            can_write = bool(is_admin or agent_owner_id == effective_id)
            if thread_id:
                thread = self._thread_row(thread_id)
                if thread is not None and getattr(thread, "agent_id", None) == agent_id:
                    access = self._access.resolve(
                        agent_id=agent_id,
                        thread_id=thread_id,
                        user=user,
                        as_user=as_user,
                        agent_row=agent_row,
                        thread_row=thread,
                    )
                    can_write = bool(can_write or access.can_manage)
            return WorkspaceAccess(
                agent_id=agent_id,
                effective_user_id=effective_id,
                scope=WorkspaceScope.PROJECT,
                owner_user_id=None,
                thread_id=thread_id,
                can_read=True,
                can_write=can_write,
                rel_path=rel,
                is_admin=is_admin,
                agent_owner_id=agent_owner_id,
            )
        if rel == "scopes/users" or rel.startswith("scopes/users/"):
            parts = rel.split("/")
            if len(parts) < 3 or not parts[2].isdigit():
                raise OctopError(ErrorCode.FORBIDDEN, "invalid user workspace path")
            owner_id = int(parts[2])
            if not (is_admin or owner_id == effective_id):
                raise OctopError(ErrorCode.FORBIDDEN, "workspace path not accessible")
            return WorkspaceAccess(
                agent_id=agent_id,
                effective_user_id=effective_id,
                scope=WorkspaceScope.USER,
                owner_user_id=owner_id,
                thread_id=None,
                can_read=True,
                can_write=True,
                rel_path=rel,
                is_admin=is_admin,
                agent_owner_id=agent_owner_id,
            )
        if rel == "scopes/threads" or rel.startswith("scopes/threads/"):
            parts = rel.split("/")
            if len(parts) < 3 or not parts[2]:
                raise OctopError(ErrorCode.FORBIDDEN, "invalid thread workspace path")
            path_thread_id = parts[2]
            if thread_id is not None and thread_id != path_thread_id:
                raise OctopError(ErrorCode.FORBIDDEN, "workspace path belongs to another thread")
            thread = self._thread_row(path_thread_id)
            if thread is None:
                if is_admin:
                    can = True
                else:
                    raise OctopError(ErrorCode.FORBIDDEN, "workspace path not accessible")
            else:
                if getattr(thread, "agent_id", None) != agent_id:
                    raise OctopError(ErrorCode.FORBIDDEN, "workspace path not accessible")
                access = self._access.resolve(
                    agent_id=agent_id,
                    thread_id=path_thread_id,
                    user=user,
                    as_user=as_user,
                    agent_row=agent_row,
                    thread_row=thread,
                )
                can = bool(
                    is_admin
                    or int(getattr(thread, "user_id", 0) or 0) == effective_id
                    or access.is_author
                )
            if not can:
                raise OctopError(ErrorCode.FORBIDDEN, "workspace path not accessible")
            return WorkspaceAccess(
                agent_id=agent_id,
                effective_user_id=effective_id,
                scope=WorkspaceScope.THREAD,
                owner_user_id=int(getattr(thread, "user_id", 0) or 0) if thread else None,
                thread_id=path_thread_id,
                can_read=True,
                can_write=True,
                rel_path=rel,
                is_admin=is_admin,
                agent_owner_id=agent_owner_id,
            )

        # Legacy root / inbound / outbound: failure-closed for non-owners.
        if is_admin or (agent_owner_id is not None and agent_owner_id == effective_id):
            return WorkspaceAccess(
                agent_id=agent_id,
                effective_user_id=effective_id,
                scope=WorkspaceScope.AGENT,
                owner_user_id=agent_owner_id,
                thread_id=None,
                can_read=True,
                can_write=True,
                rel_path=rel,
                is_admin=is_admin,
                agent_owner_id=agent_owner_id,
            )
        # Explicit shared deliverables (outbound/) remain readable for shared
        # agents; everything else in the owner root (incl. inbound/) is private.
        if rel == "outbound" or rel.startswith("outbound/"):
            return WorkspaceAccess(
                agent_id=agent_id,
                effective_user_id=effective_id,
                scope=WorkspaceScope.PROJECT,
                owner_user_id=None,
                thread_id=thread_id,
                can_read=True,
                can_write=False,
                rel_path=rel,
                is_admin=is_admin,
                agent_owner_id=agent_owner_id,
            )
        # Root listing for a shared/project member sees only project scope via
        # visible_roots(); direct access to private legacy files is denied.
        raise OctopError(ErrorCode.FORBIDDEN, "workspace path not accessible")

    def visible_roots(
        self,
        *,
        agent_id: str,
        user: Any,
        as_user: int | None = None,
    ) -> list[WorkspaceRoot]:
        agent_row, _effective, effective_id, is_admin = self._agent_row(
            agent_id=agent_id, user=user, as_user=as_user
        )
        owner = getattr(agent_row, "user_id", None)
        owner_id = int(owner) if isinstance(owner, int) else None
        if is_admin or owner_id == effective_id:
            roots = [
                WorkspaceRoot(
                    path="", scope=WorkspaceScope.AGENT, owner_user_id=owner_id, can_write=True
                ),
                WorkspaceRoot(path="scopes/project", scope=WorkspaceScope.PROJECT, can_write=True),
                WorkspaceRoot(
                    path=f"scopes/users/{effective_id}",
                    scope=WorkspaceScope.USER,
                    owner_user_id=effective_id,
                    can_write=True,
                ),
            ]
            return roots
        return [
            WorkspaceRoot(path="scopes/project", scope=WorkspaceScope.PROJECT, can_write=False),
            WorkspaceRoot(
                path=f"scopes/users/{effective_id}",
                scope=WorkspaceScope.USER,
                owner_user_id=effective_id,
                can_write=True,
            ),
        ]

    def assert_file(self, access: WorkspaceAccess, *, mode: Literal["read", "write"]) -> None:
        if mode == "read" and not access.can_read:
            raise OctopError(ErrorCode.FORBIDDEN, "workspace path not readable")
        if mode == "write" and not access.can_write:
            raise OctopError(ErrorCode.FORBIDDEN, "workspace path not writable")


def resolve_workspace_access(
    *,
    server: Any | None = None,
    agent_id: str,
    user: Any,
    as_user: int | None,
    rel_path: str,
    thread_id: str | None = None,
    workspace_dir: Path | str | None = None,
) -> WorkspaceAccess:
    policy = WorkspacePolicy(server=server)
    return policy.resolve_path(
        agent_id=agent_id,
        user=user,
        as_user=as_user,
        rel_path=rel_path,
        thread_id=thread_id,
        workspace_dir=workspace_dir,
    )


__all__ = [
    "WorkspaceAccess",
    "WorkspacePolicy",
    "WorkspaceRoot",
    "WorkspaceScope",
    "normalize_workspace_rel_path",
    "resolve_workspace_access",
]
