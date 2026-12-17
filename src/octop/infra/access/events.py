"""In-process access invalidation events.

Permission changes are rare compared with reads, so an in-process fan-out is
enough: HTTP re-resolves on every request (no cross-request cache), while live
WS/SSE channels subscribe here to drop subscriptions or close streams promptly.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal

logger = logging.getLogger(__name__)

InvalidationKind = Literal[
    "user",
    "user_group",
    "resource_grant",
    "agent",
    "thread",
    "thread_share",
    "role",
    "project",
]


@dataclass(frozen=True)
class AccessInvalidation:
    kind: InvalidationKind
    user_id: int | None = None
    agent_id: str | None = None
    thread_id: str | None = None
    resource_type: str | None = None
    resource_key: str | None = None

    def affects_user(self, user_id: int | None) -> bool:
        return self.kind == "user" or self.user_id is None or self.user_id == user_id

    def affects_agent(self, agent_id: str | None) -> bool:
        return self.kind in {"agent", "project"} and (
            self.agent_id is None or self.agent_id == agent_id
        )

    def affects_thread(self, thread_id: str | None) -> bool:
        if self.thread_id is not None:
            return self.thread_id == thread_id
        return self.kind in {"agent", "project", "user", "user_group", "resource_grant", "role"}


_Listener = Callable[[AccessInvalidation], None]
_listeners: set[_Listener] = set()
_lock = threading.RLock()


def subscribe(listener: _Listener) -> Callable[[], None]:
    """Register *listener*; returns an unsubscribe callable."""
    with _lock:
        _listeners.add(listener)

    def _unsubscribe() -> None:
        with _lock:
            _listeners.discard(listener)

    return _unsubscribe


def emit(event: AccessInvalidation) -> None:
    """Deliver *event* to every listener. Listener failures are isolated."""
    with _lock:
        listeners = list(_listeners)
    for listener in listeners:
        try:
            listener(event)
        except Exception:
            logger.debug("access invalidation listener failed", exc_info=True)


def emit_thread_invalidation(thread_id: str, *, agent_id: str | None = None) -> None:
    emit(AccessInvalidation(kind="thread", thread_id=thread_id, agent_id=agent_id))


def emit_agent_invalidation(agent_id: str, *, kind: InvalidationKind = "agent") -> None:
    emit(AccessInvalidation(kind=kind, agent_id=agent_id))


def emit_user_group_invalidation(
    *, user_id: int | None = None, group_id: str | None = None
) -> None:
    emit(AccessInvalidation(kind="user_group", user_id=user_id, resource_key=group_id))


def emit_resource_grant_invalidation(
    *, resource_type: str | None = None, resource_key: str | None = None
) -> None:
    emit(
        AccessInvalidation(
            kind="resource_grant",
            resource_type=resource_type,
            resource_key=resource_key,
        )
    )


def clear_listeners_for_tests() -> None:
    with _lock:
        _listeners.clear()


__all__ = [
    "AccessInvalidation",
    "InvalidationKind",
    "clear_listeners_for_tests",
    "emit",
    "emit_agent_invalidation",
    "emit_resource_grant_invalidation",
    "emit_thread_invalidation",
    "emit_user_group_invalidation",
    "subscribe",
]
