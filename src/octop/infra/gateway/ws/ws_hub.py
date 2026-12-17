"""In-process registry of Dashboard WebSocket connections."""

from __future__ import annotations

import asyncio
import inspect
import json
import logging
from collections.abc import Awaitable, Callable
from typing import Any

from octop.infra.access.events import AccessInvalidation
from octop.infra.access.events import subscribe as subscribe_access_events

logger = logging.getLogger(__name__)

SendFn = Callable[[dict[str, Any]], Awaitable[None]]
AccessChecker = Callable[[str, int, dict[str, Any]], Any]


def stamp_thread_id(frame: dict[str, Any], thread_id: str) -> dict[str, Any]:
    """Return *frame* with ``thread_id`` set so clients can drop cross-talk."""
    tid = thread_id.strip()
    if not tid or frame.get("thread_id") == tid:
        return frame
    stamped = dict(frame)
    stamped["thread_id"] = tid
    return stamped


class WebSocketHub:
    """Maps connection ids to async send callbacks for Dashboard sockets.

    Tracks per-thread subscriptions (chat), per-user/agent bindings, and
    invalidates subscriptions when access changes. Each connection is bound to
    at most one thread at a time.
    """

    def __init__(self, *, access_checker: AccessChecker | None = None) -> None:
        self._connections: dict[str, SendFn] = {}
        self._thread_subscribers: dict[str, set[str]] = {}
        self._conn_thread: dict[str, str] = {}
        self._user_conns: dict[int, set[str]] = {}
        self._conn_user: dict[str, int] = {}
        self._conn_agent: dict[str, str] = {}
        self._active_turns: set[str] = set()
        self._access_checker = access_checker
        self._unsubscribe_events = subscribe_access_events(self._on_access_event)

    def set_access_checker(self, checker: AccessChecker | None) -> None:
        self._access_checker = checker

    def register(
        self,
        connection_id: str,
        send_fn: SendFn,
        *,
        user_id: int | None = None,
        agent_id: str | None = None,
    ) -> None:
        self._unbind_user(connection_id)
        self._connections[connection_id] = send_fn
        if agent_id is not None:
            self._conn_agent[connection_id] = str(agent_id)
        else:
            self._conn_agent.pop(connection_id, None)
        if user_id is None:
            return
        self._conn_user[connection_id] = user_id
        self._user_conns.setdefault(user_id, set()).add(connection_id)

    def unregister(self, connection_id: str) -> None:
        self.unsubscribe_connection(connection_id)
        self._unbind_user(connection_id)
        self._conn_agent.pop(connection_id, None)
        self._connections.pop(connection_id, None)

    def _unbind_user(self, connection_id: str) -> None:
        user_id = self._conn_user.pop(connection_id, None)
        if user_id is None:
            return
        conns = self._user_conns.get(user_id)
        if conns is None:
            return
        conns.discard(connection_id)
        if not conns:
            self._user_conns.pop(user_id, None)

    def subscribe(self, thread_id: str, connection_id: str) -> None:
        """Add *connection_id* as a subscriber for *thread_id*."""
        tid = thread_id.strip()
        if not tid or connection_id not in self._connections:
            return
        prev = self._conn_thread.get(connection_id)
        if prev == tid:
            return
        if prev is not None:
            self._drop_subscriber(prev, connection_id)
        self._thread_subscribers.setdefault(tid, set()).add(connection_id)
        self._conn_thread[connection_id] = tid

    def unsubscribe_connection(self, connection_id: str) -> None:
        tid = self._conn_thread.pop(connection_id, None)
        if tid is not None:
            self._drop_subscriber(tid, connection_id)

    def _drop_subscriber(self, thread_id: str, connection_id: str) -> None:
        conns = self._thread_subscribers.get(thread_id)
        if conns is None:
            return
        conns.discard(connection_id)
        if not conns:
            self._thread_subscribers.pop(thread_id, None)

    def mark_turn_active(self, thread_id: str) -> None:
        tid = thread_id.strip()
        if tid:
            self._active_turns.add(tid)

    def mark_turn_idle(self, thread_id: str) -> None:
        self._active_turns.discard(thread_id.strip())

    def is_turn_active(self, thread_id: str) -> bool:
        return thread_id.strip() in self._active_turns

    def has_subscribers(self, thread_id: str) -> bool:
        tid = thread_id.strip()
        return bool(tid and self._thread_subscribers.get(tid))

    # -- revocations --------------------------------------------------------
    def _control_frame(self, thread_id: str, reason: str = "access_revoked") -> dict[str, Any]:
        return {"type": "access_revoked", "thread_id": thread_id, "reason": reason}

    def _schedule_send(self, connection_id: str, frame: dict[str, Any]) -> None:
        send = self._connections.get(connection_id)
        if send is None:
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        task = loop.create_task(self.push(connection_id, frame))
        task.add_done_callback(lambda _t: None)

    def _revoke_connections(self, thread_id: str, connection_ids: list[str]) -> None:
        tid = thread_id.strip()
        for conn_id in connection_ids:
            self._drop_subscriber(tid, conn_id)
            if self._conn_thread.get(conn_id) == tid:
                self._conn_thread.pop(conn_id, None)
            self._schedule_send(conn_id, self._control_frame(tid))

    def revoke_thread(self, thread_id: str) -> None:
        tid = thread_id.strip()
        if not tid:
            return
        conns = list(self._thread_subscribers.get(tid, ()))
        self._thread_subscribers.pop(tid, None)
        for conn_id in conns:
            if self._conn_thread.get(conn_id) == tid:
                self._conn_thread.pop(conn_id, None)
        for conn_id in conns:
            self._schedule_send(conn_id, self._control_frame(tid))

    def revoke_agent(self, agent_id: str) -> None:
        aid = str(agent_id or "")
        if not aid:
            return
        thread_ids: set[str] = set()
        for conn_id, bound_agent in list(self._conn_agent.items()):
            if bound_agent != aid:
                continue
            tid = self._conn_thread.get(conn_id)
            if tid:
                thread_ids.add(tid)
        for tid in thread_ids:
            self.revoke_thread(tid)

    def revoke_user(self, user_id: int) -> None:
        conns = list(self._user_conns.get(user_id, ()))
        threads: set[str] = set()
        for conn_id in conns:
            tid = self._conn_thread.get(conn_id)
            if tid:
                threads.add(tid)
        for tid in threads:
            self.revoke_thread(tid)

    def revoke_all(self) -> None:
        for tid in list(self._thread_subscribers):
            self.revoke_thread(tid)

    def _on_access_event(self, event: AccessInvalidation) -> None:
        if event.kind == "thread" and event.thread_id:
            self.revoke_thread(event.thread_id)
        elif event.kind in {"agent", "project"} and event.agent_id:
            self.revoke_agent(event.agent_id)
        elif event.kind == "user" and event.user_id is not None:
            self.revoke_user(event.user_id)
        elif event.kind == "thread_share":
            return
        elif event.kind in {"user_group", "resource_grant", "role"}:
            self.revoke_all()
        else:
            self.revoke_all()

    # -- delivery -----------------------------------------------------------
    async def _connection_allowed(
        self, thread_id: str, connection_id: str, frame: dict[str, Any]
    ) -> bool:
        user_id = self._conn_user.get(connection_id)
        if user_id is None:
            return True
        scope = str(frame.get("resource_scope") or "").strip().lower()
        if scope in {"personal", "mixed"}:
            actor = frame.get("actor_user_id")
            if (
                isinstance(actor, int)
                and not isinstance(actor, bool)
                and actor > 0
                and actor != user_id
            ):
                return False
        checker = self._access_checker
        if checker is None:
            return True
        try:
            verdict = checker(thread_id, user_id, frame)
            if inspect.isawaitable(verdict):
                verdict = await verdict
            return bool(verdict)
        except Exception:
            logger.debug("ws access check failed thread=%s", thread_id, exc_info=True)
            return False

    async def push(self, connection_id: str, frame: dict[str, Any]) -> None:
        send_fn = self._connections.get(connection_id)
        if send_fn is None:
            logger.debug("ws hub: connection %s not found", connection_id)
            return
        try:
            await send_fn(frame)
        except Exception:
            logger.exception("ws hub: push failed for %s", connection_id)

    async def push_to_thread(self, thread_id: str, frame: dict[str, Any]) -> None:
        tid = thread_id.strip()
        conns = self._thread_subscribers.get(tid)
        if not conns:
            logger.debug("ws hub: no subscriber for thread %s", thread_id)
            return
        outbound = stamp_thread_id(frame, tid)
        targets = list(conns)
        allowed: list[str] = []
        verdicts: dict[int, bool] = {}
        for conn_id in targets:
            uid = self._conn_user.get(conn_id)
            if uid is None:
                allowed.append(conn_id)
                continue
            if uid not in verdicts:
                verdicts[uid] = await self._connection_allowed(tid, conn_id, outbound)
            if verdicts[uid]:
                allowed.append(conn_id)
            else:
                self._revoke_connections(tid, [conn_id])
        if not allowed:
            return
        if len(allowed) == 1:
            await self.push(allowed[0], outbound)
            return
        await asyncio.gather(*(self.push(conn_id, outbound) for conn_id in allowed))

    async def push_to_user(self, user_id: int, frame: dict[str, Any]) -> None:
        conns = self._user_conns.get(user_id)
        if not conns:
            logger.debug("ws hub: no subscriber for user %s", user_id)
            return
        targets = list(conns)
        if len(targets) == 1:
            await self.push(targets[0], frame)
            return
        await asyncio.gather(*(self.push(conn_id, frame) for conn_id in targets))

    async def push_json(self, connection_id: str, payload: str) -> None:
        try:
            frame = json.loads(payload)
        except (TypeError, ValueError):
            logger.warning("ws hub: invalid json for %s", connection_id)
            return
        if isinstance(frame, dict):
            await self.push(connection_id, frame)

    def close(self) -> None:
        self._unsubscribe_events()

    @property
    def connection_count(self) -> int:
        return len(self._connections)


__all__ = ["AccessChecker", "SendFn", "WebSocketHub", "stamp_thread_id"]
