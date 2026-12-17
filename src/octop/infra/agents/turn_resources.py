"""Knowledge bases and connectors for one expert turn.

Chat, cron, and team dispatch all resolve a turn through here so the
selection rules stay in one place.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Literal

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ResolvedTurnMcp:
    """Viewer names were requested; harness names are what the model sees."""

    requested: list[str]
    harness: list[str]
    shown: list[str]
    failed: list[str]


def attach_turn_knowledge(
    request: dict[str, Any],
    *,
    knowledge_repo: Any,
    user_id: int,
    is_admin: bool,
    explicit_ids: list[str] | None,
    extra_ids: list[str] | None,
    locale: str,
) -> list[str]:
    """Stamp this turn's visible knowledge bases onto ``request``."""
    from octop.infra.knowledge.default_open import stamp_turn_knowledge_config

    bases = knowledge_repo.list_all() if is_admin else knowledge_repo.list_visible(user_id)
    if not isinstance(bases, list):
        return []
    return stamp_turn_knowledge_config(
        request,
        visible_bases=bases,
        explicit_ids=explicit_ids,
        owner_user_id=user_id,
        extra_ids=extra_ids,
        is_admin=is_admin,
        locale=locale,
    )


async def resolve_turn_mcp(
    agent_manager: Any,
    *,
    agent_id: str,
    user_id: int,
    explicit: list[str] | None,
    apply_defaults: bool | None = None,
) -> ResolvedTurnMcp | None:
    """Merge expert picks with default-open connectors and load their tools.

    ``failed`` lists servers that did not load. Callers that abort on any
    failure ignore ``harness`` when it is non-empty. Team dispatch keeps the
    names that loaded.
    """
    from octop.infra.agents.teams.service import is_team_agent

    row = agent_manager.get_row(agent_id)
    if is_team_agent(row):
        return None
    owner_raw = getattr(row, "user_id", None) if row is not None else None
    owner_id = owner_raw if isinstance(owner_raw, int) else None
    extra_defaults = agent_manager.default_mcp_servers(agent_id)
    merged = agent_manager.merge_turn_mcp_servers(
        user_id,
        explicit,
        apply_defaults=apply_defaults,
        extra_defaults=extra_defaults,
        agent_owner_id=owner_id,
    )
    if not isinstance(merged, list) or not merged:
        return None
    requested = [str(name) for name in merged if str(name).strip()]
    if not requested:
        return None
    harness = list(requested)
    shown = list(requested)
    if owner_id is not None and owner_id != user_id:
        harness = list(agent_manager.align_mcp_names_to_harness(owner_id, user_id, requested))
        shown = list(agent_manager.mcp_names_for_chips(owner_id, user_id, requested, harness))
    from octop.infra.agents.managed import is_managed_agent

    # Managed experts receive these servers on the ACP session. Loading the
    # same tools into the in-process graph is not how that turn runs.
    if is_managed_agent(row):
        return ResolvedTurnMcp(
            requested=requested,
            harness=harness,
            shown=shown,
            failed=[],
        )
    failed = await agent_manager.prepare_chat_mcp(
        agent_id,
        requested,
        connector_user_id=user_id,
    )
    missing = [str(name) for name in failed] if isinstance(failed, list) else list(requested)
    return ResolvedTurnMcp(
        requested=requested,
        harness=harness,
        shown=shown,
        failed=missing,
    )


def harness_names_for_ready(
    agent_manager: Any,
    resolved: ResolvedTurnMcp,
    *,
    owner_id: int | None,
    user_id: int,
) -> list[str]:
    """Harness names for the servers that actually loaded."""
    failed = set(resolved.failed)
    ready = [name for name in resolved.requested if name not in failed]
    if not ready:
        return []
    if len(ready) == len(resolved.requested):
        return list(resolved.harness)
    if owner_id is not None and owner_id != user_id:
        aligned = agent_manager.align_mcp_names_to_harness(owner_id, user_id, ready)
        if isinstance(aligned, list):
            return [str(name) for name in aligned if str(name).strip()]
    return ready


ResourceLayer = Literal["project_default", "personal"]
ResourceKind = Literal["knowledge_base", "connector", "skill", "artifact", "attachment"]
TurnLayer = Literal["none", "project_default", "personal", "mixed"]


@dataclass(frozen=True)
class ResourceSource:
    kind: ResourceKind
    resource_id: str
    layer: ResourceLayer = "personal"


@dataclass(frozen=True)
class TurnResourcePlan:
    layer: TurnLayer
    sources: tuple[ResourceSource, ...] = ()

    @classmethod
    def from_sources(
        cls, sources: list[ResourceSource] | tuple[ResourceSource, ...]
    ) -> TurnResourcePlan:
        items = tuple(sources)
        layers = {item.layer for item in items}
        if not items:
            layer: TurnLayer = "none"
        elif layers == {"project_default"}:
            layer = "project_default"
        elif layers == {"personal"}:
            layer = "personal"
        else:
            layer = "mixed"
        return cls(layer=layer, sources=items)

    def as_sources_map(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for item in self.sources:
            bucket = out.setdefault(item.kind, {"ids": [], "layers": {}})
            if item.resource_id not in bucket["ids"]:
                bucket["ids"].append(item.resource_id)
            bucket["layers"][item.resource_id] = item.layer
        return out


class TurnResourceLedger:
    """Persist per-turn resource source layers for later view filtering."""

    def __init__(self, repo: Any | None = None, *, db: Any | None = None) -> None:
        if repo is None and db is not None:
            from octop.infra.db.repos.turn_resources import TurnResourceRepo  # noqa: PLC0415

            repo = TurnResourceRepo(db)
        self._repo = repo

    def record_start(
        self,
        *,
        thread_id: str,
        turn_id: str,
        actor_user_id: int,
        plan: TurnResourcePlan | None = None,
        layer: str | None = None,
        sources: dict[str, Any] | None = None,
    ) -> None:
        if self._repo is None:
            return
        chosen_layer = layer or (plan.layer if plan is not None else "none")
        payload = (
            sources if sources is not None else (plan.as_sources_map() if plan is not None else {})
        )
        writer = getattr(self._repo, "record_start", None)
        if callable(writer):
            writer(
                thread_id=thread_id,
                turn_id=turn_id,
                actor_user_id=int(actor_user_id or 0),
                layer=chosen_layer,
                sources=payload,
            )

    def add_source(
        self,
        *,
        thread_id: str,
        turn_id: str,
        source: ResourceSource | dict[str, Any],
        actor_user_id: int = 0,
    ) -> None:
        if self._repo is None:
            return
        adder = getattr(self._repo, "add_source", None)
        if callable(adder):
            adder(
                thread_id=thread_id,
                turn_id=turn_id,
                actor_user_id=int(actor_user_id or 0),
                source=source,
            )

    def get_plan(self, thread_id: str, turn_id: str) -> TurnResourcePlan | None:
        if self._repo is None:
            return None
        getter = getattr(self._repo, "get", None)
        row = getter(thread_id, turn_id) if callable(getter) else None
        if row is None:
            return None
        return TurnResourcePlan(
            layer=str(getattr(row, "layer", "legacy") or "legacy"),  # type: ignore[arg-type]
            sources=(),
        )

    def get_scopes(self, thread_id: str) -> dict[str, str]:
        if self._repo is None:
            return {}
        getter = getattr(self._repo, "get_scopes", None)
        if callable(getter):
            try:
                result = getter(thread_id)
            except Exception:
                return {}
            if isinstance(result, dict):
                return {str(k): str(v) for k, v in result.items()}
        return {}
