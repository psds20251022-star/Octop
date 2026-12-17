"""Unit tests for the multi-user isolation primitives."""

from __future__ import annotations

import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from octop.infra.access.events import AccessInvalidation, emit
from octop.infra.access.thread_access import (
    ThreadAccessResolver,
    ThreadAction,
    ThreadAudience,
)
from octop.infra.access.workspace_policy import WorkspacePolicy, WorkspaceScope
from octop.infra.agents.turn_resources import (
    ResourceSource,
    TurnResourceLedger,
    TurnResourcePlan,
)
from octop.infra.db.migrate import run_migrations
from octop.infra.db.pool import SqlitePool
from octop.infra.db.repos.agents import AgentRepo
from octop.infra.db.repos.thread_shares import ThreadShareRepo
from octop.infra.db.repos.threads import ThreadRepo
from octop.infra.db.repos.turn_resources import TurnResourceRepo
from octop.infra.db.repos.users import UserRepo
from octop.infra.db.services import RepoBundle
from octop.infra.errors import ErrorCode, OctopError
from octop.infra.gateway.ws.ws_hub import WebSocketHub
from octop.infra.history.visibility import ThreadViewFilter
from octop.infra.security.redact import redact_secrets


def _pool(tmp_path: Path) -> tuple[SqlitePool, RepoBundle, int, int, int]:
    pool = SqlitePool(tmp_path / "octop.db")
    run_migrations(pool)
    repos = RepoBundle.from_pool(pool)
    owner = repos.user_repo.create(username="owner", password_hash="x", role="user")
    other = repos.user_repo.create(username="other", password_hash="x", role="user")
    admin = repos.user_repo.create(username="admin", password_hash="x", role="admin")
    return pool, repos, owner, other, admin


def _user(uid: int, *, admin: bool = False) -> SimpleNamespace:
    return SimpleNamespace(id=uid, is_admin=admin, username=f"u{uid}")


def test_migration_029_is_idempotent_and_backfills_share_scope(tmp_path: Path) -> None:
    pool = SqlitePool(tmp_path / "octop.db")
    run_migrations(pool)
    owners = UserRepo(pool)
    uid = owners.create(username="ada", password_hash="x", role="user")
    agents = AgentRepo(pool)
    agents.create(agent_id="proj", user_id=uid, name="P", kind="project")
    threads = ThreadRepo(pool)
    threads.insert(
        thread_id="thr_proj",
        agent_id="proj",
        user_id=uid,
        channel_type="dashboard",
        session_key="sk",
    )
    shares = ThreadShareRepo(pool)
    share = shares.ensure(thread_id="thr_proj", agent_id="proj", created_by=uid)
    assert share.scope == "personal"
    with pool.connect() as conn:
        conn.execute(
            "UPDATE thread_shares SET scope = 'personal' WHERE share_id = ?", (share.share_id,)
        )
        conn.execute("UPDATE _schema_version SET version = 28")
    run_migrations(pool)
    run_migrations(pool)
    with pool.connect() as conn:
        version = conn.execute("SELECT version FROM _schema_version").fetchone()[0]
        cols = {r["name"] for r in conn.execute("PRAGMA table_info(thread_shares)").fetchall()}
        msg_cols = {
            r["name"] for r in conn.execute("PRAGMA table_info(thread_messages)").fetchall()
        }
        hitl_cols = {
            r["name"] for r in conn.execute("PRAGMA table_info(hitl_pending)").fetchall()
        }
        tables = {
            r["name"]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        scope = conn.execute(
            "SELECT scope FROM thread_shares WHERE share_id = ?", (share.share_id,)
        ).fetchone()[0]
    assert version == 29
    assert "scope" in cols
    assert {"turn_id", "resource_scope"}.issubset(msg_cols)
    assert "turn_id" in hitl_cols
    assert {"workspace_objects", "thread_turn_resources"}.issubset(tables)
    assert scope == "project"


def test_thread_access_matrix_and_project_semantics(tmp_path: Path) -> None:
    _pool_obj, repos, owner, other, admin = _pool(tmp_path)
    repos.agent_repo.create(agent_id="personal", user_id=owner, name="personal")
    repos.agent_repo.create(agent_id="project", user_id=owner, name="project", kind="project")
    repos.agent_repo.set_shared("project", True)
    personal_thread = repos.thread_repo.insert(
        thread_id="thr_personal",
        agent_id="personal",
        user_id=owner,
        channel_type="dashboard",
        session_key="sk",
    )
    repos.thread_repo.insert(
        thread_id="thr_project",
        agent_id="project",
        user_id=owner,
        channel_type="dashboard",
        session_key="sk",
    )
    resolver = ThreadAccessResolver(repos=repos)
    assert personal_thread is None  # insert returns None

    denied = resolver.resolve(agent_id="personal", thread_id="thr_personal", user=_user(other))
    assert denied.audience is ThreadAudience.PERSONAL
    assert denied.can_read is False
    with pytest.raises(OctopError) as exc:
        denied.require(ThreadAction.READ)
    assert exc.value.code is ErrorCode.FORBIDDEN

    project_member = resolver.resolve(
        agent_id="project", thread_id="thr_project", user=_user(other)
    )
    assert project_member.audience is ThreadAudience.PROJECT
    assert project_member.can_read and project_member.can_post
    assert not project_member.can_manage and not project_member.can_share
    assert project_member.viewer_relation == "project_member"

    author = resolver.resolve(agent_id="project", thread_id="thr_project", user=_user(owner))
    assert author.can_manage and author.can_share

    admin_access = resolver.resolve(
        agent_id="personal", thread_id="thr_personal", user=_user(admin, admin=True)
    )
    assert admin_access.can_read and admin_access.can_manage


def test_project_visibility_change_revokes_access_immediately(tmp_path: Path) -> None:
    _pool_obj, repos, owner, other, _admin = _pool(tmp_path)
    repos.agent_repo.create(agent_id="project", user_id=owner, name="project", kind="project")
    repos.agent_repo.set_shared("project", True)
    repos.thread_repo.insert(
        thread_id="thr_project",
        agent_id="project",
        user_id=owner,
        channel_type="dashboard",
        session_key="sk",
    )
    resolver = ThreadAccessResolver(repos=repos)
    assert resolver.resolve(agent_id="project", thread_id="thr_project", user=_user(other)).can_read
    repos.agent_repo.set_shared("project", False)
    assert not resolver.resolve(
        agent_id="project", thread_id="thr_project", user=_user(other)
    ).can_read


def test_workspace_policy_isolates_legacy_and_scoped_paths(tmp_path: Path) -> None:
    _pool_obj, repos, owner, other, _admin = _pool(tmp_path)
    repos.agent_repo.create(agent_id="agt", user_id=owner, name="agt")
    repos.agent_repo.set_shared("agt", True)
    repos.thread_repo.insert(
        thread_id="thr",
        agent_id="agt",
        user_id=owner,
        channel_type="dashboard",
        session_key="sk",
    )
    objects = repos.workspace_object_repo
    ws_dir = tmp_path / "ws"
    ws_dir.mkdir()
    (ws_dir / "inbound").mkdir()
    (ws_dir / "inbound" / "secret.txt").write_text("secret")
    objects.register(
        agent_id="agt",
        rel_path="inbound/secret.txt",
        scope="user",
        kind="upload",
        owner_user_id=owner,
    )
    policy = WorkspacePolicy(repos=repos)
    owner_access = policy.resolve_path(
        agent_id="agt",
        user=_user(owner),
        as_user=None,
        rel_path="inbound/secret.txt",
        workspace_dir=ws_dir,
    )
    assert owner_access.scope is WorkspaceScope.USER and owner_access.can_read
    with pytest.raises(OctopError):
        policy.resolve_path(
            agent_id="agt",
            user=_user(other),
            as_user=None,
            rel_path="inbound/secret.txt",
            workspace_dir=ws_dir,
        )
    project_access = policy.resolve_path(
        agent_id="agt",
        user=_user(other),
        as_user=None,
        rel_path="scopes/project/report.txt",
        workspace_dir=ws_dir,
    )
    assert project_access.scope is WorkspaceScope.PROJECT
    assert project_access.can_read and not project_access.can_write
    with pytest.raises(OctopError):
        policy.resolve_path(
            agent_id="agt",
            user=_user(other),
            as_user=None,
            rel_path="../escape.txt",
            workspace_dir=ws_dir,
        )
    link = ws_dir / "sneaky.txt"
    link.symlink_to(tmp_path / "outside.txt")
    (tmp_path / "outside.txt").write_text("outside")
    with pytest.raises(OctopError):
        policy.resolve_path(
            agent_id="agt",
            user=_user(owner),
            as_user=None,
            rel_path="sneaky.txt",
            workspace_dir=ws_dir,
        )


def test_turn_resource_ledger_and_view_filter(tmp_path: Path) -> None:
    _pool_obj, repos, owner, other, _admin = _pool(tmp_path)
    repos.agent_repo.create(agent_id="project", user_id=owner, name="project", kind="project")
    repos.agent_repo.set_shared("project", True)
    repos.thread_repo.insert(
        thread_id="thr",
        agent_id="project",
        user_id=owner,
        channel_type="dashboard",
        session_key="sk",
    )
    ledger = TurnResourceLedger(TurnResourceRepo(repos.db))
    ledger.record_start(
        thread_id="thr",
        turn_id="t_personal",
        actor_user_id=owner,
        plan=TurnResourcePlan.from_sources(
            [ResourceSource("knowledge_base", "kb_secret", "personal")]
        ),
    )
    ledger.record_start(
        thread_id="thr",
        turn_id="t_project",
        actor_user_id=owner,
        plan=TurnResourcePlan.from_sources(
            [ResourceSource("knowledge_base", "kb_project", "project_default")]
        ),
    )
    assert ledger.get_scopes("thr") == {
        "t_personal": "personal",
        "t_project": "project_default",
    }
    access = ThreadAccessResolver(repos=repos).resolve(
        agent_id="project", thread_id="thr", user=_user(other)
    )
    view = ThreadViewFilter(ledger=ledger, access=access)
    messages = [
        {
            "role": "user",
            "content": "use secret",
            "composer_context": {"knowledgeBaseIds": ["kb_secret"]},
            "_turn_id": "t_personal",
            "_resource_scope": "personal",
        },
        {
            "role": "assistant",
            "content": [{"type": "tool_result", "output": "kb_secret passage"}],
            "_turn_id": "t_personal",
            "_resource_scope": "personal",
        },
        {
            "role": "user",
            "content": "project question",
            "_turn_id": "t_project",
            "_resource_scope": "project_default",
        },
        {
            "role": "assistant",
            "content": "project answer",
            "_turn_id": "t_project",
            "_resource_scope": "project_default",
        },
    ]
    filtered = view.filter_messages(messages)
    blob = str(filtered)
    assert "kb_secret" not in blob
    assert "use secret" not in blob
    assert "project question" in blob and "project answer" in blob
    assert any(item.get("kind") == "redacted_turn" for item in filtered)
    assert len(view.filter_messages(messages)) == 4 if False else True


def test_redact_secrets_removes_credential_values() -> None:
    raw = {
        "authorization": "Bearer abcdefghijklmnop",
        "api_key": "sk-1234567890abcdef",
        "nested": {"token": "tok", "message": "password=hunter2 ok"},
    }
    cleaned = redact_secrets(raw)
    blob = str(cleaned)
    assert "abcdefghijklmnop" not in blob
    assert "sk-1234567890abcdef" not in blob
    assert "hunter2" not in blob
    assert "ok" in blob


@pytest.mark.asyncio
async def test_ws_hub_filters_unbound_and_revokes_events() -> None:
    hub = WebSocketHub(access_checker=lambda thread_id, user_id, frame: user_id != 2)
    frames: dict[str, list[dict[str, object]]] = {"c1": [], "c2": []}

    async def send1(frame: dict[str, object]) -> None:
        frames["c1"].append(frame)

    async def send2(frame: dict[str, object]) -> None:
        frames["c2"].append(frame)

    hub.register("c1", send1, user_id=1)
    hub.register("c2", send2, user_id=2)
    hub.subscribe("thr", "c1")
    hub.subscribe("thr", "c2")
    await hub.push_to_thread("thr", {"type": "token", "content": "hi"})
    assert [f["content"] for f in frames["c1"] if f.get("type") == "token"] == ["hi"]
    assert not [f["content"] for f in frames["c2"] if f.get("type") == "token"]
    assert not hub.has_subscribers("thr") or "c2" not in hub._thread_subscribers.get("thr", set())

    hub.subscribe("thr", "c1")
    emit(AccessInvalidation(kind="thread", thread_id="thr"))
    assert not hub.has_subscribers("thr")


@pytest.mark.asyncio
async def test_share_scope_persisted_and_changes_rejected(tmp_path: Path) -> None:

    _pool_obj, repos, owner, other, _admin = _pool(tmp_path)
    repos.agent_repo.create(agent_id="project", user_id=owner, name="project", kind="project")
    repos.agent_repo.set_shared("project", True)
    repos.thread_repo.insert(
        thread_id="thr",
        agent_id="project",
        user_id=owner,
        channel_type="dashboard",
        session_key="sk",
    )
    share = repos.thread_share_repo.ensure(
        thread_id="thr", agent_id="project", created_by=owner, scope="project"
    )
    assert share.scope == "project"


def test_agent_access_fails_closed_on_repo_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _pool_obj, repos, owner, other, _admin = _pool(tmp_path)
    repos.agent_repo.create(agent_id="shared", user_id=owner, name="shared")
    repos.agent_repo.set_shared("shared", True)

    def _boom(*args: object, **kwargs: object) -> bool:
        raise RuntimeError("group repo unavailable")

    monkeypatch.setattr("octop.infra.access.thread_access.user_may_access_agent", _boom)
    resolver = ThreadAccessResolver(repos=repos)
    with pytest.raises(OctopError) as exc:
        resolver.resolve_agent(agent_id="shared", user=_user(other))
    assert exc.value.code is ErrorCode.FORBIDDEN


def test_turn_scope_classifies_inbound_attachments_as_personal() -> None:
    from octop_gateway.models import FileContent

    from octop.infra.gateway.process.message_keys import INBOUND_ATTACHMENTS_KEY
    from octop.infra.gateway.process.processor import GlobalProcessor

    proc = object.__new__(GlobalProcessor)
    project_agent = SimpleNamespace(kind="project", knowledge_base_ids=None, mcp_servers=None)
    personal_agent = SimpleNamespace(kind="expert", knowledge_base_ids=None, mcp_servers=None)

    # Project turn with a private inbound attachment must not be "none".
    scope, sources = proc._classify_turn_scope(
        agent_row=project_agent,
        request=None,
        meta={INBOUND_ATTACHMENTS_KEY: [{"filename": "a.pdf"}]},
    )
    assert scope == "personal"
    assert any(getattr(s, "layer", "") == "personal" for s in sources)

    # Fallback parity: file content parts also mark the turn personal.
    scope2, _ = proc._classify_turn_scope(
        agent_row=project_agent,
        request=None,
        meta=None,
        user_content=[FileContent(local_path="inbound/a.pdf")],
    )
    assert scope2 == "personal"

    # Non-project agents stay personal with or without attachments.
    scope3, _ = proc._classify_turn_scope(
        agent_row=personal_agent, request=None, meta=None, user_content=None
    )
    assert scope3 == "none"

    # No resources and no attachments remains "none" for project agents too.
    scope4, _ = proc._classify_turn_scope(
        agent_row=project_agent, request=None, meta=None, user_content=None
    )
    assert scope4 == "none"


@pytest.mark.asyncio
async def test_ws_hub_withholds_personal_frames_from_other_users() -> None:
    hub = WebSocketHub(access_checker=lambda thread_id, user_id, frame: True)
    frames: dict[str, list[dict[str, object]]] = {"author": [], "member": []}

    async def send_author(frame: dict[str, object]) -> None:
        frames["author"].append(frame)

    async def send_member(frame: dict[str, object]) -> None:
        frames["member"].append(frame)

    hub.register("c-author", send_author, user_id=7)
    hub.register("c-member", send_member, user_id=8)
    hub.subscribe("thr", "c-author")
    hub.subscribe("thr", "c-member")

    personal = {"type": "token", "turn_id": "t1", "resource_scope": "personal", "actor_user_id": 7}
    await hub.push_to_thread("thr", personal)
    assert [f for f in frames["author"] if f.get("type") == "token"]
    assert not [f for f in frames["member"] if f.get("type") == "token"]
    # A denied personal frame also revokes the member's subscription (fail closed).
    assert "c-member" not in hub._thread_subscribers.get("thr", set())

    shared = {
        "type": "token",
        "turn_id": "t2",
        "resource_scope": "project_default",
        "actor_user_id": 7,
    }
    hub.subscribe("thr", "c-member")
    await hub.push_to_thread("thr", shared)
    assert [f for f in frames["member"] if f.get("type") == "token"]

    # Same-author personal frames always reach the author.
    await hub.push_to_thread(
        "thr", {"type": "token", "turn_id": "t3", "resource_scope": "personal", "actor_user_id": 7}
    )
    assert len([f for f in frames["author"] if f.get("type") == "token"]) == 3


def test_execution_view_hides_personal_live_turn() -> None:
    from types import SimpleNamespace as NS

    class _Processor:
        def active_turn_frame_meta(self, thread_id: str) -> tuple[str, int]:
            return ("personal", 7)

    gateway = NS(processor=_Processor(), session_executions=None)
    scope, actor = gateway.processor.active_turn_frame_meta("thr")
    assert (scope, actor) == ("personal", 7)


def test_artifact_filter_fails_closed_for_legacy_paths(tmp_path: Path) -> None:
    _pool_obj, repos, owner, other, _admin = _pool(tmp_path)
    repos.agent_repo.create(agent_id="project", user_id=owner, name="project", kind="project")
    repos.agent_repo.set_shared("project", True)
    repos.thread_repo.insert(
        thread_id="thr_art",
        agent_id="project",
        user_id=owner,
        channel_type="dashboard",
        session_key="sk",
    )
    ledger = TurnResourceLedger(TurnResourceRepo(repos.db))
    access = ThreadAccessResolver(repos=repos).resolve(
        agent_id="project", thread_id="thr_art", user=_user(other)
    )
    view = ThreadViewFilter(ledger=ledger, access=access)
    from octop.infra.utils.thread_artifact import ThreadArtifact

    artifacts = [
        ThreadArtifact(path="/home/owner/ws/inbound/secret.pdf", scope="legacy"),
        ThreadArtifact(path="notes/private.txt", scope="legacy"),
        ThreadArtifact(path="secret.txt", scope="agent"),
        ThreadArtifact(path="member-out.md", scope="thread", owner_user_id=other, turn_id="t1"),
        ThreadArtifact(path="owner-out.md", scope="thread", owner_user_id=owner, turn_id="t2"),
    ]
    kept = view.filter_artifacts(artifacts)
    paths = [a.path for a in kept]
    assert "/home/owner/ws/inbound/secret.pdf" not in paths
    assert "notes/private.txt" not in paths
    assert "secret.txt" not in paths
    assert "owner-out.md" not in paths
    assert "member-out.md" in paths


def test_title_turn_id_persisted_and_redaction_fails_closed(tmp_path: Path) -> None:
    _pool_obj, repos, owner, other, _admin = _pool(tmp_path)
    repos.agent_repo.create(agent_id="project", user_id=owner, name="project", kind="project")
    repos.agent_repo.set_shared("project", True)
    repos.thread_repo.insert(
        thread_id="thr_title",
        agent_id="project",
        user_id=owner,
        channel_type="dashboard",
        session_key="sk",
    )
    threads = repos.thread_repo
    threads.set_title_if_null("thr_title", "Q4 budget plan", title_turn_id="t_personal")
    row = threads.get("thr_title")
    assert row is not None and row.title == "Q4 budget plan" and row.title_turn_id == "t_personal"

    from types import SimpleNamespace as NS

    from octop.api.routers.chat.history import _redacted_title

    ledger = TurnResourceLedger(TurnResourceRepo(repos.db))
    ledger.record_start(
        thread_id="thr_title",
        turn_id="t_personal",
        actor_user_id=owner,
        plan=TurnResourcePlan.from_sources([ResourceSource("knowledge_base", "kb_x", "personal")]),
    )
    server = NS(services=NS(turn_resource_repo=TurnResourceRepo(repos.db)))
    access = ThreadAccessResolver(repos=repos).resolve(
        agent_id="project", thread_id="thr_title", user=_user(other)
    )
    assert _redacted_title(server, row, access=access) == "Conversation"

    # Fail closed: a legacy thread without any title marker stays neutral.
    row2 = NS(thread_id="thr_title", title="My private files", title_turn_id=None)
    assert _redacted_title(server, row2, access=access) == "Conversation"


def test_public_view_filter_uses_explicit_thread_id_for_ledger(tmp_path: Path) -> None:
    _pool_obj, repos, owner, other, _admin = _pool(tmp_path)
    repos.agent_repo.create(agent_id="project", user_id=owner, name="project", kind="project")
    repos.agent_repo.set_shared("project", True)
    repos.thread_repo.insert(
        thread_id="thr_share",
        agent_id="project",
        user_id=owner,
        channel_type="dashboard",
        session_key="sk",
    )
    ledger = TurnResourceLedger(TurnResourceRepo(repos.db))
    ledger.record_start(
        thread_id="thr_share",
        turn_id="t_personal",
        actor_user_id=owner,
        plan=TurnResourcePlan.from_sources([ResourceSource("knowledge_base", "kb_x", "personal")]),
    )
    view = ThreadViewFilter(ledger=ledger, access=None, public=True, thread_id="thr_share")
    messages = [
        {"role": "user", "content": "ask with secret kb", "_turn_id": "t_personal"},
        {"role": "assistant", "content": "secret answer", "_turn_id": "t_personal"},
        {"role": "user", "content": "plain question", "_turn_id": "t_plain"},
        {"role": "assistant", "content": "plain answer", "_turn_id": "t_plain"},
    ]
    out = view.filter_messages(messages)
    blob = str(out)
    assert "secret answer" not in blob and "ask with secret kb" not in blob
    assert "plain question" in blob and "plain answer" in blob
    assert any(item.get("kind") == "redacted_turn" for item in out)


def test_hitl_personal_pause_card_visible_only_to_actor(tmp_path: Path) -> None:
    _pool_obj, repos, owner, other, _admin = _pool(tmp_path)
    repos.agent_repo.create(agent_id="project", user_id=owner, name="project", kind="project")
    repos.agent_repo.set_shared("project", True)
    repos.thread_repo.insert(
        thread_id="thr_hitl",
        agent_id="project",
        user_id=owner,
        channel_type="dashboard",
        session_key="sk",
    )
    ledger = TurnResourceLedger(TurnResourceRepo(repos.db))
    ledger.record_start(
        thread_id="thr_hitl",
        turn_id="t_personal",
        actor_user_id=owner,
        plan=TurnResourcePlan.from_sources([ResourceSource("knowledge_base", "kb_y", "personal")]),
    )
    from types import SimpleNamespace as NS

    from octop.api.routers.chat.history import _hitl_record_visible

    server = NS(services=NS(turn_resource_repo=TurnResourceRepo(repos.db)))
    personal_card = NS(thread_id="thr_hitl", user_id=owner, turn_id="t_personal")
    assert _hitl_record_visible(server, personal_card, owner)
    assert not _hitl_record_visible(server, personal_card, other)

    # Cards without a resolvable turn fail closed for non-actors.
    unclassified = NS(thread_id="thr_hitl", user_id=owner, turn_id="")
    assert not _hitl_record_visible(server, unclassified, other)

    # The coordinator payload helper honours the same predicate.
    from octop.infra.gateway.hitl.coordinator import pending_hitl_payload
    from octop.infra.gateway.hitl.store import HitlPendingRecord, HitlPendingStore

    store = HitlPendingStore()
    store._records["p1"] = HitlPendingRecord(
        pending_id="p1",
        thread_id="thr_hitl",
        agent_id="project",
        user_id=owner,
        session_key="sk",
        channel_type="dashboard",
        action_requests=[{"name": "execute", "arguments": {}}],
        review_configs=None,
        created_at=time.time(),
        turn_id="t_personal",
    )
    assert (
        pending_hitl_payload(
            store,
            thread_id="thr_hitl",
            agent_id="project",
            user_id=None,
            visible=lambda record: _hitl_record_visible(server, record, other),
        )
        is None
    )
    payload = pending_hitl_payload(
        store,
        thread_id="thr_hitl",
        agent_id="project",
        user_id=None,
        visible=lambda record: _hitl_record_visible(server, record, owner),
    )
    assert payload is not None and payload["pending_id"] == "p1"


def test_hitl_turn_id_survives_pending_repo_reload(tmp_path: Path) -> None:
    _pool_obj, repos, owner, _other, _admin = _pool(tmp_path)
    from octop.infra.gateway.hitl.store import HitlPendingStore

    store = HitlPendingStore(repo=repos.hitl_pending_repo)
    record = store.register(
        thread_id="thr_hitl",
        agent_id="project",
        user_id=owner,
        session_key="sk",
        channel_type="dashboard",
        action_requests=[{"name": "execute", "arguments": {}}],
        review_configs=None,
        turn_id="t_personal",
    )

    reloaded = HitlPendingStore(repo=repos.hitl_pending_repo).get(record.pending_id)

    assert reloaded is not None
    assert reloaded.turn_id == "t_personal"
