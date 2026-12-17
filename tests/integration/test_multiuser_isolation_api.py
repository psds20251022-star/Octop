"""End-to-end multi-user session isolation and share scope checks."""

from __future__ import annotations

from typing import Any

from tests.support.auth import create_user, resolve_user_id


async def _project_env(
    env_with_provider: Any,
) -> tuple[Any, Any, dict[str, str], dict[str, str], dict[str, str], str]:
    client, srv, admin_auth = env_with_provider
    alice = await create_user(client, admin_auth, username="iso_alice")
    bob = await create_user(client, admin_auth, username="iso_bob")
    charlie = await create_user(client, admin_auth, username="iso_charlie")
    group = await client.post("/api/user-groups", headers=admin_auth, json={"name": "iso-team"})
    assert group.status_code == 201, group.text
    group_id = group.json()["user_group_id"]
    bob_id = await resolve_user_id(client, admin_auth, "iso_bob")
    members = await client.put(
        f"/api/user-groups/{group_id}/members",
        headers=admin_auth,
        json={"user_ids": [bob_id]},
    )
    assert members.status_code == 200, members.text
    created = await client.post(
        "/api/agents",
        headers=alice,
        json={
            "name": "iso-project",
            "kind": "project",
            "is_shared": True,
            "visibility": "groups",
            "group_ids": [group_id],
            "config": {},
        },
    )
    assert created.status_code == 201, created.text
    agent_id = created.json()["agent_id"]
    assert created.json()["kind"] == "project"
    return client, srv, alice, bob, charlie, agent_id


async def test_project_thread_read_only_and_share_scope(env_with_provider: Any) -> None:
    client, srv, alice, bob, charlie, agent_id = await _project_env(env_with_provider)

    created = await client.post(f"/api/agents/{agent_id}/threads", headers=alice)
    assert created.status_code == 201, created.text
    thread_id = created.json()["thread_id"]

    # Project member sees the thread with read-only capability bits.
    listed = await client.get(f"/api/agents/{agent_id}/threads", headers=bob)
    assert listed.status_code == 200, listed.text
    rows = listed.json()
    assert any(row["thread_id"] == thread_id for row in rows)
    row = next(row for row in rows if row["thread_id"] == thread_id)
    assert row["audience"] == "project"
    assert row["can_manage"] is False and row["can_share"] is False

    history = await client.get(f"/api/agents/{agent_id}/threads/{thread_id}/history", headers=bob)
    assert history.status_code == 200, history.text

    # Member cannot rename, delete, or mint a share link.
    assert (
        await client.patch(
            f"/api/agents/{agent_id}/threads/{thread_id}",
            headers=bob,
            json={"title": "hijack"},
        )
    ).status_code == 403
    assert (
        await client.post(f"/api/agents/{agent_id}/threads/{thread_id}/share", headers=bob)
    ).status_code == 403
    assert (
        await client.delete(f"/api/agents/{agent_id}/threads/{thread_id}", headers=bob)
    ).status_code == 403

    # Non-member cannot list or open it.
    listed_c = await client.get(f"/api/agents/{agent_id}/threads", headers=charlie)
    assert listed_c.status_code == 403
    assert (
        await client.get(f"/api/agents/{agent_id}/threads/{thread_id}/history", headers=charlie)
    ).status_code in (403, 404)

    # Project share link requires login and current project access.
    share_resp = await client.post(
        f"/api/agents/{agent_id}/threads/{thread_id}/share", headers=alice
    )
    assert share_resp.status_code == 200, share_resp.text
    share = share_resp.json()
    assert share["scope"] == "project"
    assert share["requires_login"] is True
    token = share["share_id"]

    anonymous = await client.get(f"/api/shares/{token}")
    assert anonymous.status_code == 401
    member = await client.get(f"/api/shares/{token}", headers=bob)
    assert member.status_code == 200, member.text
    assert member.json()["scope"] == "project"
    outsider = await client.get(f"/api/shares/{token}", headers=charlie)
    assert outsider.status_code in (403, 404)

    # Visibility change takes effect on the next request and invalidates the link.
    patched = await client.patch(
        f"/api/agents/{agent_id}",
        headers=alice,
        json={"is_shared": False},
    )
    assert patched.status_code == 200, patched.text
    assert (await client.get(f"/api/agents/{agent_id}/threads", headers=bob)).status_code == 403
    revoked = await client.get(f"/api/shares/{token}", headers=bob)
    assert revoked.status_code in (403, 404)


async def test_project_thread_hides_personal_layered_turn(env_with_provider: Any) -> None:
    client, srv, alice, bob, _charlie, agent_id = await _project_env(env_with_provider)
    created = await client.post(f"/api/agents/{agent_id}/threads", headers=alice)
    thread_id = created.json()["thread_id"]

    from octop.infra.db.repos.thread_messages import ThreadMessageInput

    repos = srv.services.repos
    repos.turn_resource_repo.record_start(
        thread_id=thread_id,
        turn_id="turn-personal",
        actor_user_id=1,
        layer="personal",
        sources={"knowledge_base": {"ids": ["kb_personal_secret"]}},
    )
    repos.turn_resource_repo.record_start(
        thread_id=thread_id,
        turn_id="turn-project",
        actor_user_id=1,
        layer="project_default",
        sources={"knowledge_base": {"ids": ["kb_project_ok"]}},
    )
    repos.thread_message_repo.mark_projection(thread_id, "ready")
    repos.thread_message_repo.append_if_ready(
        thread_id,
        [
            ThreadMessageInput(
                message_id="m1",
                role="human",
                message_json='{"type":"human","data":{"content":"secret personal question","additional_kwargs":{"octop_composer_context":{"knowledgeBaseIds":["kb_personal_secret"]}}}}',
                created_at=1,
                turn_id="turn-personal",
                resource_scope="personal",
            ),
            ThreadMessageInput(
                message_id="m2",
                role="ai",
                message_json='{"type":"ai","data":{"content":"secret personal answer kb_personal_secret","additional_kwargs":{}}}',
                created_at=2,
                turn_id="turn-personal",
                resource_scope="personal",
            ),
            ThreadMessageInput(
                message_id="m3",
                role="human",
                message_json='{"type":"human","data":{"content":"project question","additional_kwargs":{}}}',
                created_at=3,
                turn_id="turn-project",
                resource_scope="project_default",
            ),
            ThreadMessageInput(
                message_id="m4",
                role="ai",
                message_json='{"type":"ai","data":{"content":"project answer","additional_kwargs":{}}}',
                created_at=4,
                turn_id="turn-project",
                resource_scope="project_default",
            ),
        ],
    )

    member = await client.get(f"/api/agents/{agent_id}/threads/{thread_id}/history", headers=bob)
    assert member.status_code == 200, member.text
    blob = str(member.json())
    assert "kb_personal_secret" not in blob
    assert "secret personal" not in blob
    assert "project question" in blob
    assert "project answer" in blob
    assert any(item.get("kind") == "redacted_turn" for item in member.json()["messages"])

    author = await client.get(f"/api/agents/{agent_id}/threads/{thread_id}/history", headers=alice)
    assert author.status_code == 200, author.text
    assert "kb_personal_secret" in str(author.json())
