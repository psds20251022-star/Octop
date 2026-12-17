"""Read-only conversation share links.

Owners mint an unguessable URL. Anyone with the link can read the transcript,
including thinking and tool calls. Account identifiers and in-app file links
stay off the page.
"""

from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field

from octop.api.deps import current_user, extract_raw_token, get_server, resolve_user_from_token
from octop.api.routers.chat.history import (
    _agent_is_busy,
    _attach_message_authors,
    _ledger_for,
    _redacted_title,
    _require_thread,
    _view_filter,
)
from octop.api.routers.chat.serialize import (
    _OFFLOAD_PLACEHOLDER_RE,
    _backfill_thread_projection,
    _load_projected_thread_messages,
)
from octop.infra.access.thread_access import ThreadAccessResolver, ThreadAudience
from octop.infra.errors import ErrorCode, OctopError
from octop.infra.history.visibility import ThreadViewFilter
from octop.infra.security.redact import redact_secrets
from octop.infra.utils.llm_text import strip_thinking

router = APIRouter()

_SHARE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
_PRIVATE_MARKDOWN_RE = re.compile(r"(!?)\[([^\]]*)\]\(([^)]+)\)")
PUBLIC_SHARE_MESSAGE_LIMIT = 400


class ShareLinkBody(BaseModel):
    """Optional flags when creating or replacing a share link."""

    rotate: bool = Field(
        default=False,
        description="Revoke the current link and mint a new token.",
    )


def _server_timezone(server: Any) -> str:
    owners = (
        getattr(server, "config", None),
        getattr(getattr(server, "services", None), "config", None),
    )
    for owner in owners:
        raw = getattr(owner, "default_timezone", None)
        if isinstance(raw, str) and raw.strip():
            return raw.strip()
    return "UTC"


def _redact_private_markdown(text: str) -> str:
    """Drop in-app file links. External links stay as written."""

    def replace(match: re.Match[str]) -> str:
        image = match.group(1) == "!"
        label = match.group(2).strip()
        target = match.group(3).strip()
        private = "/api/" in target or target.startswith("api/")
        if not private:
            return match.group(0)
        if image:
            return ""
        return label

    return _PRIVATE_MARKDOWN_RE.sub(replace, text).strip()


def _visible_text(raw: str, *, strip_model_thinking: bool) -> str:
    if _OFFLOAD_PLACEHOLDER_RE.match(raw):
        return ""
    text = strip_thinking(raw) if strip_model_thinking else raw
    return _redact_private_markdown(text.strip())


def _redact_value(value: Any) -> Any:
    if isinstance(value, str):
        return _redact_private_markdown(value)
    if isinstance(value, list):
        return [_redact_value(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _redact_value(item) for key, item in value.items()}
    if value is None or isinstance(value, (int, float, bool)):
        return value
    return str(value)


def _public_block(block: Any) -> dict[str, Any] | None:
    if isinstance(block, str):
        text = _visible_text(block, strip_model_thinking=True)
        return {"type": "text", "text": text} if text else None
    if not isinstance(block, dict):
        return None
    kind = str(block.get("type") or "").lower()
    if kind == "text":
        text = _visible_text(str(block.get("text") or ""), strip_model_thinking=True)
        return {"type": "text", "text": text} if text else None
    if kind == "thinking":
        text = _visible_text(str(block.get("thinking") or ""), strip_model_thinking=False)
        return {"type": "thinking", "thinking": text} if text else None
    if kind == "tool_use":
        name = block.get("name")
        row: dict[str, Any] = {
            "type": "tool_use",
            "name": name if isinstance(name, str) else "",
        }
        tool_id = block.get("id")
        if isinstance(tool_id, str) and tool_id:
            row["id"] = tool_id
        if "input" in block:
            row["input"] = _redact_value(block.get("input"))
        return row
    if kind == "tool_result":
        row = {"type": "tool_result"}
        name = block.get("name")
        if isinstance(name, str):
            row["name"] = name
        tool_id = block.get("id")
        if isinstance(tool_id, str) and tool_id:
            row["id"] = tool_id
        if "output" in block:
            row["output"] = _redact_value(block.get("output"))
        error = block.get("error_code")
        if isinstance(error, str) and error:
            row["error_code"] = error
        code = block.get("returncode")
        if isinstance(code, int) and not isinstance(code, bool):
            row["returncode"] = code
        return row
    return None


def _public_media_url(url: Any) -> str | None:
    """Keep portraits that do not require a signed-in ``/api/`` fetch."""
    if not isinstance(url, str):
        return None
    text = url.strip()
    if not text or "/api/" in text:
        return None
    return text


def _public_icon_name(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    return text[:64] if text else None


def public_conversation_messages(
    messages: list[dict[str, Any]],
    *,
    speaker_faces: dict[str, dict[str, Any]],
    default_agent_id: str,
) -> list[dict[str, Any]]:
    """Keep dialogue, thinking, and tool blocks. Drop account identifiers."""
    out: list[dict[str, Any]] = []
    for item in messages:
        role = item.get("role")
        if role not in ("user", "assistant", "tool"):
            continue
        content = item.get("content")
        blocks = content if isinstance(content, list) else [content]
        public_blocks = [
            block for block in (_public_block(raw) for raw in blocks) if block is not None
        ]
        if not public_blocks:
            continue
        row: dict[str, Any] = {"role": role, "content": public_blocks}
        timestamp = item.get("timestamp")
        if isinstance(timestamp, int) and not isinstance(timestamp, bool) and timestamp > 0:
            row["timestamp"] = timestamp
        decision = item.get("decision")
        if (
            role == "assistant"
            and isinstance(decision, dict)
            and decision.get("kind") == "decision"
        ):
            row["decision"] = decision
        if role == "user":
            author = item.get("author")
            if isinstance(author, dict):
                raw_name = author.get("display_name")
                if isinstance(raw_name, str) and raw_name.strip():
                    row["author_name"] = raw_name.strip()[:80]
                icon = _public_icon_name(author.get("avatar_icon"))
                if icon:
                    row["author_avatar_icon"] = icon
                avatar_url = _public_media_url(author.get("avatar_url"))
                if avatar_url:
                    row["author_avatar_url"] = avatar_url
        elif role == "assistant":
            raw_agent = item.get("agent_id")
            agent_key = (
                raw_agent.strip() if isinstance(raw_agent, str) and raw_agent.strip() else ""
            )
            face = speaker_faces.get(agent_key) or speaker_faces.get(default_agent_id) or {}
            speaker = face.get("name") if isinstance(face.get("name"), str) else ""
            if speaker:
                row["speaker_name"] = speaker
            icon_url = _public_media_url(face.get("icon_url"))
            if icon_url:
                row["speaker_icon_url"] = icon_url
            icon_name = _public_icon_name(face.get("icon_name"))
            if icon_name:
                row["speaker_icon_name"] = icon_name
            color = face.get("color")
            if isinstance(color, str) and color.strip():
                row["speaker_color"] = color.strip()[:32]
        out.append(row)
    return out


def _audience_for_thread(server: Any, agent_id: str, thread: Any) -> ThreadAudience:
    agent_row = None
    services = getattr(server, "services", None)
    getter = getattr(getattr(services, "agent_repo", None), "get", None)
    if callable(getter):
        try:
            agent_row = getter(agent_id)
        except Exception:
            agent_row = None
    if agent_row is None:
        registry = getattr(getattr(server, "app_runtime", None), "agent_registry", None)
        getter = getattr(registry, "get_row", None)
        if callable(getter):
            try:
                agent_row = getter(agent_id)
            except Exception:
                agent_row = None
    kind = str(getattr(agent_row, "kind", "expert") or "expert").strip().lower()
    if kind == "project":
        return ThreadAudience.PROJECT
    if bool(getattr(thread, "contributed", False)):
        return ThreadAudience.SHARED_EXPERT
    return ThreadAudience.PERSONAL


def _share_status(row: Any, *, scope: str | None = None) -> dict[str, Any]:
    raw_scope = scope or getattr(row, "scope", "personal") or "personal"
    value = str(raw_scope).strip().lower()
    if value not in {"personal", "shared_expert", "project"}:
        value = "personal"
    return {
        "active": True,
        "share_id": row.share_id,
        "created_at": row.created_at,
        "scope": value,
        "audience": value,
        "requires_login": value != "personal",
    }


def _optional_share_user(request: Request | None, server: Any) -> Any:
    if request is None:
        return None
    raw = extract_raw_token(
        authorization=request.headers.get("authorization"),
        access_token=request.query_params.get("access_token"),
    )
    if not raw:
        return None
    try:
        return resolve_user_from_token(
            server,
            raw,
            method=request.method,
            path=request.url.path,
        )
    except OctopError:
        return None


def _queue_projection(server: Any, agent_id: str, thread_id: str, user: Any) -> None:
    repo = server.services.thread_message_repo
    status = repo.projection_status(thread_id)
    if status == "ready" or _agent_is_busy(server, agent_id):
        return

    async def _work() -> None:
        await _backfill_thread_projection(server, agent_id, thread_id, user=user)

    accepted = server.app_runtime.gateway.history_backfill.enqueue(thread_id, _work)
    if accepted and status not in ("queued", "running"):
        repo.mark_projection(thread_id, "queued")


def _speaker_faces(server: Any, agent_ids: set[str]) -> dict[str, dict[str, Any]]:
    """Display name + public portrait fields for each speaking agent."""
    repo = getattr(getattr(server, "services", None), "agent_repo", None)
    get = getattr(repo, "get", None)
    if not callable(get):
        return {}
    faces: dict[str, dict[str, Any]] = {}
    for agent_id in agent_ids:
        if not agent_id:
            continue
        row = get(agent_id)
        name = getattr(row, "name", None)
        if not isinstance(name, str) or not name.strip():
            continue
        face: dict[str, Any] = {"name": name.strip()}
        icon_url = _public_media_url(getattr(row, "icon_url", None))
        if icon_url:
            face["icon_url"] = icon_url
        icon_name = _public_icon_name(getattr(row, "icon_name", None))
        if icon_name:
            face["icon_name"] = icon_name
        color = getattr(row, "color", None)
        if isinstance(color, str) and color.strip():
            face["color"] = color.strip()[:32]
        faces[agent_id] = face
    return faces


@router.get(
    "/agents/{agent_id}/threads/{thread_id}/share",
    summary="Conversation share link",
)
async def get_thread_share(
    agent_id: str,
    thread_id: str,
    as_user: int | None = None,
    user: Any = Depends(current_user),
    server: Any = Depends(get_server),
) -> dict[str, Any]:
    """Return the owner's live read-only link, if one exists."""
    row = _require_thread(server, agent_id, thread_id, user, as_user, write=True)
    share = server.services.thread_share_repo.get_active_by_thread(row.thread_id)
    if share is None:
        return {
            "active": False,
            "share_id": None,
            "created_at": None,
            "scope": None,
            "audience": None,
            "requires_login": False,
        }
    return _share_status(share)


@router.post(
    "/agents/{agent_id}/threads/{thread_id}/share",
    summary="Create a conversation share link",
)
async def create_thread_share(
    agent_id: str,
    thread_id: str,
    body: ShareLinkBody | None = None,
    as_user: int | None = None,
    user: Any = Depends(current_user),
    server: Any = Depends(get_server),
) -> dict[str, Any]:
    """Mint a read-only link, or return the one that is already live.

    ``rotate`` revokes the previous token. The public page shows the
    transcript, including thinking and tool calls.
    """
    row = _require_thread(server, agent_id, thread_id, user, as_user, write=True)
    effective_uid = as_user if as_user is not None else user.id
    scope = str(_audience_for_thread(server, row.agent_id, row))
    repo = server.services.thread_share_repo
    if body is not None and body.rotate:
        share = repo.rotate(
            thread_id=row.thread_id,
            agent_id=row.agent_id,
            created_by=effective_uid,
            scope=scope,
        )
    else:
        share = repo.ensure(
            thread_id=row.thread_id,
            agent_id=row.agent_id,
            created_by=effective_uid,
            scope=scope,
        )
    _queue_projection(server, row.agent_id, row.thread_id, user)
    return _share_status(share, scope=getattr(share, "scope", None) or scope)


@router.delete(
    "/agents/{agent_id}/threads/{thread_id}/share",
    status_code=204,
    summary="Revoke a conversation share link",
)
async def revoke_thread_share(
    agent_id: str,
    thread_id: str,
    as_user: int | None = None,
    user: Any = Depends(current_user),
    server: Any = Depends(get_server),
) -> None:
    """Invalidate the live link. Older tokens stop opening the transcript."""
    row = _require_thread(server, agent_id, thread_id, user, as_user, write=True)
    server.services.thread_share_repo.revoke(row.thread_id)


@router.get(
    "/shares/{share_id}",
    summary="Read a shared conversation",
    description=(
        "Public, read-only transcript for one share token. "
        "Includes thinking and tool calls. Omits account ids and in-app file links."
    ),
)
async def get_public_share(
    share_id: str,
    request: Request = None,  # type: ignore[assignment]
    server: Any = Depends(get_server),
) -> dict[str, Any]:
    """Serve the shared dialogue. Scope and current audience are checked live."""
    if not _SHARE_ID_RE.fullmatch(share_id):
        raise OctopError(ErrorCode.NOT_FOUND, "share not found")
    share = server.services.thread_share_repo.get_active_by_token(share_id)
    if share is None:
        raise OctopError(ErrorCode.NOT_FOUND, "share not found")
    thread = server.services.thread_repo.get(share.thread_id)
    if thread is None or thread.agent_id != share.agent_id:
        raise OctopError(ErrorCode.NOT_FOUND, "share not found")
    stored_scope = str(getattr(share, "scope", "personal") or "personal").strip().lower()
    current_audience = _audience_for_thread(server, share.agent_id, thread)
    if stored_scope not in {"personal", "shared_expert", "project"}:
        raise OctopError(ErrorCode.NOT_FOUND, "share not found")
    if stored_scope != str(current_audience):
        # A link must never widen when a thread is contributed or an agent
        # becomes a project: force the author to rotate it.
        raise OctopError(ErrorCode.NOT_FOUND, "share not found")

    viewer = _optional_share_user(request, server)
    access: Any = None
    view_filter: ThreadViewFilter
    if stored_scope == "personal":
        # The body must use the same authoritative turn ledger as the title
        # branch: without the thread id, get_scopes("") stays empty and
        # personal-layer turns would leak to anonymous viewers.
        view_filter = ThreadViewFilter(
            ledger=_ledger_for(server), access=None, public=True, thread_id=share.thread_id
        )
    else:
        if viewer is None:
            raise OctopError(ErrorCode.MISSING_CREDENTIALS, "login required")
        agent_row = None
        services = getattr(server, "services", None)
        getter = getattr(getattr(services, "agent_repo", None), "get", None)
        if callable(getter):
            try:
                agent_row = getter(share.agent_id)
            except Exception:
                agent_row = None
        if agent_row is None:
            registry = getattr(getattr(server, "app_runtime", None), "agent_registry", None)
            getter = getattr(registry, "get_row", None)
            if callable(getter):
                try:
                    agent_row = getter(share.agent_id)
                except Exception:
                    agent_row = None
        if agent_row is None:
            raise OctopError(ErrorCode.NOT_FOUND, "share not found")
        try:
            access = ThreadAccessResolver.from_server(server).resolve(
                agent_id=share.agent_id,
                thread_id=share.thread_id,
                user=viewer,
                agent_row=agent_row,
                thread_row=thread,
            )
        except OctopError:
            raise OctopError(ErrorCode.NOT_FOUND, "share not found") from None
        if not getattr(access, "can_read", False):
            raise OctopError(ErrorCode.NOT_FOUND, "share not found")
        view_filter = _view_filter(server, access)

    projection = server.services.thread_message_repo.projection_status(share.thread_id)
    messages, truncated = _load_projected_thread_messages(
        server,
        share.agent_id,
        share.thread_id,
        PUBLIC_SHARE_MESSAGE_LIMIT,
        user=None,
        include_tool_media=False,
    )
    raw_messages = messages
    messages = view_filter.filter_messages(messages)
    _attach_message_authors(server, messages, owner_user_id=thread.user_id)
    agent_ids = {share.agent_id}
    for item in messages:
        raw_agent = item.get("agent_id")
        if isinstance(raw_agent, str) and raw_agent.strip():
            agent_ids.add(raw_agent.strip())
    faces = _speaker_faces(server, agent_ids)
    agent_face = faces.get(share.agent_id) or {}
    agent_name = agent_face.get("name") if isinstance(agent_face.get("name"), str) else ""
    title = thread.title.strip() if isinstance(thread.title, str) else ""
    if access is not None:
        title = _redacted_title(server, thread, access=access) or title
    elif view_filter.redacted:
        scopes = {}
        ledger = _ledger_for(server)
        if ledger is not None:
            try:
                scopes = ledger.get_scopes(share.thread_id)
            except Exception:
                scopes = {}
        suspicious_message = False
        for item in raw_messages:
            if not isinstance(item, dict):
                continue
            ctx = item.get("composer_context")
            if isinstance(ctx, dict) and any(
                ctx.get(key) for key in ("knowledgeBaseIds", "connectors", "skills", "targetAgents")
            ):
                suspicious_message = True
                break
            if (
                item.get("inbound_attachments")
                or item.get("edited_files")
                or item.get("artifact_refs")
            ):
                suspicious_message = True
                break
        if any(scope in {"personal", "mixed"} for scope in scopes.values()) or suspicious_message:
            title = "Conversation"
    del raw_messages
    public_messages = public_conversation_messages(
        messages,
        speaker_faces=faces,
        default_agent_id=share.agent_id,
    )
    return {
        "title": title,
        "agent_name": agent_name,
        "timezone": _server_timezone(server),
        "ready": projection == "ready",
        "truncated": truncated,
        "scope": stored_scope,
        "audience": stored_scope,
        "requires_login": stored_scope != "personal",
        "messages": redact_secrets(public_messages),
    }
