"""Dashboard chat attachments — stored in agent workspace ``inbound/``."""

from __future__ import annotations

import mimetypes
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, File, Query, UploadFile

from octop.api.common.agent import require_agent_row
from octop.api.common.attachments import (
    StoredAttachment,
    dashboard_inbound_preview_url,
    save_attachment,
)
from octop.api.common.upload_limit import read_upload_capped
from octop.api.common.workspace import require_running_workspace
from octop.api.deps import current_user, get_server
from octop.config import DEFAULT_MAX_UPLOAD_MB, upload_mb_to_bytes
from octop.infra.access.thread_access import ThreadAccessResolver, ThreadAction
from octop.infra.errors import ErrorCode, OctopError
from octop.infra.gateway.media.attachment_hints import sniff_image_media_type
from octop.infra.gateway.media.inbound_store import INBOUND_EXTENSION_MEDIA_TYPES

router = APIRouter()


def _resolve_media_type(filename: str, content_type: str | None, data: bytes = b"") -> str:
    raw = (content_type or "").split(";", 1)[0].strip().lower()
    if raw and raw != "application/octet-stream":
        return raw
    ext = Path(filename or "").suffix.lower()
    if ext in INBOUND_EXTENSION_MEDIA_TYPES:
        return INBOUND_EXTENSION_MEDIA_TYPES[ext]
    guessed, _ = mimetypes.guess_type(filename or "")
    if guessed:
        return guessed.lower()
    sniffed = sniff_image_media_type(data)
    if sniffed:
        return sniffed
    return "application/octet-stream"


def _attachment_payload(
    agent_id: str,
    stored: StoredAttachment,
    *,
    attachment_id: str = "",
) -> dict[str, str]:
    path = stored.data_path
    preview_url = dashboard_inbound_preview_url(
        agent_id,
        path,
        media_type=stored.media_type,
    )
    payload = {
        "path": path,
        "workspace_path": path,
        "url": preview_url,
        "access_url": preview_url,
        "filename": stored.filename,
        "media_type": stored.media_type,
    }
    if attachment_id:
        payload["attachment_id"] = attachment_id
    return payload


@router.post("/agents/{agent_id}/upload", summary="Upload a chat attachment")
async def upload_attachment(
    agent_id: str,
    file: UploadFile = File(...),  # noqa: B008
    thread_id: str | None = Query(default=None),
    as_user: int | None = None,
    user: Any = Depends(current_user),
    server: Any = Depends(get_server),
) -> dict[str, str]:
    ws = await require_running_workspace(
        agent_id, user=user, as_user=as_user, server=server, owner_only=False
    )
    clean_thread_id = (thread_id or "").strip() or None
    if clean_thread_id:
        agent_row = require_agent_row(agent_id, user=user, as_user=as_user, server=server)
        registry = server.app_runtime.gateway.thread_registry
        row = registry.get_thread(clean_thread_id)
        if row is None or row.agent_id != agent_id:
            raise OctopError(ErrorCode.AGENT_NOT_FOUND, f"thread {clean_thread_id!r} not found")
        access = ThreadAccessResolver.from_server(server).resolve(
            agent_id=agent_id,
            thread_id=clean_thread_id,
            user=user,
            as_user=as_user,
            agent_row=agent_row,
            thread_row=row,
        )
        access.require(ThreadAction.POST)
    max_bytes = (
        int(server.services.config.max_upload_bytes) if server.services is not None else None
    )
    fallback = upload_mb_to_bytes(DEFAULT_MAX_UPLOAD_MB)
    data = await read_upload_capped(file, max_bytes=max_bytes or fallback)
    filename = file.filename or "upload.bin"
    media_type = _resolve_media_type(filename, file.content_type, data)
    base_dir = f"scopes/threads/{clean_thread_id}/inbound" if clean_thread_id else "inbound"
    stored = await save_attachment(
        ws,
        owner_id=user.id,
        filename=filename,
        media_type=media_type,
        data=data,
        max_bytes=max_bytes,
        base_dir=base_dir,
    )
    effective_uid = as_user if as_user is not None and getattr(user, "is_admin", False) else user.id
    attachment_id = ""
    services = getattr(server, "services", None)
    repo = getattr(getattr(services, "repos", None), "workspace_object_repo", None)
    if repo is not None:
        try:
            record = repo.register(
                agent_id=agent_id,
                rel_path=stored.data_path.lstrip("/"),
                scope="thread" if clean_thread_id else "user",
                kind="upload",
                owner_user_id=effective_uid,
                thread_id=clean_thread_id,
            )
            attachment_id = f"att_{record.id}"
        except Exception:
            logger = __import__("logging").getLogger(__name__)
            logger.exception("failed to register uploaded attachment ownership")
    app_runtime = getattr(server, "app_runtime", None)
    registry = getattr(app_runtime, "agent_registry", None)
    schedule_archive = getattr(registry, "schedule_workspace_archive", None)
    if callable(schedule_archive):
        schedule_archive(agent_id)
    return _attachment_payload(agent_id, stored, attachment_id=attachment_id)
