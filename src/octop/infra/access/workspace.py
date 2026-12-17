"""Compatibility import path for workspace access policy types."""

from octop.infra.access.workspace_policy import (
    WorkspaceAccess,
    WorkspacePolicy,
    WorkspaceRoot,
    WorkspaceScope,
    normalize_workspace_rel_path,
    resolve_workspace_access,
)

__all__ = [
    "WorkspaceAccess",
    "WorkspacePolicy",
    "WorkspaceRoot",
    "WorkspaceScope",
    "normalize_workspace_rel_path",
    "resolve_workspace_access",
]
