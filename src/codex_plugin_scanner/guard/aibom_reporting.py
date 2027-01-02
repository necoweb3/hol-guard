"""Aibom reporting helpers preserving the public CLI dependency seams."""

from __future__ import annotations

from typing import Any

from . import native_aibom_summaries
from .inventory_contract import (
    GuardAgentInventorySnapshot,
)


def summarize_aibom_layers(
    snapshots: tuple[GuardAgentInventorySnapshot, ...],
    *,
    generated_at: str,
) -> tuple[dict[str, object], dict[str, object], dict[str, object]]:
    """Count evidence by layer without discarding artifacts from other providers."""
    return native_aibom_summaries.report_summaries(snapshots, generated_at=generated_at)


def _aibom_connection_status(store: Any) -> str:
    """Resolve the cloud connection summary through the existing runtime interface."""
    from . import aibom_cli as api

    if store.get_cloud_sync_profile() is None:
        return "not_connected"
    if store.get_cloud_workspace_id() is None:
        return "workspace_required"
    sync_summary = api._sync_summary(store)
    if sync_summary.get("synced") is True and sync_summary.get("synced_at"):
        return "synced"
    return "sync_required"
