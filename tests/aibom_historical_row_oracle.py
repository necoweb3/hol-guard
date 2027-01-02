"""Historical row projection retained solely as an independent test oracle."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

from codex_plugin_scanner.guard.harness_context import HarnessContext
from codex_plugin_scanner.guard.inventory_contract import GuardAgentInventorySnapshot
from codex_plugin_scanner.guard.native_aibom_attribution import Projection, project_attributions


def _metadata_lookup_from_snapshots(
    snapshots: tuple[GuardAgentInventorySnapshot, ...],
) -> dict[tuple[str, str], dict[str, object]]:
    """Index snapshot metadata for joining local stored artifact rows."""
    from codex_plugin_scanner.guard import aibom_cli as api

    lookup: dict[tuple[str, str], dict[str, object]] = {}
    for snapshot in snapshots:
        harness = snapshot.agent_type
        for item in snapshot.items:
            extensions = api.extract_aibom_metadata_extensions(item.metadata)
            if not extensions:
                continue
            lookup[(harness, item.item_id)] = extensions
    return lookup


def _stored_skill_attributions(
    items: list[dict[str, object]],
    metadata_by_artifact: dict[tuple[str, str], dict[str, object]],
    workspace_dir: Path | None,
) -> list[tuple[Path | None, bool | None, Projection]]:
    """Read store-only paths together, keeping snapshot-backed items out of the attribution pass."""

    paths: list[tuple[Path | None, bool | None]] = []
    selected: list[int] = []
    artifacts: list[object] = []
    for index, item in enumerate(items):
        path = _store_row_config_path(item) if str(item.get("artifact_type") or "") == "skill_file" else None
        exists = path.exists() if path is not None else None
        paths.append((path, exists))
        artifact_id = str(item.get("artifact_id") or "")
        harness = str(item.get("harness") or "")
        if path is None or not exists or metadata_by_artifact.get((harness, artifact_id)):
            continue
        selected.append(index)
        artifacts.append(
            SimpleNamespace(
                artifact_id=artifact_id,
                artifact_type="skill_file",
                config_path=str(path),
                name=str(item.get("artifact_name") or artifact_id or "skill_file"),
            )
        )
    answers = project_attributions(
        artifacts, [{"item_kind": "skill"} for _ in artifacts], cisco_runs=(), workspace_dir=workspace_dir
    )
    by_index = dict(zip(selected, answers, strict=True))
    return [(path, exists, by_index.get(index)) for index, (path, exists) in enumerate(paths)]


def _artifact_rows_from_store(
    store: Any,
    snapshots: tuple[GuardAgentInventorySnapshot, ...],
    *,
    context: HarnessContext,
    generated_at: str,
) -> list[dict[str, object]]:
    """Combine stored artifact rows with available snapshot metadata."""

    metadata_by_artifact = _metadata_lookup_from_snapshots(snapshots)
    artifacts: list[dict[str, object]] = []
    items = list(store.list_inventory())
    attributions = _stored_skill_attributions(items, metadata_by_artifact, context.workspace_dir)
    for item, (config_path, config_path_exists, attribution) in zip(items, attributions, strict=True):
        trust_verdict = str(item.get("last_policy_action") or "unknown")
        harness = str(item.get("harness") or "")
        artifact_id = str(item.get("artifact_id") or "")
        row = _redact_inventory_store_item(item, home_dir=context.home_dir)
        row["trust_verdict"] = trust_verdict
        extensions = metadata_by_artifact.get((harness, artifact_id))
        if not extensions:
            extensions = _store_only_artifact_metadata_extensions(
                row,
                context=context,
                generated_at=generated_at,
                config_path=config_path,
                config_path_exists=config_path_exists,
                attribution=attribution,
            )
            if config_path_exists is False:
                row["present"] = False
        if extensions:
            row.update(extensions)
        artifacts.append(row)
    return artifacts


def _store_row_config_path(row: dict[str, object]) -> Path | None:
    """Read a stored configuration path only when it has the expected shape."""
    raw_config_path = row.get("config_path")
    if not isinstance(raw_config_path, str) or not raw_config_path.strip():
        return None
    return Path(raw_config_path).expanduser()


def _store_only_artifact_metadata_extensions(
    row: dict[str, object],
    *,
    context: HarnessContext,
    generated_at: str,
    config_path: Path | None,
    config_path_exists: bool | None,
    attribution: Projection = None,
) -> dict[str, object]:
    """Build metadata extensions for artifacts known only to the local store."""
    from codex_plugin_scanner.guard import aibom_cli as api

    artifact_type = str(row.get("artifact_type") or "")
    if artifact_type != "skill_file":
        return {}
    if config_path is None or config_path_exists is not True:
        return {}
    artifact = SimpleNamespace(
        artifact_id=str(row.get("artifact_id") or ""),
        artifact_type=artifact_type,
        config_path=str(config_path),
        name=str(row.get("artifact_name") or row.get("artifact_id") or "skill_file"),
    )
    metadata = api.apply_local_trust_metadata(
        artifact,
        captured_at=generated_at,
        item_kind="skill",
        metadata={"artifactType": artifact_type},
        workspace_dir=context.workspace_dir,
        attribution=attribution,
    )
    return api.extract_aibom_metadata_extensions(metadata)


def _redact_inventory_store_item(
    item: dict[str, object],
    *,
    home_dir: Path,
) -> dict[str, object]:
    """Redact local paths before emitting a stored inventory row."""
    from codex_plugin_scanner.guard import aibom_cli as api

    redacted = dict(item)
    config_path = item.get("config_path")
    if isinstance(config_path, str) and config_path:
        redacted["config_path"] = api.redact_local_path(Path(config_path), home_dir=home_dir)
    launch_command = item.get("launch_command")
    if isinstance(launch_command, str):
        from codex_plugin_scanner.guard.inventory_contract import _redact_command_value

        redacted["launch_command"] = _redact_command_value(launch_command, home_dir, None)
    return redacted
