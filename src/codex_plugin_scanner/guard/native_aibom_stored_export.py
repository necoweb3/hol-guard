"""Private transport for the complete native stored-artifact projection."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import sys
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Protocol, cast

from .harness_context import HarnessContext
from .inventory_contract import GuardAgentInventorySnapshot
from .inventory_contract_constants import _AIBOM_METADATA_KEYS  # pyright: ignore[reportPrivateUsage]
from .mdm.runtime_request import runtime_answer, runtime_offers
from .native_aibom_attribution import UNAVAILABLE, project_attributions
from .stored_export_scalars import encode_scalars, lossless_json_object, metadata_json

_FEATURE = "native-aibom-stored-export-v2"
_COMMAND = "aibom-stored-export"
_SCHEMA = "guard.aibom-stored-export.v2"
_BATCH_SCHEMA = "guard.aibom-stored-export-batch.v1"
_BATCH_BYTES = 16 * 1024 * 1024
_ENVELOPE_BYTES = 32 * 1024 * 1024
_SMALL_ENVELOPE = 3 * 1024 * 1024
_REPLY_BYTES = 64 * 1024 * 1024
_ROWS = 256
_BINDING = re.compile(r"[0-9a-f]{64}\Z")


class _InventorySource(Protocol):
    def list_inventory(self) -> list[dict[str, object]]: ...


class NativeStoredExportError(ValueError):
    """A capable runtime did not return a complete stored report."""


def _failed() -> NativeStoredExportError:
    return NativeStoredExportError("native_aibom_stored_export_unavailable")


def _json_default(value: object) -> str:
    # The inventory serializer treats a pathlib value as a filename.
    if isinstance(value, Path):
        return value.name
    raise TypeError("Unsupported inventory metadata value")


def _json(value: object) -> str:
    return json.dumps(value, ensure_ascii=True, default=_json_default, separators=(",", ":"))


def _snapshot_index(snapshots: tuple[GuardAgentInventorySnapshot, ...]) -> dict[tuple[str, str], dict[str, object]]:
    result: dict[tuple[str, str], dict[str, object]] = {}
    for snapshot in snapshots:
        for item in snapshot.items:
            metadata = {key: item.metadata[key] for key in _AIBOM_METADATA_KEYS if key in item.metadata}
            if metadata:
                result[(snapshot.agent_type, item.item_id)] = metadata
    return result


def _snapshot_items(
    index: dict[tuple[str, str], dict[str, object]], rows: list[dict[str, object]]
) -> list[dict[str, str]]:
    keys = dict.fromkeys((str(row.get("harness") or ""), str(row.get("artifact_id") or "")) for row in rows)
    return [
        {"harness": h, "artifact_id": a, "metadata": metadata_json(index[(h, a)])} for h, a in keys if (h, a) in index
    ]


def _drive_context(rows: list[dict[str, object]]) -> dict[str, str]:
    directories: dict[str, str] = {}
    if os.name == "nt":
        for row in rows:
            raw = row.get("config_path")
            if not isinstance(raw, str):
                continue
            path = Path(raw)
            if path.drive and not path.root:
                drive = path.drive.upper()
                if drive not in directories:
                    directories[drive] = os.path.abspath(path.drive + ".")
    return directories


def _wire(action: dict[str, object]) -> str:
    return _json({"schema": _SCHEMA, "action": action})


def _answer(action: dict[str, object]) -> dict[str, object]:
    wire = _wire(action)
    large = len(wire) > _SMALL_ENVELOPE
    # One bounded native evaluation owns the complete reply. A retransmitted
    # batch could observe a changed path between pages and repeat expensive
    # trust projection; neither results nor raw evidence need a disk cache.
    reply = runtime_answer(
        "native-aibom-stored-export-large-v2" if large else _FEATURE,
        "aibom-stored-export-large" if large else _COMMAND,
        wire,
        output_limit=_REPLY_BYTES,
        timeout_seconds=60.0 if large else 10.0,
        bounded_input=True,
        allow_bundled_helper=True,
        reject_duplicate_reply_keys=True,
    )
    if reply is None or reply.get("schema") != _SCHEMA:
        raise _failed()
    return reply


@dataclass(frozen=True, slots=True)
class _Evidence:
    artifact: dict[str, str]
    metadata: str


def _evidence(
    requests: list[object],
    rows: list[dict[str, object]],
    context: HarnessContext,
    generated_at: str,
    *,
    offset: int,
    cached: dict[int, _Evidence],
) -> list[dict[str, object]]:
    from . import aibom_cli as api

    validated: list[tuple[int, dict[str, str]]] = []
    seen: set[int] = set()
    for request in requests:
        if not isinstance(request, dict) or request.keys() != {"index", "artifact"}:
            raise _failed()
        scope = cast("dict[str, object]", request)
        index, artifact = scope["index"], scope["artifact"]
        if type(index) is not int or index < 0 or index >= len(rows) or index in seen:
            raise _failed()
        row = rows[index]
        if row.get("artifact_type") != "skill_file":
            raise _failed()
        raw_path = row.get("config_path")
        path = Path(raw_path).expanduser() if isinstance(raw_path, str) and raw_path.strip() else None
        if path is None:
            raise _failed()
        artifact_id = str(row.get("artifact_id") or "")
        # Bind each request to the captured row before opening any local
        # file for evidence. This checks transport scope, not trust policy.
        expected = {
            "artifact_type": "skill_file",
            "artifact_id": artifact_id,
            "name": str(row.get("artifact_name") or artifact_id or "skill_file"),
            "config_path": str(path),
        }
        if artifact != expected:
            raise _failed()
        seen.add(index)
        validated.append((index, expected))
    uncached = [(index, artifact) for index, artifact in validated if offset + index not in cached]
    projections = project_attributions(
        [SimpleNamespace(**artifact) for _, artifact in uncached],
        [{"item_kind": "skill"} for _ in uncached],
        cisco_runs=(),
        workspace_dir=context.workspace_dir,
    )
    # A selected failure is not completed local trust evidence. Validate the
    # entire batch before populating the cache or completing the export.
    if any(projection is UNAVAILABLE for projection in projections):
        raise _failed()
    by_index = dict(zip((index for index, _ in uncached), projections, strict=True))
    result: list[dict[str, object]] = []
    for index, artifact in validated:
        original = offset + index
        evidence = cached.get(original)
        if evidence is None:
            evidence = _Evidence(
                artifact,
                metadata_json(
                    api.apply_local_trust_metadata(
                        SimpleNamespace(**artifact),
                        captured_at=generated_at,
                        item_kind="skill",
                        metadata={"artifactType": "skill_file"},
                        workspace_dir=context.workspace_dir,
                        attribution=by_index[index],
                    )
                ),
            )
            cached[original] = evidence
        elif evidence.artifact != artifact:
            raise _failed()
        result.append({"index": index, "metadata": evidence.metadata})
    return result


@dataclass(frozen=True, slots=True)
class _BatchProjection:
    header: dict[str, object]
    snapshots: dict[tuple[str, str], dict[str, object]]
    context: HarnessContext
    generated_at: str
    cached: dict[int, _Evidence]

    def batch(self, rows: list[dict[str, object]]) -> str:
        return _json(
            encode_scalars({**self.header, "rows": rows, "snapshot_items": _snapshot_items(self.snapshots, rows)})
        )

    def project(
        self, rows: list[dict[str, object]], *, offset: int = 0, encoded: str | None = None
    ) -> list[dict[str, object]]:
        if len(rows) > _ROWS:
            return self.split(rows, offset)
        batch = self.batch(rows) if encoded is None else encoded
        prepare: dict[str, object] = {"kind": "prepare", "batch": batch}
        if len(batch) > _BATCH_BYTES or len(_wire(prepare)) > _ENVELOPE_BYTES:
            return self.split(rows, offset)
        answer = _answer(prepare)
        if self.limit(answer):
            return self.split(rows, offset)
        if answer.keys() == {"schema", "result", "binding", "requests"} and answer["result"] == "needs_local_trust":
            binding, requests = answer["binding"], answer["requests"]
            if not isinstance(binding, str) or not _BINDING.fullmatch(binding):
                raise _failed()
            if not isinstance(requests, list) or not requests:
                raise _failed()
            translated: list[object] = []
            for item in requests:
                if (
                    not isinstance(item, dict)
                    or item.keys() != {"index", "artifact_json"}
                    or not isinstance(item["artifact_json"], str)
                ):
                    raise _failed()
                translated.append({"index": item["index"], "artifact": lossless_json_object(item["artifact_json"])})
            evidence = _evidence(translated, rows, self.context, self.generated_at, offset=offset, cached=self.cached)
            complete: dict[str, object] = {"kind": "complete", "batch": batch, "binding": binding, "evidence": evidence}
            # Both encodings are ASCII. The Rust evidence total counts just
            # metadata bytes, while the envelope also carries its escaping.
            if (
                sum(len(cast("str", item["metadata"])) for item in evidence) > _BATCH_BYTES
                or len(_wire(complete)) > _ENVELOPE_BYTES
            ):
                return self.split(rows, offset)
            answer = _answer(complete)
            if self.limit(answer):
                return self.split(rows, offset)
        return _completed_rows(answer, rows, bool(self.header.get("include_trust_verdict", True)))

    @staticmethod
    def limit(answer: dict[str, object]) -> bool:
        return answer in ({"schema": _SCHEMA, "result": "input_limit"}, {"schema": _SCHEMA, "result": "output_limit"})

    def split(self, rows: list[dict[str, object]], offset: int) -> list[dict[str, object]]:
        if len(rows) < 2:
            raise _failed()
        middle = len(rows) // 2
        first = self.project(rows[:middle], offset=offset)
        later = self.project(rows[middle:], offset=offset + middle)
        return first + later


def project_stored_export(
    store: _InventorySource,
    snapshots: tuple[GuardAgentInventorySnapshot, ...],
    context: HarnessContext,
    *,
    generated_at: str,
    include_trust_verdict: bool = True,
) -> list[dict[str, object]]:
    """Return the complete native projection; no Python report fallback."""
    if not runtime_offers(_FEATURE, allow_bundled_helper=True):
        raise _failed()
    try:
        rows = store.list_inventory()
        user_home = Path.home()
        paths = {"cwd": str(Path.cwd()), "report_home": str(context.home_dir), "user_home": str(user_home)}
        if not context.home_dir.is_absolute() or not user_home.is_absolute():
            raise _failed()
        projection = _BatchProjection(
            {
                "schema": _BATCH_SCHEMA,
                **paths,
                "python_minor": sys.version_info.minor,
                "username": os.environ.get("USERNAME") if os.name == "nt" else None,
                "drive_cwds": _drive_context(rows),
                "include_trust_verdict": include_trust_verdict,
                "escaped_metadata": True,
            },
            _snapshot_index(snapshots),
            context,
            generated_at,
            {},
        )
        return projection.project(rows)
    except NativeStoredExportError:
        raise
    except (OSError, RuntimeError, TypeError, ValueError, sqlite3.Error):
        raise _failed() from None


def _completed_rows(
    answer: dict[str, object], rows: list[dict[str, object]], include_trust_verdict: bool = True
) -> list[dict[str, object]]:
    if answer.keys() != {"schema", "result", "rows_json"} or answer["result"] != "complete":
        raise _failed()
    projected = answer["rows_json"]
    if not isinstance(projected, list):
        raise _failed()
    ordered = cast("list[object]", projected)
    if len(ordered) != len(rows):
        raise _failed()
    result: list[dict[str, object]] = []
    for original, item in zip(rows, ordered, strict=True):
        if not isinstance(item, str):
            raise _failed()
        value = lossless_json_object(item)
        if not isinstance(value, dict):
            raise _failed()
        row = cast("dict[str, object]", value)
        if (
            row.get("artifact_id") != original.get("artifact_id")
            or row.get("harness") != original.get("harness")
            or (include_trust_verdict and not isinstance(row.get("trust_verdict"), str))
            or (not include_trust_verdict and ("trust_verdict" in row) != ("trust_verdict" in original))
            or (not include_trust_verdict and row.get("trust_verdict") != original.get("trust_verdict"))
            or original.keys() - row.keys()
            or row.keys() - original.keys() - set(_AIBOM_METADATA_KEYS) - {"trust_verdict", "present"}
        ):
            raise _failed()
        result.append(row)
    return result
