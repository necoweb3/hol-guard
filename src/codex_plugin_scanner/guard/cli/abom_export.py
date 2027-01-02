"""Publish the local ABOM only after the complete native projection validates."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Iterator, Mapping
from typing import TYPE_CHECKING, cast

from ..mdm.runtime_request import runtime_answer

if TYPE_CHECKING:
    from ..store import GuardStore

_FEATURE = "abom-export-fragment-v1"
_OPERATION = "abom-export-fragment"
_INVALID = "native_abom_export_unavailable"
_FRAME_BYTES = 2 * 1024 * 1024
_BATCH_BYTES = 1024 * 1024
_MAX_ROWS = 4096
_FIELDS = (
    "artifact_name",
    "harness",
    "artifact_type",
    "source_scope",
    "last_policy_action",
    "present",
    "last_changed_at",
)


def _wire(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _batches(inventory: list[dict[str, object]]) -> Iterator[list[list[object]]]:
    page: list[list[object]] = []
    size = 0
    for item in inventory:
        row = [item.get(field) for field in _FIELDS]
        # Only the seven literal display cells cross twice. The complete raw
        # record (including private fields) never enters this helper.
        contribution = len(_wire(row)) + 96
        if page and (size + contribution > _BATCH_BYTES or len(page) >= _MAX_ROWS):
            yield page
            page, size = [], 0
        page.append(row)
        size += contribution
    if page or not inventory:
        yield page


def build_abom_payload(store: GuardStore, *, now: Callable[[], str]) -> dict[str, object]:
    inventory = store.list_inventory()
    verdicts: list[str] = []
    fragments: list[str] = []
    for batch in _batches(inventory):
        header = not fragments
        request = _wire({"schema": _FEATURE, "header": header, "rows": batch})
        if len(request) >= _FRAME_BYTES:
            raise ValueError(_INVALID)
        output = runtime_answer(
            _FEATURE,
            _OPERATION,
            request.decode("utf-8"),
            timeout_seconds=10.0,
            output_limit=_FRAME_BYTES,
            bounded_input=True,
            allow_bundled_helper=True,
            reject_duplicate_reply_keys=True,
        )
        rendered, batch_verdicts = _bound_reply(output, request, len(batch), header=header)
        fragments.append(rendered)
        verdicts.extend(batch_verdicts)

    if len(verdicts) != len(inventory):
        raise ValueError(_INVALID)
    return {
        "generated_at": now(),
        "artifact_count": len(verdicts),
        "artifacts": [{**item, "trust_verdict": verdict} for item, verdict in zip(inventory, verdicts, strict=True)],
        "markdown": "".join(fragments),
    }


def _bound_reply(
    reply: Mapping[str, object] | None, request: bytes, expected_count: int, *, header: bool
) -> tuple[str, list[str]]:
    if reply is None:
        raise ValueError(_INVALID)
    count, verdicts, markdown = reply.get("row_count"), reply.get("verdicts"), reply.get("markdown")
    if (
        reply.keys() != {"schema", "request_sha256", "row_count", "verdicts", "markdown"}
        or reply["schema"] != _FEATURE
        or reply["request_sha256"] != hashlib.sha256(request).hexdigest()
        or type(count) is not int
        or count != expected_count
        or not isinstance(verdicts, list)
        or len(verdicts) != expected_count
        or not all(isinstance(verdict, str) and verdict for verdict in verdicts)
        or not isinstance(markdown, str)
        or not markdown.startswith("# HOL Guard ABOM\n\n" if header else "| ")
        or not markdown.endswith("\n")
    ):
        raise ValueError(_INVALID)
    return markdown, cast(list[str], verdicts)
