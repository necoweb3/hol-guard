"""Bound one scanner report location batch to the verified native helper."""

from __future__ import annotations

import hashlib
import json
import os
import time
from collections.abc import Iterable
from pathlib import PurePath, PurePosixPath, PureWindowsPath
from typing import NamedTuple

from .guard.mdm.runtime_request import runtime_answer
from .native_capability_projection import _encode

_SCHEMA = "guard.scanner-action-report-locations.v2"
_FEATURE = "native-scanner-action-report-locations-v2"
_COMMAND = "scanner-action-report-locations"
_MAX_LOCATIONS = 8192
_MAX_WIRE = 1024 * 1024


class ProjectedLocation(NamedTuple):
    relative: str | None
    uri: str | None


class NativeActionReportError(RuntimeError):
    """A selected helper could not produce a trustworthy report projection."""


def _facts(value: str, root: PurePath) -> dict[str, object]:
    path = type(root)(value)
    return {
        "parts": path.parts,
        "folded": tuple(part.lower() for part in path.parts) if isinstance(root, PureWindowsPath) else None,
        "absolute": path.is_absolute(),
        "windows_anchored": bool(PureWindowsPath(value).anchor),
    }


def _relative_or_none(value: object) -> bool:
    if not isinstance(value, str):
        return value is None
    path = PurePosixPath(value)
    return bool(value) and not path.anchor and ".." not in path.parts and path.as_posix() == value


def native_locations(
    values: Iterable[str | None],
    root: PurePath,
    *,
    uri_prefix: tuple[str, ...] = (),
    include_uri: bool = False,
) -> dict[str | None, ProjectedLocation]:
    """Project every lexical location through the required typed native helper."""
    unique = tuple(dict.fromkeys(values))
    if not unique:
        return {}
    if ".." in uri_prefix:
        raise NativeActionReportError("Native scanner report URI prefix was invalid.")
    deadline = time.monotonic() + 5.0

    def project(batch: tuple[str | None, ...]) -> dict[str | None, ProjectedLocation]:
        try:
            result = _native_batch(batch, root, uri_prefix, include_uri, deadline)
        except _BatchLimitError as error:
            if len(batch) == 1:
                raise NativeActionReportError(str(error)) from None
            midway = len(batch) // 2
            left = project(batch[:midway])
            right = project(batch[midway:])
            left.update(right)
            return left
        if result is None:
            raise NativeActionReportError("Native scanner report locations were unavailable.")
        return result

    converted: dict[str | None, ProjectedLocation] = {}
    for offset in range(0, len(unique), _MAX_LOCATIONS):
        result = project(unique[offset : offset + _MAX_LOCATIONS])
        converted.update(result)
    return converted


class _BatchLimitError(Exception):
    """Retry a bounded request as two smaller groups."""


def _native_batch(
    unique: tuple[str | None, ...],
    root: PurePath,
    uri_prefix: tuple[str, ...],
    include_uri: bool,
    deadline: float,
) -> dict[str | None, ProjectedLocation] | None:
    sent: list[str] = []

    def request() -> str | None:
        # Lexical tokens cross the typed local wire without losing code units.
        payload = {
            "schema": _SCHEMA,
            "root": {
                "parts": root.parts,
                "absolute": root.is_absolute(),
                "folded": (tuple(part.lower() for part in root.parts) if isinstance(root, PureWindowsPath) else None),
            },
            "paths": [_facts(value, root) if value else None for value in unique],
            "uri_prefix": uri_prefix,
            "include_uri": include_uri,
            "uri_windows": os.name == "nt",
        }
        chunks: list[str] = []
        size = 0
        for chunk in json.JSONEncoder(ensure_ascii=True, separators=(",", ":")).iterencode(_encode(payload)):
            size += len(chunk.encode("utf-8"))
            if size > _MAX_WIRE:
                raise _BatchLimitError("Native scanner report locations exceeded the input limit.")
            chunks.append(chunk)
        wire = "".join(chunks)
        sent.append(wire)
        return wire

    try:
        answer = runtime_answer(
            _FEATURE,
            _COMMAND,
            request,
            output_limit=_MAX_WIRE + 1,
            deadline=deadline,
            bounded_input=True,
            allow_bundled_helper=True,
            reject_duplicate_reply_keys=True,
        )
    except RecursionError:
        raise NativeActionReportError("Native scanner report locations were unavailable.") from None
    if answer is None:
        return None
    if answer in (
        {"schema": _SCHEMA, "result": "limit"},
        {"schema": "guard.scanner-action-report-locations.v1", "result": "limit"},
    ):
        raise _BatchLimitError("Native scanner report locations exceeded the output limit.")
    if (
        answer.get("schema") != _SCHEMA
        or answer.get("result") != "locations"
        or not sent
        or answer.get("request_sha256") != hashlib.sha256(sent[0].encode("ascii")).hexdigest()
    ):
        raise NativeActionReportError("Native scanner report locations were unavailable.")
    rows = answer.get("locations")
    if not isinstance(rows, list) or len(rows) != len(unique):
        raise NativeActionReportError("Native scanner report location count was invalid.")
    converted: dict[str | None, ProjectedLocation] = {}
    for value, row in zip(unique, rows, strict=True):
        if not isinstance(row, dict) or row.keys() != {"relative", "uri"}:
            raise NativeActionReportError("Native scanner report location was invalid.")
        points = row["relative"]
        if points is not None and (
            not isinstance(points, list)
            or any(type(point) is not int or not 0 <= point <= 0x10FFFF for point in points)
        ):
            raise NativeActionReportError("Native scanner report location was invalid.")
        relative = None if points is None else "".join(chr(point) for point in points)
        uri: object = row["uri"]
        windows_dot = (
            isinstance(root, PureWindowsPath)
            and isinstance(relative, str)
            and relative.startswith("./")
            and len(relative) > 3
            and relative[3] == ":"
            and _relative_or_none(relative[2:])
        )
        if not (_relative_or_none(relative) or windows_dot):
            raise NativeActionReportError("Native scanner report returned a non-portable location.")
        if include_uri and relative is not None:
            # A lone surrogate outside surrogateescape byte range cannot produce a URI.
            unsafe_scalar = any(
                0xD800 <= ord(ch) <= 0xDFFF and not 0xDC80 <= ord(ch) <= 0xDCFF
                for part in (*uri_prefix, relative)
                for ch in part
            )
            if unsafe_scalar:
                if uri is not None:
                    raise NativeActionReportError("Native scanner report returned an unexpected URI.")
            elif (
                not isinstance(uri, str)
                or not (
                    _relative_or_none(uri)
                    or (
                        windows_dot
                        and os.name == "nt"
                        and not uri_prefix
                        and uri.startswith("./")
                        and _relative_or_none(uri[2:])
                    )
                )
                or not uri.isascii()
            ):
                raise NativeActionReportError("Native scanner report returned a non-portable URI.")
        elif uri is not None:
            raise NativeActionReportError("Native scanner report returned an unexpected URI.")
        if uri is not None and not isinstance(uri, str):
            raise NativeActionReportError("Native scanner report URI was invalid.")
        converted[value] = ProjectedLocation(relative, uri)
    return converted
