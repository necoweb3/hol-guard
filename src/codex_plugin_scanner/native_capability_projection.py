"""Transport normalized package facts to the native capability owner."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable, Mapping
from datetime import date
from typing import TYPE_CHECKING

from .guard.mdm.runtime_request import runtime_answer
from .native_report_render import NativeReportUnavailableError, project

if TYPE_CHECKING:
    from .ecosystems.types import NormalizedPackage

_MARKER = "\U000f0800"
_OPAQUE_KEY = _MARKER + "\0key:"
_OPAQUE_SCALAR = _MARKER + "\0scalar"
_SCALAR_MAP = {
    **{point: _MARKER + chr(0xF0000 + point - 0xD800) for point in range(0xD800, 0xE000)},
    ord(_MARKER): _MARKER * 2,
}


def _encode(value: object) -> object:
    # This is an injective wire encoding, not a capability projection.
    if isinstance(value, str):
        return value.translate(_SCALAR_MAP)
    if isinstance(value, Mapping):
        return {
            (key.translate(_SCALAR_MAP) if isinstance(key, str) else f"{_OPAQUE_KEY}{index}"): _encode(item)
            for index, (key, item) in enumerate(value.items())
        }
    if isinstance(value, (tuple, list)):
        return [_encode(item) for item in value]
    if isinstance(value, (date, bytes)):
        # Preserve the fact that this is an opaque typed scalar; its contents
        # are not a declaration and need not travel to the native helper.
        return {_OPAQUE_SCALAR: True}
    if not (value is None or isinstance(value, (bool, int, float))):
        raise NativeReportUnavailableError("unsupported native capability scalar")
    return value


# Manifest transport can represent repeated references without expanding an
# aliased list exponentially. The marker cannot be supplied by a manifest
# string: regular keys have their marker escaped by the wire codec.
_REPEAT = _MARKER + "\0repeat"
# A supported 2 MiB manifest cannot contain more values than input bytes.
# The native declaration traversal still has its independent 4,096-node
# budget; this larger transport bound does not grant more inferred claims.
_MANIFEST_WIRE_NODES = 2 * 1024 * 1024


def _encode_manifest(value: object) -> object:
    remaining = _MANIFEST_WIRE_NODES

    def visit(item: object, depth: int = 0) -> object:
        nonlocal remaining
        remaining -= 1
        if remaining < 0:
            raise NativeReportUnavailableError("native capability manifest wire budget exceeded")
        # Rust reads up to two nested declarations and eight claim levels.
        # Carry more than both bounds even for a cyclic in-memory source.
        if depth >= 16:
            return {_OPAQUE_SCALAR: True}
        if isinstance(item, Mapping):
            return {
                (key.translate(_SCALAR_MAP) if isinstance(key, str) else f"{_OPAQUE_KEY}{index}"): visit(
                    child, depth + 1
                )
                for index, (key, child) in enumerate(item.items())
            }
        if isinstance(item, (list, tuple)):
            if (
                len(item) > 1
                and isinstance(item[0], (Mapping, list, tuple))
                and all(child is item[0] for child in item)
            ):
                return {_REPEAT: [len(item), visit(item[0], depth + 1)]}
            return [visit(child, depth + 1) for child in item]
        return _encode(item)

    return visit(value)


def decode_report_tree(value: object) -> object:
    """Decode only the injective scalar encoding on the authenticated local wire."""
    if isinstance(value, str):
        parts = value.split(_MARKER)
        out = [parts[0]]
        index = 1
        while index < len(parts):
            part = parts[index]
            if part:
                point = ord(part[0])
                if not 0xF0000 <= point <= 0xF07FF:
                    raise NativeReportUnavailableError("invalid native report scalar escape")
                out.extend((chr(0xD800 + point - 0xF0000), part[1:]))
            else:
                index += 1
                if index >= len(parts):
                    raise NativeReportUnavailableError("incomplete native report scalar escape")
                out.extend((_MARKER, parts[index]))
            index += 1
        return "".join(out)
    if isinstance(value, list):
        return [decode_report_tree(item) for item in value]
    if isinstance(value, dict):
        decoded = {}
        for key, item in value.items():
            name = decode_report_tree(key)
            if not isinstance(name, str) or name in decoded:
                raise NativeReportUnavailableError("invalid native report scalar key")
            decoded[name] = decode_report_tree(item)
        return decoded
    return value


def project_report(body: dict[str, object], answer: Callable[..., dict[str, object] | None]) -> object:
    """Keep every Unicode scalar and lone surrogate distinct across native JSON."""
    encoded = _encode(body)
    if not isinstance(encoded, dict):
        raise NativeReportUnavailableError("invalid native report request")
    return decode_report_tree(project(encoded, answer))


def project_ordered_report(body: dict[str, object], answer: Callable[..., dict[str, object] | None]) -> object:
    encoded = _encode(body)
    if not isinstance(encoded, dict):
        raise NativeReportUnavailableError("invalid native ordered report request")
    reply = project(encoded, answer)
    if not isinstance(reply, str):
        raise NativeReportUnavailableError("invalid native ordered report")
    try:
        return decode_report_tree(json.loads(reply))
    except (ValueError, RecursionError) as error:
        raise NativeReportUnavailableError("invalid native ordered report") from error


def _decode(value: object) -> tuple[str, ...]:
    if not isinstance(value, list) or len(value) > 512:
        raise NativeReportUnavailableError("invalid native capability claims")
    result: list[str] = []
    total = 0
    for row in value:
        if (
            not isinstance(row, list)
            or not 0 < len(row) <= 32768
            or any(type(point) is not int or not 0 <= point <= 0x10FFFF for point in row)
        ):
            raise NativeReportUnavailableError("invalid native capability claim")
        total += len(row)
        if total > 1024 * 1024:
            raise NativeReportUnavailableError("native capability claim budget exceeded")
        result.append("".join(chr(point) for point in row))
    if len(set(result)) != len(result) or result != sorted(result):
        raise NativeReportUnavailableError("misordered native capability claims")
    return tuple(result)


def extract(packages: Iterable[NormalizedPackage]) -> tuple[str, ...]:
    state: object = None
    claims: tuple[str, ...] = ()
    for package in packages:
        raw = {
            "raw_manifest": package.raw_manifest,
            "component_manifests": package.component_manifests,
            "components": package.components,
            "portable_hook_capabilities": package.portable_hook_capabilities,
        }
        encoded = _encode(
            {key: value for key, value in raw.items() if key not in {"raw_manifest", "component_manifests"}}
        )
        assert isinstance(encoded, dict)
        encoded["raw_manifest"] = _encode_manifest(raw["raw_manifest"])
        encoded["component_manifests"] = [_encode_manifest(value) for value in package.component_manifests]
        reply = project(
            {"op": "capability_page", "package": encoded, "state": state},
            runtime_answer,
        )
        if (
            not isinstance(reply, dict)
            or reply.keys() != {"stopped", "claims", "state"}
            or type(reply["stopped"]) is not bool
        ):
            raise NativeReportUnavailableError("invalid native capability page")
        claims = _decode(reply["claims"])
        state = reply["state"]
        if reply["stopped"]:
            if state is not None:
                raise NativeReportUnavailableError("invalid terminal capability page")
            break
        if not isinstance(state, dict) or state.keys() != {"nodes", "claims"}:
            raise NativeReportUnavailableError("invalid continuation capability page")
        if type(state["nodes"]) is not int or not 0 <= state["nodes"] < 4096:
            raise NativeReportUnavailableError("invalid native capability node budget")
        if state["claims"] not in (reply["claims"], [*reply["claims"], []]):
            raise NativeReportUnavailableError("capability state does not match verified claims")
        # The complete prior state remains bound to the exact subsequent request.
    return claims


def _collection(kind: str, values: Iterable[str]) -> object:
    return project(
        {
            "op": "capability_collection",
            "kind": kind,
            "values": [[ord(c) for c in v] for v in values if isinstance(v, str) and v],
        },
        runtime_answer,
    )


def limit(values: Iterable[str]) -> tuple[str, ...]:
    result = _collection("limit", values)
    if not isinstance(result, list) or len(result) > 512:
        raise NativeReportUnavailableError("invalid native capability limit")
    if any(
        not isinstance(row, list) or not row or any(type(c) is not int or not 0 <= c <= 0x10FFFF for c in row)
        for row in result
    ):
        raise NativeReportUnavailableError("invalid native capability name")
    decoded = tuple("".join(chr(c) for c in row) for row in result)
    if list(decoded) != sorted(set(decoded)):
        raise NativeReportUnavailableError("misordered native capability limit")
    return decoded


def digest(values: Iterable[str]) -> str | None:
    result = _collection("digest", values)
    if result is None:
        return None
    if isinstance(result, dict) and result.get("error") == "invalid_utf8":
        points, start, end = (
            result.get("points"),
            result.get("start"),
            result.get("end"),
        )
        if (
            not isinstance(points, list)
            or any(type(c) is not int or not 0 <= c <= 0x10FFFF for c in points)
            or type(start) is not int
            or type(end) is not int
            or not 0 <= start < end <= len(points)
            or not all(0xD800 <= c <= 0xDFFF for c in points[start:end])
        ):
            raise NativeReportUnavailableError("invalid native capability encoding error")
        raise UnicodeEncodeError(
            "utf-8",
            "".join(chr(c) for c in points),
            start,
            end,
            "surrogates not allowed",
        )
    if not isinstance(result, str) or len(result) != 64 or any(c not in "0123456789abcdef" for c in result):
        raise NativeReportUnavailableError("invalid native capability digest")
    return result
