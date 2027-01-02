"""Lossless native stored-report scalar framing; no report decisions."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

from .strict_json_pairs import unique_json_object

_SPECIAL = re.compile(r"[\ud800-\udfff\ue000-\uf8ff\U000f0000-\U000ffffd\U00100000-\U0010fffd]")
_JSON_ESCAPE = re.compile(r'\\(?:u[0-9a-fA-F]{4}|["\\/bfnrt])')
_SURROGATE_ESCAPE = "\U000f0800"
_METADATA_SCALAR_MAP = {
    **{point: _SURROGATE_ESCAPE + chr(0xF0000 + point - 0xD800) for point in range(0xD800, 0xE000)},
    ord(_SURROGATE_ESCAPE): _SURROGATE_ESCAPE * 2,
}


def _codepoints(value: object) -> Iterator[int]:
    if isinstance(value, Path):
        value = value.name
    if isinstance(value, str):
        yield from (ord(match.group()) for match in _SPECIAL.finditer(value))
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _codepoints(key)
            yield from _codepoints(item)
    elif isinstance(value, (tuple, list)):
        for item in value:
            yield from _codepoints(item)


def _translate(value: Any, mapping: Mapping[int, int | str]) -> Any:
    if isinstance(value, Path):
        value = value.name
    if isinstance(value, str):
        return value.translate(mapping)
    if isinstance(value, dict):
        return {_translate(k, mapping): _translate(v, mapping) for k, v in value.items()}
    if isinstance(value, (tuple, list)):
        return [_translate(v, mapping) for v in value]
    return value


def _markers(surrogates: list[int], used: set[int]) -> dict[int, int]:
    free = (
        c
        for lo, hi in ((0xE000, 0xF8FF), (0xF0000, 0xFFFFD), (0x100000, 0x10FFFD))
        for c in range(lo, hi + 1)
        if c not in used
    )
    try:
        return {point: next(free) for point in surrogates}
    except StopIteration:
        raise ValueError("Native stored report scalar budget exhausted") from None


def encode_scalars(payload: dict[str, object]) -> dict[str, object]:
    used = set(_codepoints(payload))
    substitutions = _markers(sorted(c for c in used if 0xD800 <= c <= 0xDFFF), used)
    return {
        **_translate(payload, substitutions),
        "scalar_map": {v: k for k, v in substitutions.items()},
        "reserved_scalars": sorted(c for c in used if not 0xD800 <= c <= 0xDFFF),
    }


def metadata_json(value: object) -> str:
    return json.dumps(_translate(value, _METADATA_SCALAR_MAP), ensure_ascii=True, separators=(",", ":"))


def lossless_json_object(raw: str) -> object:
    escaped = {int(m.group()[2:], 16) for m in _JSON_ESCAPE.finditer(raw) if m.group().startswith("\\u")}
    surrogates = sorted(point for point in escaped if 0xD800 <= point <= 0xDFFF)
    if not surrogates:
        return json.loads(raw, object_pairs_hook=unique_json_object)
    used = {ord(match.group()) for match in _SPECIAL.finditer(raw)} | escaped
    markers = _markers(surrogates, used)

    def replace(match: re.Match[str]) -> str:
        escape = match.group()
        if escape.startswith("\\u"):
            point = int(escape[2:], 16)
            if point in markers:
                return chr(markers[point])
        return escape

    decoded = json.loads(_JSON_ESCAPE.sub(replace, raw), object_pairs_hook=unique_json_object)
    return _translate(decoded, {marker: point for point, marker in markers.items()})
