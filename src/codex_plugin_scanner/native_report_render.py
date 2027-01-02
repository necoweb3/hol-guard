"""Transport for verified native report projections, no Python rendering fallback."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections.abc import Callable

from .models import RequiredScanEvidenceUnavailableError

_SCHEMA = "guard.scanner-report-render.v1"
_COMMAND = "scanner-report-render"
_FEATURE = "native-scanner-report-render-v1"
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_MAX_FRAME = 32 * 1024 * 1024
_MAX_RESULT = 64 * 1024 * 1024
_SMALL = 3 * 1024 * 1024
_REPLY = 2 * 1024 * 1024


class NativeReportUnavailableError(RequiredScanEvidenceUnavailableError):
    """A native report did not produce a complete verified projection."""


def decode_codepoints(value: object, error: Exception) -> str:
    if not isinstance(value, list) or any(type(p) is not int or not 0 <= p <= 0x10FFFF for p in value):
        raise error
    return "".join(chr(p) for p in value)


def _fail() -> NativeReportUnavailableError:
    return NativeReportUnavailableError("native_scanner_report_render_unavailable")


def _json(value: object) -> str:
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"))


def project(body: dict[str, object], answer: Callable[..., dict[str, object] | None]) -> object:
    """Collect exact digest-bound pages of a locally authorized report."""
    try:
        text = _json(body)
        data = bytearray()
        total = None
        digest = None
        while True:
            frame = _json({"schema": _SCHEMA, "body": text, "offset": len(data)})
            if len(frame) > _MAX_FRAME:
                raise _fail()
            large = len(frame) > _SMALL
            reply = answer(
                _FEATURE + ("-large" if large else ""),
                _COMMAND + ("-large" if large else ""),
                frame,
                output_limit=_REPLY,
                timeout_seconds=60.0 if large else 10.0,
                bounded_input=True,
                allow_bundled_helper=True,
                reject_duplicate_reply_keys=True,
            )
            if (
                reply is None
                or reply.keys()
                != {
                    "schema",
                    "result",
                    "start",
                    "next",
                    "total",
                    "request_sha256",
                    "result_sha256",
                    "data",
                }
                or reply["schema"] != _SCHEMA
                or reply["result"] != "page"
                or type(reply["start"]) is not int
                or reply["start"] != len(data)
                or type(reply["total"]) is not int
                or not 0 < reply["total"] <= _MAX_RESULT
                or type(reply["next"]) is not int
                or not len(data) < reply["next"] <= reply["total"]
                or reply["request_sha256"] != hashlib.sha256(frame.encode("ascii")).hexdigest()
                or not isinstance(reply["result_sha256"], str)
                or not _HEX.fullmatch(reply["result_sha256"])
                or not isinstance(reply["data"], str)
            ):
                raise _fail()
            if total is None:
                total, digest = reply["total"], reply["result_sha256"]
            elif total != reply["total"] or digest != reply["result_sha256"]:
                raise _fail()
            chunk = base64.b64decode(reply["data"], validate=True)
            if len(chunk) != reply["next"] - len(data):
                raise _fail()
            data.extend(chunk)
            if len(data) == total:
                if hashlib.sha256(data).hexdigest() != digest:
                    raise _fail()
                return json.loads(data, object_pairs_hook=_unique)
    except (ValueError, OSError, TypeError, RecursionError) as error:
        raise _fail() from error


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise _fail()
        result[key] = value
    return result
