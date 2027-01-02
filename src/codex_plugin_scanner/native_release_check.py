"""Hydration of the native public release-check receipt."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .guard.mdm.runtime_request import runtime_answer
from .native_capability_projection import _encode, decode_report_tree
from .native_report_render import NativeReportUnavailableError, project
from .release_surface_wire import report_wire, server_wire

_FIELDS = {
    "plugin_name",
    "plugin_version",
    "check_passed",
    "check_errors",
    "check_warnings",
    "check_codes",
    "runtimes",
    "skills",
    "commands",
    "agents",
    "hooks",
    "mcp_servers",
}


# The same injective decoder handles all report scalar escapes.
_decode_text = decode_report_tree


def release_check(report: Mapping[str, object]) -> dict[str, Any]:
    result = _decode_text(
        project(
            {"op": "release_check", "report": _encode(report_wire(report))},
            runtime_answer,
        )
    )
    if result == {"error": "too_many_mcp_servers"}:
        raise ValueError("the plugin declares more than 50 MCP servers")
    if not isinstance(result, dict) or result.keys() != _FIELDS:
        raise NativeReportUnavailableError("invalid native release check facts")
    for key in ("plugin_name", "plugin_version"):
        if result[key] is not None and not isinstance(result[key], str):
            raise NativeReportUnavailableError("invalid native release label")
    for key in ("check_passed", "hooks"):
        if type(result[key]) is not bool:
            raise NativeReportUnavailableError("invalid native release flag")
    for key in ("check_errors", "check_warnings", "skills", "commands", "agents"):
        if type(result[key]) is not int or result[key] < 0:
            raise NativeReportUnavailableError("invalid native release count")
    codes = result["check_codes"]
    if (
        not isinstance(codes, list)
        or len(codes) > 50
        or any(not isinstance(code, str) or not code for code in codes)
        or codes != sorted(set(codes))
    ):
        raise NativeReportUnavailableError("invalid native release codes")
    runtimes = result["runtimes"]
    if not isinstance(runtimes, list) or any(
        not isinstance(row, dict)
        or row.keys() != {"runtime", "supported"}
        or not isinstance(row["runtime"], str)
        or type(row["supported"]) is not bool
        for row in runtimes
    ):
        raise NativeReportUnavailableError("invalid native release runtime facts")
    servers = result["mcp_servers"]
    if (
        not isinstance(servers, list)
        or len(servers) > 50
        or any(
            not isinstance(row, dict)
            or row.keys() != {"name", "transport", "command", "package", "host", "env_vars"}
            or not isinstance(row["name"], str)
            or row["transport"] not in ("stdio", "http", "sse")
            or any(
                row[field] is not None and not isinstance(row[field], str) for field in ("command", "package", "host")
            )
            or not isinstance(row["env_vars"], list)
            or any(not isinstance(name, str) for name in row["env_vars"])
            for row in servers
        )
    ):
        raise NativeReportUnavailableError("invalid native release server facts")
    return result


def surface(kind: str, entry: object, name: str = "") -> object:
    if kind == "server" and isinstance(entry, Mapping):
        entry = server_wire(entry)
    return project(
        {
            "op": "release_surface",
            "kind": kind,
            "name": _encode(name),
            "entry": _encode(entry),
        },
        runtime_answer,
    )


def surface_text(kind: str, entry: object, name: str = "") -> str | None:
    value = surface(kind, entry, name)
    if value is not None and not isinstance(value, str):
        raise NativeReportUnavailableError("invalid native release surface text")
    return value


def public_http_hosts(urls: list[str]) -> list[str | None]:
    """Validate public endpoint candidates in bounded native batches."""
    results: list[str | None] = []
    for start in range(0, len(urls), 512):
        batch = urls[start : start + 512]
        value = surface("hosts", batch)
        if (
            not isinstance(value, list)
            or len(value) != len(batch)
            or any(item is not None and not isinstance(item, str) for item in value)
        ):
            raise NativeReportUnavailableError("invalid native release host batch")
        results.extend(value)
    return results
