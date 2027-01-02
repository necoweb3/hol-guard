"""Minimize the local native release projection's wire to public-name candidates.

The native renderer still validates the actual report contract. This transport
never serializes arbitrary launcher arguments, paths, headers or check output.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from pathlib import PurePosixPath, PureWindowsPath

_IDENTIFIER = re.compile(r"[a-zA-Z0-9_][a-zA-Z0-9_.+-]{0,199}")
_PACKAGE = re.compile(r"(?:@[a-z0-9][a-z0-9._~\-]*/)?[A-Za-z0-9][A-Za-z0-9._~\-]*(?:(?:@|==)[A-Za-z0-9._+~^\-]+)?")
_ENV = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
_TEMPLATE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_CREDENTIAL = re.compile(r"(?:^|[.@/=])(?:gh[pousr]_|github_pat_|npm_|sk[-_]|xox[baprs]-)", re.I)
_SWITCHES = {
    "npx": {"-y", "--yes", "--no-install"},
    "bunx": {"--bun", "--no-install"},
    "uvx": {"--offline", "--isolated", "--no-cache"},
    "pnpx": set(),
}


def _mapping(value: object) -> Mapping[str, object]:
    return value if isinstance(value, Mapping) else {}


def _candidate(value: object, grammar: re.Pattern[str]) -> str | None:
    if not isinstance(value, str) or not grammar.fullmatch(value) or _CREDENTIAL.search(value):
        return None
    return value


def _command(raw: object) -> tuple[str, str | None]:
    if not isinstance(raw, str) or not raw.strip():
        return "", None
    command = raw.strip()
    path = PureWindowsPath(command) if "\\" in command else PurePosixPath(command)
    name = _candidate(path.name, _IDENTIFIER)
    # Invalid but nonempty commands still denote a stdio transport. Keep a
    # harmless nonempty sentinel that the native identifier validator rejects.
    return name or "!", name


def _package_candidates(program: str | None, args: object) -> list[str]:
    if program is None or not isinstance(args, list):
        return []
    switches = _SWITCHES.get(program.lower().removesuffix(".cmd").removesuffix(".exe"))
    if switches is None:
        return []
    prefix: list[str] = []
    for item in args:
        if not isinstance(item, str):
            return []
        if item in switches:
            prefix.append(item)
            continue
        if item == "--":
            # Only the first value after -- can describe a package, not the
            # remaining argument vector.
            index = len(prefix) + 1
            name = _candidate(args[index], _PACKAGE) if index < len(args) else None
            return ["--", name] if name is not None and len(name) <= 200 else []
        name = _candidate(item, _PACKAGE)
        return ["--", name] if name is not None and len(name) <= 200 else []
    return []


def _public_authority(value: object) -> str | None:
    if not isinstance(value, str) or "\\" in value or any(c.isspace() or ord(c) < 32 for c in value):
        return None
    scheme, separator, tail = value.partition("://")
    if not separator or scheme.lower() not in {"http", "https"}:
        return None
    authority = re.split(r"[/#?]", tail, maxsplit=1)[0]
    if "@" in authority or _CREDENTIAL.search(authority):
        return None
    return scheme + "://" + authority


def server_wire(server: Mapping[str, object]) -> dict[str, object]:
    command, program = _command(server.get("command"))
    names = set()
    for value in _mapping(server.get("env")).values():
        if name := _candidate(value, _ENV):
            names.add(name)
    for value in _mapping(server.get("headers")).values():
        if isinstance(value, str):
            names.update(name for name in _TEMPLATE.findall(value) if _candidate(name, _ENV))
    return {
        "command": command,
        "transport": "sse" if server.get("transport") == "sse" else "http",
        "args": _package_candidates(program, server.get("args")),
        "url": None if command else _public_authority(server.get("url")),
        # Preserve possible source-variable names, never their values or
        # original header names. The native validator checks them again.
        "env": {str(index): name for index, name in enumerate(sorted(names))},
    }


def report_wire(report: Mapping[str, object]) -> dict[str, object]:
    plugin = _mapping(report.get("plugin"))
    summary = _mapping(report.get("summary"))
    diagnostics = report.get("diagnostics")
    runtimes = report.get("runtimes")
    servers = {
        name: server_wire(row)
        for name, row in _mapping(plugin.get("mcp_servers")).items()
        if isinstance(name, str) and isinstance(row, Mapping)
    }
    if len(servers) > 50:
        raise ValueError("the plugin declares more than 50 MCP servers")
    counts: dict[str, int] = {}
    for key in ("skills", "commands", "agents"):
        value = plugin.get(key)
        counts[key] = len(value) if isinstance(value, list) else 0
    return {
        "passed": report.get("passed") is True,
        "plugin": {
            "name": plugin.get("name") if isinstance(plugin.get("name"), str) else None,
            "version": plugin.get("version") if isinstance(plugin.get("version"), str) else None,
            **counts,
            "hooks": isinstance(plugin.get("hooks"), str),
            "mcp_servers": servers,
        },
        "summary": {key: summary.get(key) if type(summary.get(key)) is int else None for key in ("errors", "warnings")},
        "diagnostics": [
            {"code": item["code"]}
            for item in (diagnostics if isinstance(diagnostics, Sequence) else ())
            if isinstance(item, Mapping) and isinstance(item.get("code"), str) and item["code"]
        ],
        "runtimes": [
            {
                "runtime": runtime[:64],
                "supported": item.get("supported") is True,
            }
            for item in (runtimes if isinstance(runtimes, Sequence) else ())
            if isinstance(item, Mapping) and isinstance(runtime := item.get("runtime"), str)
        ],
    }
