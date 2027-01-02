"""Bind tool aliases to each skill in the measured snapshot, before label aggregation."""

from __future__ import annotations

import re

from .capabilities import CAPABILITY_MANIFEST_KEYS
from .capability_snapshot import json_hash
from .guard.mdm.runtime_request import runtime_answer
from .native_capability_projection import _encode_manifest
from .native_report_render import NativeReportUnavailableError, project
from .skill_frontmatter import parse_skill_metadata

_TOOL_DECLARATIONS = frozenset({"tools", "tool", "tool_names", "toolNames", "allowed-tools"})
_URL_KEY = re.compile(r"(?:endpoint|host|origin|url|uri|remote|server)", re.I)


def _tool_key(key: str) -> bool:
    return key in _TOOL_DECLARATIONS or key.lower().endswith("tools")


def _tools(fields: dict[str, object], depth: int, budget: list[int]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in fields.items():
        budget[0] -= 1 + len(key)
        if budget[0] < 0:
            raise ValueError
        if _tool_key(key):
            names = value if isinstance(value, list) else [value]
            for name in names:
                if not isinstance(name, str) or not name.strip():
                    raise ValueError
                budget[0] -= len(name)
                if budget[0] < 0:
                    raise ValueError
            result[key] = names
        elif key == "capabilities":
            if not isinstance(value, dict) or depth >= 4:
                raise ValueError
            # The scanner records every named capability, not only tools.
            # Unmeasured capabilities cannot support a no-change receipt.
            if not all(_tool_key(name) for name in value):
                raise ValueError
            if nested := _tools(value, depth + 1, budget):
                result[key] = nested
        elif key in {"mcpServers", "servers", "packages", "remotes"}:
            if depth >= 4 or not isinstance(value, (list, dict)):
                raise ValueError
            children = value.items() if isinstance(value, dict) else enumerate(value)
            owners = {}
            for owner, child in children:
                budget[0] -= 1 + len(str(owner))
                if budget[0] < 0 or not isinstance(child, dict):
                    raise ValueError
                # Package coordinates are not part of this per-skill tool hash.
                # Even incomplete or malformed coordinates can identify a different package.
                if key == "packages" and any(name in child for name in ("registryType", "identifier", "version")):
                    raise ValueError
                # These containers are also network destination declarations.
                # The scanner recognizes URL-shaped keys inside their mappings.
                if key in {"servers", "remotes"} and any(
                    _URL_KEY.search(name) and not _tool_key(name) for name in child
                ):
                    raise ValueError
                nested = _tools(child, depth + 1, budget)
                if nested:
                    owners[owner] = nested
                else:
                    # The scanner records named integrations even without tools.
                    # Their per-skill identity is not measured by this hash.
                    raise ValueError
            if owners:
                result[key] = owners
        elif key in CAPABILITY_MANIFEST_KEYS or key == "httpUrl":
            # Explicitly disabled or empty list fields contribute no scanner labels.
            # Do not treat arbitrary redacted values or named capabilities as inert.
            if key == "httpUrl" or not (value is False or (isinstance(value, list) and not value)):
                raise ValueError
    return result


def _measured_labels_only(fields: dict[str, object]) -> bool:
    """Use the scanner's own bounded label extraction, never a second classifier."""
    # The native scanner extracts untruncated labels from this one manifest
    # and checks its own traversal budget, not the bounded public snapshot.
    try:
        answer = project({"op": "skill_measured_tools", "manifest": _encode_manifest(fields)}, runtime_answer)
    except (NativeReportUnavailableError, RecursionError):
        return False
    return answer is True


def skill_tools(snapshot: str) -> str | None:
    parts = iter(snapshot.removesuffix("\0").split("\0"))
    declarations = {}
    for path, body in zip(parts, parts, strict=True):
        binary = path.startswith((":b:", ":X:"))
        if binary or path.startswith(":x:"):
            path = path[3:]
        if path.rsplit("/", 1)[-1] != "SKILL.md":
            continue
        if binary:
            body = bytes.fromhex(body).decode("utf-8")
        fields = parse_skill_metadata(body, verify=True)
        if fields is None:
            raise ValueError
        if "allowed-tools" in fields and not isinstance(fields["allowed-tools"], str):
            raise ValueError
        tools = _tools(fields, 0, [32768])
        if not _measured_labels_only(fields):
            raise ValueError
        if tools:
            declarations[path] = tools
    return json_hash(declarations) if declarations else None
