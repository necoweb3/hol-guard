"""Current release composer transport; only already-public proof fields cross it."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import asdict, dataclass

from .guard.mdm.runtime_request import runtime_answer
from .guard.strict_json_pairs import unique_json_object
from .native_capability_projection import _encode
from .native_report_render import NativeReportUnavailableError, project
from .plugin_release_evidence import CLAIM, SCHEMA_VERSION, McpServerSurface, RuntimeSupport
from .plugin_release_sbom import SbomSummary

_REQUEST_SCHEMA = "guard.plugin-release-public-facts.v1"
_RESULT_SCHEMA = "guard.plugin-release-evidence-result.v1"
_UNAVAILABLE = "native_plugin_release_evidence_unavailable"
_PUBLIC_FIELDS = frozenset(
    {
        "repository",
        "commit_sha",
        "ref",
        "workflow_run_id",
        "guard_version",
        "plugin_name",
        "plugin_version",
        "scan_profile",
        "score",
        "grade",
        "max_severity",
        "findings_total",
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
        "generated_at",
        "visibility",
        "weighted_score",
        "score_dimensions",
    }
)
_OPTIONAL = ("weighted_score", "score_dimensions", "sbom")


class NativePluginReleaseEvidenceError(ValueError):
    """Selected native evidence composer did not return the bound public document."""


@dataclass(frozen=True)
class NativeReleaseDocument:
    body: str
    sha256: str
    check_passed: bool
    weighted_score: int | None
    supported_runtimes: int


def _invalid() -> NativePluginReleaseEvidenceError:
    return NativePluginReleaseEvidenceError(_UNAVAILABLE)


def _public_wire(facts: Mapping[str, object], sbom: SbomSummary | None) -> dict[str, object]:
    # Only the original projector's known public fields. No generic check report,
    # arbitrary object conversion, raw command/args, URLs, headers or scanner payload.
    if set(facts) != _PUBLIC_FIELDS:
        raise _invalid()
    servers, runtimes = facts["mcp_servers"], facts["runtimes"]
    if (
        not isinstance(servers, tuple)
        or any(type(item) is not McpServerSurface for item in servers)
        or not isinstance(runtimes, tuple)
        or any(type(item) is not RuntimeSupport for item in runtimes)
        or (sbom is not None and type(sbom) is not SbomSummary)
    ):
        raise _invalid()
    wire = {"schema": _REQUEST_SCHEMA, **facts}
    wire["mcp_servers"] = [asdict(item) for item in servers]
    wire["runtimes"] = [asdict(item) for item in runtimes]
    wire["sbom"] = None if sbom is None else asdict(sbom)
    for key in _OPTIONAL:
        if wire[key] is None:
            del wire[key]
    return wire


def _serialized(wire: Mapping[str, object]) -> str:
    return json.dumps(wire, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def _reject_noninteger(_value: str) -> object:
    # Every numeric release field is an integer; floats (including exponent
    # overflow) and nonfinite constants are outside the response contract.
    raise _invalid()


def _response_json(text: str) -> object:
    try:
        return json.loads(
            text,
            object_pairs_hook=unique_json_object,
            parse_constant=_reject_noninteger,
            parse_float=_reject_noninteger,
        )
    except NativePluginReleaseEvidenceError:
        raise
    except (TypeError, ValueError, RecursionError) as error:
        raise _invalid() from error


def _bound_document(reply: object, wire: Mapping[str, object], input_text: str) -> NativeReleaseDocument:
    if not isinstance(reply, dict) or set(reply) != {
        "schema",
        "request_sha256",
        "body",
        "sha256",
        "check_passed",
        "weighted_score",
        "supported_runtimes",
    }:
        raise _invalid()
    body, digest = reply["body"], reply["sha256"]
    if (
        reply["schema"] != _RESULT_SCHEMA
        or reply["request_sha256"] != hashlib.sha256(input_text.encode("ascii")).hexdigest()
        or not isinstance(body, str)
        or not body.isascii()
        or not body.endswith("\n")
        or digest != hashlib.sha256(body.encode("ascii")).hexdigest()
    ):
        raise _invalid()
    document = _response_json(body)
    # Only the projected public fields and fixed claim may appear. Verify
    # canonical pretty bytes without using a host-generated body as output.
    expected = {key: value for key, value in wire.items() if key != "schema"}
    expected.update(schema_version=SCHEMA_VERSION, claim=CLAIM, sensitive_content_included=False)
    if not isinstance(document, dict):
        raise _invalid()
    try:
        if _serialized(document) != _serialized(expected):
            raise _invalid()
        if body != json.dumps(document, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + "\n":
            raise _invalid()
    except NativePluginReleaseEvidenceError:
        raise
    except (TypeError, ValueError, RecursionError) as error:
        raise _invalid() from error
    runtimes = wire["runtimes"]
    if not isinstance(runtimes, list) or any(not isinstance(item, dict) for item in runtimes):
        raise _invalid()
    check_passed, weighted, supported = reply["check_passed"], reply["weighted_score"], reply["supported_runtimes"]
    if (
        type(check_passed) is not bool
        or check_passed is not wire["check_passed"]
        or (weighted is not None and type(weighted) is not int)
        or weighted != wire.get("weighted_score")
        or type(supported) is not int
        or supported != sum(item.get("supported") is True for item in runtimes)
    ):
        raise _invalid()
    return NativeReleaseDocument(body, digest, check_passed, weighted, supported)


def compose_required(facts: Mapping[str, object], sbom: SbomSummary | None) -> NativeReleaseDocument:
    """Compose only through the authenticated, request-bound native report route."""
    wire = _public_wire(facts, sbom)
    try:
        input_text = _serialized(wire)
        reply = project({"op": "release_evidence_compose", "facts": _encode(wire)}, runtime_answer)
    except (NativeReportUnavailableError, OSError, RuntimeError, TypeError, ValueError) as error:
        raise _invalid() from error
    return _bound_document(reply, wire, input_text)
