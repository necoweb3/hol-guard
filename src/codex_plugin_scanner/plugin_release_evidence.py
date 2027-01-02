"""Evidence contract for the HOL Plugin Release workflow.

A release run records what the plugin at one commit ships and how it scanned:
the scanner result, the Plugin Kit check summary, the runtimes the Kit can
package it for, and the plugin's permission surface (its MCP servers, the
hosts they reach, the environment variables they read, and whether it ships
hooks). HOL compares the surface with the previous release to show what
changed. When the release declares packages, the evidence also records the
digest and size of its CycloneDX SBOM, which binds that file to the
attestation.

Scanner findings, file contents, prompts, credentials, environment variable
values, header values and actor identity are never included.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Literal, TypedDict, cast

from .native_release_check import release_check, surface, surface_text
from .plugin_release_sbom import SbomSummary
from .score_registry import validate_score_dimensions

SCHEMA_VERSION = "plugin-release/v1"
CLAIM = (
    "This commit was scanned by HOL Guard and checked by the HOL Plugin Kit under the recorded "
    "versions, and the evidence carries a GitHub-signed provenance attestation. It does not mean "
    "vulnerability-free, and packaged runtimes were not load-tested."
)
_REPOSITORY_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_SHA_RE = re.compile(r"^[a-f0-9]{40}$")
_SEVERITIES = frozenset({"none", "info", "low", "medium", "high", "critical"})

Visibility = Literal["public", "private"]


@dataclass(frozen=True)
class McpServerSurface:
    name: str
    transport: Literal["stdio", "http", "sse"]
    command: str | None
    package: str | None
    host: str | None
    env_vars: tuple[str, ...]


@dataclass(frozen=True)
class RuntimeSupport:
    runtime: str
    supported: bool


class PluginReleasePublicFacts(TypedDict):
    """The exact, already-projected fields shared by both evidence composers."""

    repository: str
    commit_sha: str
    ref: str
    workflow_run_id: str
    guard_version: str
    plugin_name: str | None
    plugin_version: str | None
    scan_profile: str
    score: int
    grade: str
    max_severity: str
    findings_total: int
    check_passed: bool
    check_errors: int
    check_warnings: int
    check_codes: tuple[str, ...]
    runtimes: tuple[RuntimeSupport, ...]
    skills: int
    commands: int
    agents: int
    hooks: bool
    mcp_servers: tuple[McpServerSurface, ...]
    generated_at: str
    visibility: Visibility
    weighted_score: int | None
    score_dimensions: dict[str, dict[str, int | str]] | None


@dataclass(frozen=True)
class PluginReleaseEvidence:
    schema_version: Literal["plugin-release/v1"]
    repository: str
    commit_sha: str
    ref: str
    workflow_run_id: str
    guard_version: str
    plugin_name: str | None
    plugin_version: str | None
    scan_profile: str
    score: int
    grade: str
    max_severity: str
    findings_total: int
    check_passed: bool
    check_errors: int
    check_warnings: int
    check_codes: tuple[str, ...]
    runtimes: tuple[RuntimeSupport, ...]
    skills: int
    commands: int
    agents: int
    hooks: bool
    mcp_servers: tuple[McpServerSurface, ...]
    generated_at: str
    visibility: Visibility
    claim: str
    sensitive_content_included: Literal[False]
    sbom: SbomSummary | None = None
    weighted_score: int | None = None
    score_dimensions: dict[str, dict[str, int | str]] | None = None


def _validated_score_dimensions(
    score_dimensions: Mapping[str, object] | None,
) -> dict[str, dict[str, int | str]] | None:
    return validate_score_dimensions(score_dimensions)


def launcher_identity(name: str, server: Mapping[str, object]) -> str | None:
    """Bind only declared package coordinates, never arbitrary arguments."""
    return surface_text("launcher", server, name)


def registry_launch_identity(entry: Mapping[str, object]) -> str | None:
    return surface_text("registry", entry)


def server_binding(name: str, entry: Mapping[str, object]) -> str | None:
    return surface_text("binding", entry, name)


def public_http_host(url: object) -> str | None:
    return surface_text("host", url)


def _server_surface(value: object) -> McpServerSurface:
    if (
        not isinstance(value, dict)
        or value.keys() != {"name", "transport", "command", "package", "host", "env_vars"}
        or not isinstance(value["name"], str)
        or value["transport"] not in ("stdio", "http", "sse")
        or not isinstance(value["env_vars"], list)
        or not all(isinstance(name, str) for name in value["env_vars"])
        or any(
            value[field] is not None and not isinstance(value[field], str) for field in ("command", "package", "host")
        )
    ):
        raise ValueError("invalid native server surface")
    return McpServerSurface(
        value["name"],
        cast(Literal["stdio", "http", "sse"], value["transport"]),
        cast(str | None, value["command"]),
        cast(str | None, value["package"]),
        cast(str | None, value["host"]),
        tuple(value["env_vars"]),
    )


def mcp_server_surface(name: str, server: Mapping[str, object]) -> McpServerSurface:
    return _server_surface(surface("server", server, name))


def project_plugin_release_public_facts(
    *,
    repository: str,
    commit_sha: str,
    ref: str,
    workflow_run_id: str,
    guard_version: str,
    scan_profile: str,
    score: int,
    grade: str,
    max_severity: str,
    findings_total: int,
    check_report: Mapping[str, object],
    visibility: Visibility,
    generated_at: datetime | None = None,
    weighted_score: int | None = None,
    score_dimensions: Mapping[str, object] | None = None,
) -> PluginReleasePublicFacts:
    """Reduce check output to existing public release fields; no raw input leaves this function."""

    if not _REPOSITORY_RE.fullmatch(repository):
        raise ValueError("repository must be owner/name")
    if not _SHA_RE.fullmatch(commit_sha):
        raise ValueError("commit_sha must be a lowercase 40-character git SHA")
    if not ref or len(ref) > 255:
        raise ValueError("ref is invalid")
    if not workflow_run_id.isdigit() or len(workflow_run_id) > 32:
        raise ValueError("workflow_run_id must be numeric")
    if not guard_version or len(guard_version) > 64:
        raise ValueError("guard_version is invalid")
    if not scan_profile or len(scan_profile) > 64:
        raise ValueError("scan_profile is invalid")
    if isinstance(score, bool) or not isinstance(score, int) or not 0 <= score <= 100:
        raise ValueError("score must be an integer from 0 to 100")
    if weighted_score is not None and (
        isinstance(weighted_score, bool) or not isinstance(weighted_score, int) or not 0 <= weighted_score <= 100
    ):
        raise ValueError("weighted_score must be an integer from 0 to 100")
    if not grade or len(grade) > 8:
        raise ValueError("grade is invalid")
    if max_severity not in _SEVERITIES:
        raise ValueError("max_severity is invalid")
    if isinstance(findings_total, bool) or not isinstance(findings_total, int) or findings_total < 0:
        raise ValueError("findings_total must be a non-negative integer")
    if visibility not in {"public", "private"}:
        raise ValueError("visibility must be public or private")
    observed = generated_at or datetime.now(timezone.utc)
    if observed.tzinfo is None:
        raise ValueError("generated_at must be timezone-aware")

    native = release_check(check_report)
    runtimes = tuple(RuntimeSupport(**row) for row in native["runtimes"])
    servers = tuple(_server_surface(row) for row in native["mcp_servers"])

    return PluginReleasePublicFacts(
        repository=repository,
        commit_sha=commit_sha,
        ref=ref,
        workflow_run_id=workflow_run_id,
        guard_version=guard_version,
        plugin_name=native["plugin_name"],
        plugin_version=native["plugin_version"],
        scan_profile=scan_profile,
        score=score,
        grade=grade,
        max_severity=max_severity,
        findings_total=findings_total,
        check_passed=native["check_passed"],
        check_errors=native["check_errors"],
        check_warnings=native["check_warnings"],
        check_codes=tuple(native["check_codes"]),
        runtimes=runtimes,
        skills=native["skills"],
        commands=native["commands"],
        agents=native["agents"],
        hooks=native["hooks"],
        mcp_servers=servers,
        generated_at=observed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
        visibility=visibility,
        weighted_score=weighted_score,
        score_dimensions=_validated_score_dimensions(score_dimensions),
    )


def build_plugin_release_evidence(
    *,
    repository: str,
    commit_sha: str,
    ref: str,
    workflow_run_id: str,
    guard_version: str,
    scan_profile: str,
    score: int,
    grade: str,
    max_severity: str,
    findings_total: int,
    check_report: Mapping[str, object],
    visibility: Visibility,
    generated_at: datetime | None = None,
    weighted_score: int | None = None,
    score_dimensions: Mapping[str, object] | None = None,
) -> PluginReleaseEvidence:
    """Build evidence with the existing public Python compatibility API."""

    facts = project_plugin_release_public_facts(
        repository=repository,
        commit_sha=commit_sha,
        ref=ref,
        workflow_run_id=workflow_run_id,
        guard_version=guard_version,
        scan_profile=scan_profile,
        score=score,
        grade=grade,
        max_severity=max_severity,
        findings_total=findings_total,
        check_report=check_report,
        visibility=visibility,
        generated_at=generated_at,
        weighted_score=weighted_score,
        score_dimensions=score_dimensions,
    )
    return PluginReleaseEvidence(
        schema_version=SCHEMA_VERSION,
        claim=CLAIM,
        sensitive_content_included=False,
        **facts,
    )


def plugin_release_evidence_dict(evidence: PluginReleaseEvidence) -> dict[str, object]:
    document = asdict(evidence)
    if document["sbom"] is None:
        # Evidence without an SBOM keeps the exact bytes, and digest, it had before the field existed.
        del document["sbom"]
    if document["weighted_score"] is None:
        del document["weighted_score"]
    if document["score_dimensions"] is None:
        del document["score_dimensions"]
    return document


def _compose_evidence(evidence: PluginReleaseEvidence):
    from .native_plugin_release_evidence import compose_required

    # Supply typed public fields; retain the dataclass API without a second
    # Python evidence composer. Native validation checks every field.
    facts = {key: getattr(evidence, key) for key in PluginReleasePublicFacts.__required_keys__}
    if (
        evidence.schema_version != SCHEMA_VERSION
        or evidence.claim != CLAIM
        or evidence.sensitive_content_included is not False
    ):
        raise ValueError("invalid release evidence contract")
    return compose_required(facts, evidence.sbom)


def plugin_release_evidence_json(evidence: PluginReleaseEvidence) -> str:
    return _compose_evidence(evidence).body


def plugin_release_evidence_sha256(evidence: PluginReleaseEvidence) -> str:
    return _compose_evidence(evidence).sha256
