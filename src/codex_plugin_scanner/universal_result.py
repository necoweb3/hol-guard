"""Universal, source-bound result metadata shared by scanner consumers."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any, NamedTuple, cast

from .artifact_graph import project_artifact_graph
from .checks.operational_security import DEPENDENCY_LOCKFILE_CHECK
from .dependency_declarations import dependency_source_counts
from .guard.mdm.runtime_request import runtime_answer
from .models import ScanResult
from .native_capability_projection import project_ordered_report, project_report
from .native_report_render import NativeReportUnavailableError
from .scanner_analyzer_availability import analyzer_availability
from .score_registry import RELEASE_SCORE_VERSION, ReleaseFacts, ScoreCoverage, evaluate_security_score
from .version import __version__

UNIVERSAL_RESULT_SCHEMA_VERSION = "universal-scan-result.v1"


def _coverage(result: ScanResult, profile: str) -> ScoreCoverage:
    incomplete_count, analyzer_gaps, analyzer_basis = analyzer_availability(result)
    value = project_ordered_report(
        {
            "op": "coverage_ordered",
            "profile": profile,
            "categories": [
                {
                    "name": category.name,
                    "checks": [
                        {
                            "name": check.name,
                            "applicable": check.applicable,
                            "completed": check.completed,
                            "points": check.points,
                            "max_points": check.max_points,
                        }
                        for check in category.checks
                    ],
                }
                for category in result.categories
            ],
            "integration_count": len(result.integrations),
            "incomplete_count": incomplete_count,
            "analyzer_gaps": analyzer_gaps,
            "analyzer_basis": analyzer_basis,
        },
        runtime_answer,
    )
    if not isinstance(value, dict) or value.keys() != {
        "applicableCheckCount",
        "completedCheckCount",
        "integrationCount",
        "incompleteIntegrationCount",
        "pointsCovered",
        "pointsAvailable",
        "coveragePercent",
        "checkCoveragePercent",
        "coverageFingerprint",
        "analyzerGapCount",
        "analyzerGaps",
    }:
        raise NativeReportUnavailableError("invalid native coverage projection")
    return cast("ScoreCoverage", cast(object, value))


class ScanDecisionMetadata(NamedTuple):
    coverage: ScoreCoverage
    decision: dict[str, object]
    traces: list[Mapping[str, object]]
    runtime_verified: bool
    behavior_incomplete: bool
    discovery_complete: bool
    static_expires_at: str | None
    behavior_expires_at: str | None
    remote_expires_at: str | None


def build_scan_decision_metadata(
    result: ScanResult,
    *,
    profile: str,
    policy_pass: bool,
    verify_pass: bool,
    raw_score: int,
    effective_score: int,
    security_result: ScanResult | None = None,
    source_revision: str | None = None,
    package_digest: str | None = None,
    verification: Mapping[str, object] | None = None,
    now: datetime | None = None,
    evidence_max_age_hours: Mapping[str, int] | None = None,
    release: ReleaseFacts | None = None,
) -> ScanDecisionMetadata:
    """Compute coverage and decision metadata without projecting an artifact graph."""
    decision_result = security_result or result
    coverage = _coverage(decision_result, profile)
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        raise TypeError("evidence comparison requires a timezone-aware now")
    evidence = project_report(
        {
            "op": "decision_evidence",
            "verification": verification,
            "verify_pass": verify_pass,
            "timestamp": result.timestamp,
            "now": now.isoformat(),
            "overrides": evidence_max_age_hours,
        },
        runtime_answer,
    )
    if not isinstance(evidence, dict) or evidence.keys() != {"receipts", "lifetime"}:
        raise NativeReportUnavailableError("invalid native decision evidence")
    receipts, lifetime = evidence["receipts"], evidence["lifetime"]
    if (
        not isinstance(receipts, dict)
        or receipts.keys()
        != {"traces", "runtime_verified", "behavior_incomplete", "discovery_complete", "has_stdio", "has_remote"}
        or not isinstance(receipts["traces"], list)
        or any(not isinstance(trace, dict) for trace in receipts["traces"])
        or any(
            type(receipts[key]) is not bool
            for key in ("runtime_verified", "behavior_incomplete", "discovery_complete", "has_stdio", "has_remote")
        )
        or not isinstance(lifetime, dict)
    ):
        raise NativeReportUnavailableError("invalid native decision receipts")
    if isinstance(lifetime.get("error"), str):
        raise ValueError(lifetime["error"])
    if isinstance(lifetime.get("overflow"), str):
        raise OverflowError(lifetime["overflow"])
    if (
        lifetime.keys() != {"static_expiry", "behavior_expiry", "remote_expiry", "freshness"}
        or lifetime["freshness"] not in ("stale", "unknown", "fresh")
        or any(
            lifetime[key] is not None and not isinstance(lifetime[key], str)
            for key in ("static_expiry", "behavior_expiry", "remote_expiry")
        )
    ):
        raise NativeReportUnavailableError("invalid native evidence lifetime")
    traces = receipts["traces"]
    runtime_verified = receipts["runtime_verified"]
    behavior_incomplete = receipts["behavior_incomplete"]
    discovery_complete = receipts["discovery_complete"]
    static_expires_at = lifetime["static_expiry"]
    behavior_expires_at = lifetime["behavior_expiry"]
    remote_expires_at = lifetime["remote_expiry"]
    freshness = lifetime["freshness"]
    score_decision = evaluate_security_score(
        result,
        security_result=security_result,
        coverage=coverage,
        source_revision=source_revision,
        package_digest=package_digest,
        raw_score=raw_score,
        effective_score=effective_score,
        policy_pass=policy_pass,
        verify_pass=verify_pass and not behavior_incomplete,
        runtime_verified=runtime_verified,
        freshness=freshness,
        release=release,
    )
    return ScanDecisionMetadata(
        coverage,
        score_decision,
        traces,
        runtime_verified,
        behavior_incomplete,
        discovery_complete,
        static_expires_at,
        behavior_expires_at,
        remote_expires_at,
    )


def _checked_dependencies(result: ScanResult) -> bool:
    pending = [result]
    while pending:
        scan = pending.pop()
        pending.extend(scan.plugin_results)
        if any(
            check.name == DEPENDENCY_LOCKFILE_CHECK and check.applicable and check.completed
            for category in scan.categories
            for check in category.checks
        ):
            return True
    return False


def _dimension_evidence(
    entries: list[dict[str, Any]],
    coverage: ScoreCoverage,
    decision: Mapping[str, Any],
    result: ScanResult,
    discovery_complete: bool,
) -> dict[str, dict[str, object]]:
    """Project receipt support through the verified native report helper."""
    projected = project_ordered_report(
        {
            "op": "dimensions_ordered",
            "entries": entries,
            "coverage": coverage,
            "decision": decision,
            "checked_dependencies": _checked_dependencies(result),
            "discovery_complete": discovery_complete,
            "release_score_version": RELEASE_SCORE_VERSION,
        },
        runtime_answer,
    )
    if not isinstance(projected, dict):
        raise NativeReportUnavailableError("native_scanner_report_render_unavailable")
    return projected


def build_universal_result(
    result: ScanResult,
    *,
    profile: str,
    policy_pass: bool,
    verify_pass: bool,
    raw_score: int,
    effective_score: int,
    security_result: ScanResult | None = None,
    source_revision: str | None = None,
    release_version: str | None = None,
    package_digest: str | None = None,
    verification: Mapping[str, object] | None = None,
    previous_capability_snapshot: Mapping[str, object] | None = None,
    now: datetime | None = None,
    evidence_max_age_hours: Mapping[str, int] | None = None,
) -> dict[str, Any]:
    """Build the consumer-facing metadata without exposing local paths or source content."""

    decision_result = security_result or result
    (
        coverage,
        score_decision,
        traces,
        runtime_verified,
        behavior_incomplete,
        discovery_complete,
        static_expires_at,
        behavior_expires_at,
        remote_expires_at,
    ) = build_scan_decision_metadata(
        result,
        profile=profile,
        policy_pass=policy_pass,
        verify_pass=verify_pass,
        raw_score=raw_score,
        effective_score=effective_score,
        security_result=security_result,
        source_revision=source_revision,
        package_digest=package_digest,
        verification=verification,
        now=now,
        evidence_max_age_hours=evidence_max_age_hours,
    )
    artifact_graph, public_declared = project_artifact_graph(result, include_snapshot=not behavior_incomplete)
    projected = project_ordered_report(
        {
            "op": "universal_ordered",
            "scope": result.scope,
            "ecosystems": list(result.ecosystems),
            "has_packages": bool(result.packages),
            "timestamp": result.timestamp,
            "source_revision": source_revision,
            "release_version": release_version,
            "package_digest": package_digest,
            "profile": profile,
            "tool_version": __version__,
            "graph": artifact_graph,
            "public_declared": public_declared,
            "dependency_sources": dependency_source_counts(result),
            "decision_findings": [finding.rule_id for finding in decision_result.findings],
            "coverage": coverage,
            "decision": score_decision,
            "traces": traces,
            "runtime_verified": runtime_verified,
            "behavior_incomplete": behavior_incomplete,
            "discovery_complete": discovery_complete,
            "static_expiry": static_expires_at,
            "behavior_expiry": behavior_expires_at,
            "remote_expiry": remote_expires_at,
            "checked_dependencies": _checked_dependencies(result),
            "release_score_version": RELEASE_SCORE_VERSION,
            "previous": previous_capability_snapshot,
        },
        runtime_answer,
    )
    if not isinstance(projected, dict) or projected.get("schemaVersion") != UNIVERSAL_RESULT_SCHEMA_VERSION:
        raise NativeReportUnavailableError("native_scanner_report_render_unavailable")
    return projected
