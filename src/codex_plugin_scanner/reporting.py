"""Structured report formatters for scan results."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import asdict
from datetime import datetime

from .contributor_review import build_contributor_review, contributor_review_lines
from .dependency_declarations import dependency_source_counts
from .guard.mdm.runtime_request import runtime_answer
from .guard_coverage_bridge import (
    COVERAGE_UNSET,
    CoverageInput,
    resolve_coverage_presentation,
)
from .host_formats import host_format_lines
from .models import GRADE_LABELS, Finding, ScanResult, Severity
from .models import should_fail_for_severity as should_fail_for_severity
from .native_capability_projection import _encode, decode_report_tree, project_ordered_report, project_report
from .native_report_render import NativeReportUnavailableError, project
from .release_diff import build_release_diff
from .report_finding_projection import (
    serialize_scan_trust as serialize_scan_trust,
)
from .rules import get_rule_docs_url
from .rules.native_guidance import project_guidance
from .sarif_projection import NativeSarifProjectionError, project_sarif
from .universal_result import build_universal_result
from .verification import VerificationResult, build_verification_payload
from .version import __version__


def build_json_payload(
    result: ScanResult,
    *,
    profile: str = "default",
    policy_pass: bool = True,
    verify_pass: bool | None = None,
    raw_score: int | None = None,
    effective_score: int | None = None,
    security_result: ScanResult | None = None,
    source_revision: str | None = None,
    release_version: str | None = None,
    package_digest: str | None = None,
    verification: VerificationResult | None = None,
    previous_capability_snapshot: dict[str, object] | None = None,
    release_baseline: dict[str, object] | None = None,
    now: datetime | None = None,
    evidence_max_age_hours: Mapping[str, int] | None = None,
    coverage_presentation: CoverageInput = COVERAGE_UNSET,
    _project_public_guidance: bool = True,
) -> dict[str, object]:
    """Convert a scan result into a JSON-serializable payload."""

    findings = (
        *result.findings,
        *(f for category in result.categories for check in category.checks for f in check.findings),
    )
    guidance = _guide_facts(findings) if _project_public_guidance else {}
    resolved_verify_pass = (
        verification.verify_pass if verification is not None and verify_pass is None else verify_pass is not False
    )
    verification_payload = build_verification_payload(verification) if verification is not None else None
    universal = build_universal_result(
        result,
        profile=profile,
        policy_pass=policy_pass,
        verify_pass=resolved_verify_pass,
        raw_score=result.score if raw_score is None else raw_score,
        effective_score=result.score if effective_score is None else effective_score,
        security_result=security_result,
        source_revision=source_revision,
        release_version=release_version,
        package_digest=package_digest,
        verification=verification_payload,
        previous_capability_snapshot=previous_capability_snapshot,
        now=now,
        evidence_max_age_hours=evidence_max_age_hours,
    )
    guard_coverage = resolve_coverage_presentation(result, coverage_presentation)
    projected = project_ordered_report(
        {
            "op": "report_json_ordered",
            "has_release_baseline": release_baseline is not None,
            "result": _report_facts(result),
            "guidance": guidance,
            "profile": profile,
            "policy_pass": policy_pass,
            "verify_pass": resolved_verify_pass,
            "raw_score": raw_score,
            "effective_score": effective_score,
            "contributor_review": build_contributor_review(result),
            "tool_version": __version__,
            "grade_label": GRADE_LABELS.get(result.grade, "Unknown"),
            "universal": universal,
            "verification": verification_payload,
            "verification_payload": verification_payload,
            "guard_coverage": guard_coverage.bridge if guard_coverage is not None else None,
        },
        runtime_answer,
    )
    if not isinstance(projected, dict) or projected.get("schema_version") != "scan-result.v1":
        raise NativeReportUnavailableError("native_scanner_report_render_unavailable")
    if release_baseline is not None:
        # The native ordered renderer reserves the historical slot before repository
        # fields and guard coverage. Updating it must never append a new key.
        if "releaseDiff" not in projected or projected["releaseDiff"] is not None:
            raise NativeReportUnavailableError("native_scanner_report_release_slot_unavailable")
        projected["releaseDiff"] = build_release_diff(projected, release_baseline)
    return projected


def _summary_facts(result: ScanResult) -> dict[str, object]:
    return {
        "plugin_name": result.plugin_name,
        "plugin_dir": result.plugin_dir,
        "score": result.score,
        "grade": result.grade,
        "timestamp": result.timestamp,
        "severity_counts": result.severity_counts,
        "trust_report": asdict(result.trust_report) if result.trust_report is not None else None,
        "integrations": [asdict(i) for i in result.integrations],
    }


def _report_facts(result: ScanResult) -> dict[str, object]:
    """Capture only fields already used by the public report."""
    return {
        **_summary_facts(result),
        "scope": result.scope,
        "ecosystems": list(result.ecosystems),
        "packages": [
            {
                "ecosystem": package.ecosystem,
                "package_kind": package.package_kind,
                "root_path": package.root_path,
                "manifest_path": package.manifest_path,
                "name": package.name,
                "version": package.version,
                "host_format": package.host_format,
            }
            for package in result.packages
        ],
        "categories": [
            {
                "name": category.name,
                "checks": [
                    {
                        "name": check.name,
                        "passed": check.passed,
                        "points": check.points,
                        "max_points": check.max_points,
                        "message": check.message,
                        "findings": [_fact(f) for f in check.findings],
                    }
                    for check in category.checks
                ],
            }
            for category in result.categories
        ],
        "findings": [_fact(f) for f in result.findings],
        "marketplace_file": result.marketplace_file,
        "plugin_results": [_summary_facts(p) for p in result.plugin_results],
        "skipped_targets": [asdict(s) for s in result.skipped_targets],
    }


def format_json(
    result: ScanResult,
    *,
    profile: str = "default",
    policy_pass: bool = True,
    verify_pass: bool = True,
    raw_score: int | None = None,
    effective_score: int | None = None,
    security_result: ScanResult | None = None,
    source_revision: str | None = None,
    release_version: str | None = None,
    package_digest: str | None = None,
    verification: VerificationResult | None = None,
    previous_capability_snapshot: dict[str, object] | None = None,
    release_baseline: dict[str, object] | None = None,
    evidence_max_age_hours: Mapping[str, int] | None = None,
) -> str:
    """Render a scan result as indented JSON."""

    return json.dumps(
        build_json_payload(
            result,
            profile=profile,
            policy_pass=policy_pass,
            verify_pass=verify_pass,
            raw_score=raw_score,
            effective_score=effective_score,
            security_result=security_result,
            source_revision=source_revision,
            release_version=release_version,
            package_digest=package_digest,
            verification=verification,
            previous_capability_snapshot=previous_capability_snapshot,
            release_baseline=release_baseline,
            evidence_max_age_hours=evidence_max_age_hours,
        ),
        indent=2,
    )


def _guide_facts(findings: tuple[Finding, ...]) -> dict[str, object]:
    return {rule: dict(guide._asdict()) for rule, guide in project_guidance(f.rule_id for f in findings).items()}


def _fact(finding: Finding) -> dict[str, object]:
    return {**asdict(finding), "docs": get_rule_docs_url(finding.rule_id)}


def format_markdown(result: ScanResult, *, coverage_presentation: CoverageInput = COVERAGE_UNSET) -> str:
    """Render a scan result as Markdown using the native report renderer."""
    coverage = resolve_coverage_presentation(result, coverage_presentation)
    guide = _guide_facts(result.findings)
    body: dict[str, object] = {
        "op": "markdown",
        "scope": result.scope,
        "plugin_dir": result.plugin_dir,
        "score": result.score,
        "grade": result.grade,
        "grade_label": GRADE_LABELS.get(result.grade, "Unknown"),
        "trust_total": str(result.trust_report.total if result.trust_report else 0.0),
        "ecosystems": list(result.ecosystems),
        "severity_counts": [
            [severity.value.title(), result.severity_counts.get(severity.value, 0)] for severity in Severity
        ],
        "host_lines": host_format_lines([(p.ecosystem, p.host_format) for p in result.packages if p.host_format]),
        "dependency_sources": dependency_source_counts(result),
        "plugins": [
            {
                "name": p.plugin_name,
                "dir": p.plugin_dir,
                "score": p.score,
                "grade": p.grade,
                "trust_total": str(p.trust_report.total if p.trust_report else 0.0),
            }
            for p in result.plugin_results
        ],
        "skipped": [asdict(s) for s in result.skipped_targets],
        "categories": [asdict(c) for c in result.categories],
        "findings": [_fact(f) for f in result.findings],
        "guidance": guide,
        "trust_domains": [
            {
                "label": d.label,
                "spec_id": d.spec_id,
                "score": str(d.score),
                "adapters": [{"label": a.label, "score": str(a.score), "weight": str(a.weight)} for a in d.adapters],
            }
            for d in result.trust_report.domains
        ]
        if result.trust_report
        else [],
        "integrations": [asdict(i) for i in result.integrations],
        "coverage": coverage.markdown if coverage is not None else None,
        "contributor_review": contributor_review_lines(result.findings),
    }
    rendered = project_report(body, runtime_answer)
    if not isinstance(rendered, str):
        raise NativeReportUnavailableError("native_scanner_report_render_unavailable")
    return rendered


def format_sarif(result: ScanResult) -> str:
    """Render complete native SARIF while preserving historical JSON order."""
    ordered, winners = project_sarif(result.findings)
    body: dict[str, object] = {
        "op": "sarif_report",
        "scope": result.scope,
        "tool_version": __version__,
        "findings": [_fact(f) for f in result.findings],
        "guidance": _guide_facts(result.findings),
        "ordered": ordered,
        "winners": sorted(winners),
    }
    try:
        encoded = _encode(body)
        if not isinstance(encoded, dict):
            raise NativeReportUnavailableError("invalid native SARIF request")
        rendered = project(encoded, runtime_answer)
        if not isinstance(rendered, str):
            raise NativeReportUnavailableError("native_scanner_report_render_unavailable")
        return json.dumps(decode_report_tree(json.loads(rendered)), indent=2)
    except (NativeReportUnavailableError, ValueError, TypeError) as error:
        raise NativeSarifProjectionError("Native SARIF projection unavailable; no SARIF report was written.") from error
