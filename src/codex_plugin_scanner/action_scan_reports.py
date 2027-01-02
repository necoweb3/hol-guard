"""Render shareable scan reports for GitHub Actions."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from contextlib import suppress
from copy import deepcopy
from dataclasses import replace
from pathlib import Path, PurePath, PurePosixPath, PureWindowsPath
from typing import cast

from .action_report_native import NativeActionReportError, native_locations
from .artifact_graph import ArtifactGraphUnavailableError
from .cli_ui import build_plain_text
from .guard.mdm.runtime_request import runtime_answer
from .guard_coverage_bridge import (
    COVERAGE_UNSET,
    CoverageInput,
    resolve_coverage_presentation,
)
from .models import Finding, ScanResult
from .native_capability_projection import _encode
from .native_report_render import (
    NativeReportUnavailableError,
    decode_codepoints,
    project,
)
from .release_diff import build_release_diff
from .reporting import build_json_payload, format_markdown, format_sarif
from .rules.native_guidance import NativeRuleGuidanceError
from .safe_output import write_text_atomic_no_follow
from .sarif_projection import NativeSarifProjectionError

_WITHHELD_LOCATION = "[outside scan]"
_SCAN_ROOT = PurePath(".")


def _path_points(points: object) -> str:
    return decode_codepoints(points, NativeActionReportError("invalid native report path"))


def _apply_path_edits(report: dict[str, object], edits: object, *, comparison: bool = False) -> dict[str, object]:
    result = deepcopy(report)
    if not isinstance(edits, list):
        raise NativeActionReportError("invalid native report edits")
    for edit in edits:
        if not isinstance(edit, list) or len(edit) != 3 or not isinstance(edit[0], list):
            raise NativeActionReportError("invalid native report edit")
        coordinate, operation, value = edit
        keys = [p if type(p) is int else _path_points(p) for p in coordinate]
        if not keys or keys[-1] not in {
            "pluginDir",
            "rootPath",
            "filePath",
            "manifestPath",
            "marketplaceFile",
            "sourcePath",
            "name",
        }:
            raise NativeActionReportError("invalid native report edit target")
        if comparison:
            if keys[:2] != ["universal", "findings"] or "universal" in keys[2:]:
                raise NativeActionReportError("invalid native comparison edit")
        elif "universal" in keys:
            raise NativeActionReportError("cannot edit source-bound evidence")
        parent: object = result
        for key in keys[:-1]:
            if isinstance(parent, dict) and isinstance(key, str):
                parent = parent.get(key)
            elif isinstance(parent, list) and type(key) is int and 0 <= key < len(parent):
                parent = cast(list[object], parent)[key]
            else:
                raise NativeActionReportError("invalid native report edit path")
        if not isinstance(parent, dict) or keys[-1] not in parent:
            raise NativeActionReportError("invalid native report edit path")
        if operation == "delete" and keys[-2:] == ["evidenceLocation", "filePath"]:
            del parent[keys[-1]]
        elif operation == "set":
            parent[keys[-1]] = None if value is None else _path_points(value)
        else:
            raise NativeActionReportError("invalid native report edit")
    return result


def _portable_payload(
    report: dict[str, object], root: PurePath, *, with_diff: bool
) -> tuple[dict[str, object], dict[str, object]]:
    request: dict[str, object] = {
        "op": "action_portable",
        "report": _encode(report),
        "with_diff": with_diff,
    }
    try:
        paths = project(request, runtime_answer)
        if not isinstance(paths, list):
            raise NativeActionReportError("invalid native report paths")
        locations = native_locations((_path_points(path) for path in paths), root)
        request["locations"] = _encode(
            [
                (
                    path,
                    item.relative,
                    Path(item.relative).name if item.relative and item.relative != "." else None,
                )
                for path, item in locations.items()
            ]
        )
        edits = project(request, runtime_answer)
        if not isinstance(edits, dict) or edits.keys() != {"main", "comparison"}:
            raise NativeActionReportError("invalid native report projection")
        portable = _apply_path_edits(report, edits["main"])
        return portable, _apply_path_edits(portable, edits["comparison"], comparison=True) if with_diff else portable
    except (
        NativeReportUnavailableError,
        ValueError,
        IndexError,
        KeyError,
        TypeError,
    ) as error:
        raise NativeActionReportError(str(error)) from None


def build_action_scan_payload(
    result: ScanResult,
    *,
    profile: str,
    policy_pass: bool,
    raw_score: int,
    release_baseline: dict[str, object] | None = None,
    coverage_presentation: CoverageInput = COVERAGE_UNSET,
    _project_public_guidance: bool = True,
) -> dict[str, object]:
    try:
        payload = build_json_payload(
            result,
            profile=profile,
            policy_pass=policy_pass,
            raw_score=raw_score,
            coverage_presentation=coverage_presentation,
            _project_public_guidance=_project_public_guidance,
        )
    except (NativeRuleGuidanceError, ArtifactGraphUnavailableError) as error:
        raise NativeActionReportError(str(error)) from None
    root = Path(result.plugin_dir)
    portable, comparison = _portable_payload(payload, root, with_diff=release_baseline is not None)
    if release_baseline is not None:
        previous_root = release_baseline.get("pluginDir")
        previous_root = previous_root if isinstance(previous_root, str) else "."
        windows_root = PureWindowsPath(previous_root)
        baseline_root = windows_root if windows_root.drive else PurePosixPath(previous_root)
        _, baseline = _portable_payload(release_baseline, baseline_root, with_diff=True)
        portable["releaseDiff"] = build_release_diff(comparison, baseline)
    return portable


def _portable_findings(
    result: ScanResult,
    lookup: Callable[[str | None], str | None],
    prefix: PurePath = _SCAN_ROOT,
) -> tuple[Finding, ...]:
    findings = []
    for finding in result.findings:
        location = lookup(finding.file_path)
        findings.append(replace(finding, file_path=(prefix / location).as_posix() if location else None))
    return tuple(findings)


def _workspace_prefix(root: Path, workspace: str) -> PurePath:
    prefix = _SCAN_ROOT
    if workspace:
        # Targets outside the checkout keep scan-relative locations.
        with suppress(OSError, RuntimeError, ValueError):
            checkout = Path(workspace).resolve()
            if checkout.parent != checkout:
                prefix = root.relative_to(checkout)
    return prefix


def action_report_findings(result: ScanResult, workspace: str = "") -> tuple[Finding, ...]:
    annotations, _ = _project_findings(result, workspace, annotations=True, sarif=False)
    return annotations


def _project_findings(
    result: ScanResult, workspace: str, *, annotations: bool, sarif: bool
) -> tuple[tuple[Finding, ...], tuple[Finding, ...]]:
    root = Path(result.plugin_dir)
    prefix = _workspace_prefix(root, workspace)
    paths = (finding.file_path for finding in result.findings)
    locations = native_locations(paths, root, uri_prefix=prefix.parts if sarif else (), include_uri=sarif)
    raw = _portable_findings(result, lambda path: locations[path].relative, prefix) if annotations else ()
    encoded = (
        tuple(replace(finding, file_path=locations[finding.file_path].uri) for finding in result.findings)
        if sarif
        else ()
    )
    return raw, encoded


def _scan_paths(result: ScanResult) -> Iterator[str | None]:
    yield result.plugin_dir
    yield result.marketplace_file
    yield from (finding.file_path for finding in result.findings)
    for child in result.plugin_results:
        yield from _scan_paths(child)
    yield from (target.source_path for target in result.skipped_targets)


def _portable_scan_result(result: ScanResult, lookup: Callable[[str | None], str | None]) -> ScanResult:
    return replace(
        result,
        plugin_dir=lookup(result.plugin_dir) or _WITHHELD_LOCATION,
        marketplace_file=lookup(result.marketplace_file),
        findings=_portable_findings(result, lookup),
        plugin_results=tuple(_portable_scan_result(plugin, lookup) for plugin in result.plugin_results),
        skipped_targets=tuple(
            replace(target, source_path=lookup(target.source_path)) for target in result.skipped_targets
        ),
    )


def render_action_scan_output(
    result: ScanResult,
    *,
    output_format: str,
    profile: str,
    policy_pass: bool,
    raw_score: int,
    release_baseline: dict[str, object] | None = None,
    workspace: str = "",
    sarif_findings: tuple[Finding, ...] | None = None,
    coverage_presentation: CoverageInput = COVERAGE_UNSET,
) -> str:
    if output_format == "json":
        return json.dumps(
            build_action_scan_payload(
                result,
                profile=profile,
                policy_pass=policy_pass,
                raw_score=raw_score,
                release_baseline=release_baseline,
                coverage_presentation=coverage_presentation,
            ),
            indent=2,
        )
    if output_format == "sarif":
        if sarif_findings is None:
            _, sarif_findings = _project_findings(result, workspace, annotations=False, sarif=True)

        try:
            return format_sarif(replace(result, findings=sarif_findings))
        except (NativeSarifProjectionError, NativeRuleGuidanceError) as error:
            raise NativeActionReportError(str(error)) from None
    root = Path(result.plugin_dir)
    locations = native_locations(_scan_paths(result), root)
    portable = _portable_scan_result(result, lambda path: locations[path].relative)
    if output_format == "markdown":
        try:
            return format_markdown(portable, coverage_presentation=coverage_presentation)
        except (NativeRuleGuidanceError, ArtifactGraphUnavailableError) as error:
            raise NativeActionReportError(str(error)) from None
    return build_plain_text(portable, coverage_presentation=coverage_presentation)


def prepare_action_scan_reports(
    result: ScanResult,
    *,
    output_format: str,
    profile: str,
    policy_pass: bool,
    raw_score: int,
    release_baseline: dict[str, object] | None,
    workspace: str,
    include_annotations: bool,
    universal_output: str,
    stage_sidecar: Callable[[str], None] | None = None,
    stage_release_line: Callable[[str], None] | None = None,
    coverage_presentation: CoverageInput = COVERAGE_UNSET,
) -> tuple[str, tuple[Finding, ...]]:
    annotations: tuple[Finding, ...] = ()
    sarif_findings = None
    if output_format == "sarif":
        annotations, sarif_findings = _project_findings(result, workspace, annotations=include_annotations, sarif=True)
    elif include_annotations:
        annotations = action_report_findings(result, workspace)
    # Compute once for every report form, including an explicit unavailable result.
    if output_format != "sarif" or universal_output or release_baseline is not None:
        coverage_presentation = resolve_coverage_presentation(result, coverage_presentation)
    # Use the same comparison for the report, summary and review comment.
    release_line = None
    sidecar = ""
    if output_format == "json" or universal_output or release_baseline is not None:
        payload = build_action_scan_payload(
            result,
            profile=profile,
            policy_pass=policy_pass,
            raw_score=raw_score,
            release_baseline=release_baseline,
            coverage_presentation=coverage_presentation,
            _project_public_guidance=output_format == "json" or bool(universal_output),
        )
        if release_baseline is not None:
            diff = payload.get("releaseDiff")
            change = diff.get("scoreChange") if isinstance(diff, dict) and diff.get("comparable") is True else None
            release_line = (
                f"- Score change from supplied baseline: {change:+d} points"
                if type(change) is int and -100 <= change <= 100
                else "- Score change from supplied baseline: unavailable"
            )
        if output_format == "json" or universal_output:
            sidecar = json.dumps(payload, indent=2)
    if output_format == "json":
        rendered = sidecar
    else:
        rendered = render_action_scan_output(
            result,
            output_format=output_format,
            profile=profile,
            policy_pass=policy_pass,
            raw_score=raw_score,
            workspace=workspace,
            sarif_findings=sarif_findings,
            coverage_presentation=coverage_presentation,
        )
        if output_format == "markdown" and release_line:
            rendered += f"\n\n{release_line}\n"
    if universal_output:
        if stage_sidecar is None:
            write_text_atomic_no_follow(Path(universal_output), sidecar + "\n")
        else:
            stage_sidecar(sidecar)
    if release_line and stage_release_line:
        stage_release_line(release_line)
    return rendered, annotations
