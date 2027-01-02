"""GitHub Action entry point for scan and submission workflows."""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import sys
from dataclasses import asdict, replace
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError

from . import __version__
from ._scanner_commands import _scan_with_policy
from .action_environment import drop_external_analyzer_credentials
from .action_policy_inputs import read_release_baseline, with_action_policy
from .action_report_native import NativeActionReportError
from .action_scan_reports import action_report_findings, prepare_action_scan_reports
from .action_verify_report import prepare_verify_report
from .checks.deepseek_harness import (
    DSH_VALIDATION_UNAVAILABLE,
    dsh_validation_unavailable,
)
from .config import ConfigError, load_scanner_config
from .contributor_review import (
    NativeContributorReviewUnavailableError,
    contributor_review_lines,
)
from .github_reporting import (
    ScanQualitySignals,
    build_scan_pr_comment_body,
    build_scan_quality_signals,
    build_verify_pr_comment_body,
    load_pull_request_number,
    resolve_pr_comment_config,
    should_manage_pr_comment,
    upsert_pr_comment,
)
from .guard.mdm.runtime_request import runtime_answer
from .guard_coverage_bridge import (
    build_guard_coverage_presentation,
    guard_coverage_markdown_lines,
)
from .hol_ci_report import publish_ci_report, report_folder
from .models import GRADE_LABELS, Finding, max_severity
from .native_capability_projection import _encode
from .native_report_render import (
    NativeReportUnavailableError,
    decode_codepoints,
    project,
)
from .pr_comment_projection import NativePrCommentProjectionError
from .quality_artifact import build_quality_artifact, write_quality_artifact
from .quality_artifact_verification import QualityArtifactProjectionError
from .reporting import should_fail_for_severity
from .rules import get_rule_docs_url, get_rule_safe_example
from .safe_output import write_text_atomic_no_follow
from .scanner_analyzer_availability import NativeAnalyzerAvailabilityError
from .score_registry import NativeScoreDimensionsUnavailableError
from .submission import (
    SubmissionIssue,
    build_submission_issue_body,
    build_submission_issue_title,
    build_submission_payload,
    create_submission_issue,
    find_existing_submission_issue,
    normalize_github_api_base_url,
    resolve_submission_metadata,
)
from .verification import verify_plugin


def _parse_csv(value: str) -> tuple[str, ...]:
    return tuple(item.strip() for item in value.split(",") if item.strip())


def _read_bool_env(name: str, *, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() == "true"


def _read_env(name: str, default: str = "") -> str:
    return os.environ.get(name, default)


def _read_positive_int_env(name: str, *, default: int) -> int:
    raw = _read_env(name, str(default)).strip()
    try:
        value = int(raw)
    except ValueError:
        return default
    return value if value > 0 else default


def _write_outputs(path: str, values: dict[str, str]) -> None:
    with Path(path).open("a", encoding="utf-8") as handle:
        for key, value in values.items():
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key) is None:
                raise ValueError(f"invalid GitHub output name: {key}")
            if "\n" not in value and "\r" not in value:
                handle.write(f"{key}={value}\n")
                continue
            delimiter = f"HOL_GUARD_{secrets.token_hex(16)}"
            while delimiter in value:
                delimiter = f"HOL_GUARD_{secrets.token_hex(16)}"
            handle.write(f"{key}<<{delimiter}\n{value}\n{delimiter}\n")


def _write_step_summary(path: str, lines: tuple[str, ...]) -> None:
    with Path(path).open("a", encoding="utf-8") as handle:
        handle.write("\n".join(lines))
        handle.write("\n")


def _resolve_pr_comment_settings(
    *,
    plugin_dir: str,
    config_path: str,
    trust_repository_policy: bool,
) -> tuple[str, str, int]:
    config = None
    try:
        config = (
            load_scanner_config(Path(plugin_dir).resolve(), config_path or None) if trust_repository_policy else None
        )
    except ConfigError:
        print(
            "Warning: failed to load scanner config for PR comment settings.",
            file=sys.stderr,
        )
    pr_comment = resolve_pr_comment_config(
        default_mode=_read_env("PR_COMMENT", "auto"),
        default_style=_read_env("PR_COMMENT_STYLE", "concise"),
        default_max_findings=_read_positive_int_env(
            "PR_COMMENT_MAX_FINDINGS",
            default=5,
        ),
        configured_mode=config.github_pr_comment if config is not None else None,
        configured_style=config.github_pr_comment_style if config is not None else None,
        configured_max_findings=config.github_pr_comment_max_findings if config is not None else None,
    )
    return pr_comment.mode, pr_comment.style, pr_comment.max_findings


def _build_scan_args(
    *,
    plugin_dir: str,
    profile: str,
    config: str,
    baseline: str,
    min_score: int,
    fail_on_severity: str,
    cisco_scan: str,
    cisco_mcp_scan: str,
    cisco_policy: str,
    trust_repository_policy: bool = True,
    diff_base: str = "",
) -> argparse.Namespace:
    return argparse.Namespace(
        plugin_dir=plugin_dir,
        profile=profile or None,
        config=config or None,
        baseline=baseline or None,
        strict=False,
        diff_base=diff_base or None,
        min_score=min_score,
        fail_on_severity=fail_on_severity,
        cisco_skill_scan=cisco_scan,
        cisco_mcp_scan=cisco_mcp_scan,
        cisco_policy=cisco_policy,
        trust_repository_policy=trust_repository_policy,
    )


def _action_presentation(kind: str, **facts: object) -> object:
    packed = _encode({"op": "action_summary", "kind": kind, **facts})
    if not isinstance(packed, dict):
        raise NativeReportUnavailableError("invalid native Action report facts")
    return project(packed, runtime_answer)


def _action_text(value: object) -> str:
    return decode_codepoints(value, NativeReportUnavailableError("invalid native Action report text"))


def _action_lines(value: object) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise NativeReportUnavailableError("invalid native Action report lines")
    return tuple(_action_text(line) for line in value)


def _lint_facts(finding: Finding) -> dict[str, object]:
    return {
        "rule_id": finding.rule_id,
        "severity": finding.severity.value,
        "category": finding.category,
        "title": finding.title,
        "description": finding.description,
    }


def _summary_findings(findings: tuple[Finding, ...]) -> list[dict[str, object]]:
    guidance = {
        rule: (get_rule_docs_url(rule), get_rule_safe_example(rule))
        for rule in dict.fromkeys(f.rule_id for f in findings)
    }
    return [
        {
            **_lint_facts(f),
            "source": f.source,
            "file_path": f.file_path,
            "line_number": f.line_number,
            "remediation": f.remediation,
            "docs": guidance[f.rule_id][0],
            "example": guidance[f.rule_id][1],
        }
        for f in findings
    ]


def _render_lint_output(result, *, output_format: str, profile: str, policy_pass: bool) -> str:
    return _action_text(
        _action_presentation(
            "lint",
            format=output_format,
            profile=profile,
            policy_pass=policy_pass,
            score=result.score,
            findings=[_lint_facts(f) for f in result.findings],
        )
    )


def _build_findings_summary_lines(findings: tuple[Finding, ...]) -> tuple[str, ...]:
    return _action_lines(_action_presentation("findings", findings=_summary_findings(findings)))


HOL_PLUGINS_CONNECT_URL = "https://hol.org/plugins/connect"
HOL_PLUGINS_PREFLIGHT_URL = "https://hol.org/plugins/preflight"


def _public_repository_for_publish_hint(*, repository: str, server_url: str, event_path: str) -> str:
    """Return the repository name only when the event payload marks it public on github.com."""
    if not repository or not event_path:
        return ""
    if server_url.rstrip("/") != "https://github.com":
        return ""
    try:
        payload = json.loads(Path(event_path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return ""
    if not isinstance(payload, dict):
        return ""
    event_repository = payload.get("repository")
    if not isinstance(event_repository, dict) or event_repository.get("private") is not False:
        return ""
    if event_repository.get("full_name") != repository:
        return ""
    return repository


def _preflight_folder(plugin_dir: str) -> str:
    """Return the scanned folder relative to the repository root, or "" for the root or anything unusual."""
    return report_folder(plugin_dir)


def _build_publish_hint_lines(repository: str, plugin_dir: str = "") -> list[str]:
    folder = _preflight_folder(plugin_dir)
    repository.encode("utf-8")
    folder.encode("utf-8")
    return list(_action_lines(_action_presentation("hint", repository=repository, folder=folder)))


def _build_step_summary_lines(
    *,
    mode: str,
    score: str,
    grade: str,
    grade_label: str,
    max_severity: str,
    findings_total: str,
    report_path: str,
    registry_payload_path: str,
    submission_issues: list[SubmissionIssue],
    submission_eligible: bool,
    verify_pass: bool | None = None,
    scope: str = "plugin",
    local_plugin_count: int | None = None,
    skipped_target_count: int | None = None,
    findings: tuple[Finding, ...] | None = (),
    publish_hint_repository: str = "",
    publish_hint_plugin_dir: str = "",
    guard_coverage: dict[str, object] | None = None,
    guard_coverage_markdown: list[str] | None = None,
    quality_signals: ScanQualitySignals | None = None,
    release_line: str | None = None,
    scan_failure: str | None = None,
) -> tuple[str, ...]:
    details = mode in {"scan", "lint", "submit"} and findings is not None
    folder = ""
    if publish_hint_repository and mode != "submit" and scan_failure is None:
        folder = _preflight_folder(publish_hint_plugin_dir if scope == "plugin" else "")
        publish_hint_repository.encode("utf-8")
        folder.encode("utf-8")
    coverage = guard_coverage_markdown
    if coverage is None and guard_coverage is not None:
        coverage = guard_coverage_markdown_lines(guard_coverage)
    return _action_lines(
        _action_presentation(
            "summary",
            mode=mode,
            scope=scope,
            score=score,
            grade=grade,
            grade_label=grade_label,
            max_severity=max_severity,
            findings_total=findings_total,
            has_report_path=bool(report_path),
            has_registry_payload_path=bool(registry_payload_path),
            issues=[issue.url for issue in submission_issues],
            submission_eligible=submission_eligible,
            verify_pass=verify_pass,
            local_plugin_count=local_plugin_count,
            skipped_target_count=skipped_target_count,
            scan_failure=scan_failure,
            release_line=release_line,
            quality=asdict(quality_signals) if quality_signals is not None else None,
            findings=_summary_findings(findings) if details and findings is not None else None,
            contributor_lines=contributor_review_lines(findings) if details and findings is not None else (),
            coverage_lines=coverage,
            repository=publish_hint_repository,
            folder=folder,
        )
    )


def main() -> int:
    mode = _read_env("MODE", "scan")
    plugin_dir = _read_env("PLUGIN_DIR", ".")
    output_format = _read_env("FORMAT", "text")
    output_path = _read_env("OUTPUT")
    write_step_summary = _read_bool_env("WRITE_STEP_SUMMARY", default=True)
    publish_hint = _read_bool_env("PUBLISH_HINT", default=True)
    report_to_hol = _read_bool_env("REPORT_TO_HOL")
    registry_payload_output = _read_env("REGISTRY_PAYLOAD_OUTPUT")
    upload_sarif = _read_bool_env("UPLOAD_SARIF")
    profile = _read_env("PROFILE", "default")
    config = _read_env("CONFIG")
    baseline = _read_env("BASELINE")
    trust_repository_policy = _read_bool_env("TRUST_REPOSITORY_POLICY")
    online = _read_bool_env("ONLINE")
    min_score = int(_read_env("MIN_SCORE", "0"))
    fail_on = _read_env("FAIL_ON", "none")
    diff_base = _read_env("DIFF_BASE")
    cisco_scan = _read_env("CISCO_SCAN", "auto")
    cisco_mcp_scan = _read_env("CISCO_MCP_SCAN", "auto")
    cisco_policy = _read_env("CISCO_POLICY", "balanced")
    submission_enabled = _read_bool_env("SUBMISSION_ENABLED")
    submission_threshold = int(_read_env("SUBMISSION_SCORE_THRESHOLD", "80"))
    submission_repos = _parse_csv(_read_env("SUBMISSION_REPOS"))
    submission_token = _read_env("SUBMISSION_TOKEN").strip()
    submission_labels = _parse_csv(_read_env("SUBMISSION_LABELS"))
    submission_category = _read_env("SUBMISSION_CATEGORY", "Community Plugins")
    submission_plugin_name = _read_env("SUBMISSION_PLUGIN_NAME")
    submission_plugin_url = _read_env("SUBMISSION_PLUGIN_URL")
    submission_plugin_description = _read_env("SUBMISSION_PLUGIN_DESCRIPTION")
    submission_author = _read_env("SUBMISSION_AUTHOR")
    github_repository = _read_env("GITHUB_REPOSITORY")
    github_server_url = _read_env("GITHUB_SERVER_URL", "https://github.com")
    github_sha = _read_env("GITHUB_SHA")
    github_run_id = _read_env("GITHUB_RUN_ID")
    github_api_url = _read_env("GITHUB_API_URL", "https://api.github.com")
    github_token = _read_env("GITHUB_TOKEN")
    github_event_name = _read_env("GITHUB_EVENT_NAME")
    github_event_path = _read_env("GITHUB_EVENT_PATH")
    pr_comment_listing_repository = (
        _public_repository_for_publish_hint(
            repository=github_repository,
            server_url=github_server_url,
            event_path=github_event_path,
        )
        if publish_hint
        else ""
    )
    pr_comment_mode, pr_comment_style, pr_comment_max_findings = _resolve_pr_comment_settings(
        plugin_dir=plugin_dir,
        config_path=config,
        trust_repository_policy=trust_repository_policy,
    )
    pull_request_number = load_pull_request_number(github_event_path) if github_event_path else None

    workflow_url = ""
    if github_repository and github_run_id:
        workflow_url = f"{github_server_url.rstrip('/')}/{github_repository}/actions/runs/{github_run_id}"
    normalized_github_api_url = github_api_url
    github_api_url_error: ValueError | None = None
    try:
        normalized_github_api_url = normalize_github_api_base_url(
            github_api_url,
            github_server_url=github_server_url,
        )
    except ValueError as error:
        github_api_url_error = error

    report_path_value = ""
    registry_payload_path_value = ""
    submission_issues: list[SubmissionIssue] = []
    submission_eligible = False
    return_code = 0
    output_values = {
        "mode": mode,
        "score": "",
        "grade": "",
        "grade_label": "",
        "policy_pass": "",
        "verify_pass": "",
        "max_severity": "",
        "findings_total": "",
        "report_path": "",
        "universal_path": "",
        "registry_payload_path": "",
        "submission_eligible": "false",
        "submission_performed": "false",
        "submission_issue_urls": "",
        "submission_issue_numbers": "",
        "action_exit_code": "0",
        "pr_comment_status": "skipped",
        "pr_comment_id": "",
        "pr_comment_url": "",
    }
    verify_pass_for_summary: bool | None = None
    scan_scope = "plugin"
    local_plugin_count: int | None = None
    skipped_target_count: int | None = None
    pr_comment_body = ""
    summary_findings: tuple[Finding, ...] | None = None
    summary_guard_coverage: list[str] | None = None
    summary_quality_signals = None
    release_line: str | None = None
    scan_failure: str | None = None

    step_summary_path = _read_env("GITHUB_STEP_SUMMARY")
    manage_pr_comment = should_manage_pr_comment(
        mode=pr_comment_mode,
        event_name=github_event_name,
        pull_request_number=pull_request_number,
    )
    send_scan_comment = bool(
        mode in {"scan", "lint"}
        and manage_pr_comment
        and github_api_url_error is None
        and github_repository
        and github_token
    )
    include_annotations = bool(write_step_summary and step_summary_path) or send_scan_comment

    def finish(return_code: int, *, render_summary: bool = True, publish_comment: bool = True) -> int:
        summary_lines = None
        if render_summary and write_step_summary and step_summary_path:
            try:
                summary_lines = _build_step_summary_lines(
                    mode=mode,
                    score=output_values["score"],
                    grade=output_values["grade"],
                    grade_label=output_values["grade_label"],
                    max_severity=output_values["max_severity"] or "none",
                    findings_total=output_values["findings_total"],
                    report_path=report_path_value,
                    registry_payload_path=registry_payload_path_value,
                    submission_issues=submission_issues,
                    submission_eligible=submission_eligible,
                    verify_pass=verify_pass_for_summary,
                    scope=scan_scope,
                    local_plugin_count=local_plugin_count,
                    skipped_target_count=skipped_target_count,
                    findings=summary_findings,
                    publish_hint_repository=pr_comment_listing_repository,
                    publish_hint_plugin_dir=plugin_dir,
                    guard_coverage_markdown=summary_guard_coverage,
                    quality_signals=summary_quality_signals,
                    release_line=release_line,
                    scan_failure=scan_failure,
                )
            except (
                NativeReportUnavailableError,
                NativeContributorReviewUnavailableError,
            ) as error:
                print(str(error), file=sys.stderr)
                return_code = 2
                publish_comment = False
        output_values["report_path"] = report_path_value
        output_values["registry_payload_path"] = registry_payload_path_value
        if pr_comment_mode == "off":
            output_values["pr_comment_status"] = "disabled"
        elif manage_pr_comment and publish_comment:
            if github_api_url_error is not None:
                print(
                    f"Warning: invalid GITHUB_API_URL: {github_api_url_error}",
                    file=sys.stderr,
                )
                output_values["pr_comment_status"] = "failed"
            elif github_repository and github_token and pr_comment_body:
                try:
                    pr_comment_result = upsert_pr_comment(
                        repository=github_repository,
                        pull_request_number=pull_request_number if pull_request_number is not None else 0,
                        token=github_token,
                        api_base_url=normalized_github_api_url,
                        body=pr_comment_body,
                    )
                    output_values["pr_comment_status"] = pr_comment_result.status
                    output_values["pr_comment_id"] = pr_comment_result.comment_id
                    output_values["pr_comment_url"] = pr_comment_result.comment_url
                except (HTTPError, URLError, RuntimeError):
                    print(
                        "Warning: failed to update PR comment. Check network access and comment permissions.",
                        file=sys.stderr,
                    )
                    output_values["pr_comment_status"] = "failed"
            else:
                output_values["pr_comment_status"] = "skipped"
        else:
            output_values["pr_comment_status"] = "skipped"
        if summary_lines is not None:
            _write_step_summary(step_summary_path, summary_lines)
        output_values["action_exit_code"] = str(return_code)
        github_output = _read_env("GITHUB_OUTPUT")
        if github_output:
            _write_outputs(github_output, output_values)
        return return_code

    def fail_score_report(error: ValueError) -> int:
        print(f"Could not finish report: {error}", file=sys.stderr)
        return finish(2)

    drop_external_analyzer_credentials(online)
    if mode in {"scan", "lint", "submit"}:
        args = _build_scan_args(
            plugin_dir=plugin_dir,
            profile=profile,
            config=config,
            baseline=baseline,
            min_score=min_score,
            fail_on_severity=fail_on,
            cisco_scan=cisco_scan,
            cisco_mcp_scan=cisco_mcp_scan,
            cisco_policy=cisco_policy,
            trust_repository_policy=trust_repository_policy,
            diff_base=diff_base,
        )
        scan = with_action_policy(lambda: _scan_with_policy(args, Path(plugin_dir).resolve()))
        if scan is None:
            return finish(1)
        (
            raw_result,
            result,
            resolved_profile,
            policy_eval,
            _effective_score,
            _config_path,
            _baseline_path,
        ) = scan
        if dsh_validation_unavailable(raw_result):
            # A partial DSH scan cannot publish even an otherwise high score:
            # consumers may accept advisory nonzero exits when a score exists.
            scan_failure = DSH_VALIDATION_UNAVAILABLE
            scan_scope = result.scope
            output_values["policy_pass"] = "false"
            print(scan_failure, file=sys.stderr)
            return finish(2)
        workspace = _read_env("GITHUB_WORKSPACE")
        if include_annotations and mode != "scan":
            try:
                summary_findings = action_report_findings(result, workspace)
            except NativeActionReportError as error:
                print(str(error), file=sys.stderr)
                return finish(2)
        coverage = build_guard_coverage_presentation(result)
        summary_guard_coverage = coverage.markdown if coverage is not None else None
        scan_now = datetime.now(timezone.utc)
        try:
            summary_quality_signals = build_scan_quality_signals(
                result,
                raw_score=raw_result.score,
                effective_score=result.score,
                source_revision=github_sha or None,
                now=scan_now,
            )
        except NativeReportUnavailableError as error:
            print(str(error), file=sys.stderr)
            return finish(2, render_summary=False, publish_comment=False)
        except NativePrCommentProjectionError as error:
            print(str(error), file=sys.stderr)
            return 2
        except (
            NativeScoreDimensionsUnavailableError,
            NativeAnalyzerAvailabilityError,
        ) as error:
            return fail_score_report(error)
        scan_scope = getattr(result, "scope", "plugin")
        if scan_scope == "repository":
            local_plugin_count = len(result.plugin_results)
            skipped_target_count = len(result.skipped_targets)
        rendered = ""
        artifact_path = ""
        verification = None
        release_baseline = None
        universal_output = ""
        sidecar: str | None = None

        def stage_sidecar(payload: str) -> None:
            nonlocal sidecar
            sidecar = payload

        def stage_release_line(line: str) -> None:
            nonlocal release_line
            release_line = line

        if diff_base:
            release_baseline = read_release_baseline(diff_base)
            if release_baseline is None:
                return finish(1)
        if mode == "scan":
            if upload_sarif:
                if output_format != "sarif":
                    print("upload_sarif requires format=sarif.", file=sys.stderr)
                    return finish(1)
                if not output_path:
                    output_path = "ai-plugin-scanner.sarif"
            try:
                universal_output = _read_env("UNIVERSAL_OUTPUT")
                rendered, summary_findings = prepare_action_scan_reports(
                    result,
                    output_format=output_format,
                    profile=resolved_profile,
                    policy_pass=policy_eval.policy_pass,
                    raw_score=raw_result.score,
                    release_baseline=release_baseline,
                    workspace=workspace,
                    include_annotations=include_annotations,
                    universal_output=universal_output,
                    stage_sidecar=stage_sidecar,
                    stage_release_line=stage_release_line,
                    coverage_presentation=coverage,
                )
            except NativeReportUnavailableError as error:
                print(str(error), file=sys.stderr)
                return finish(2, render_summary=False, publish_comment=False)
            except (
                NativeActionReportError,
                NativeContributorReviewUnavailableError,
            ) as error:
                print(str(error), file=sys.stderr)
                return finish(2)
            except (
                NativeScoreDimensionsUnavailableError,
                NativeAnalyzerAvailabilityError,
            ) as error:
                return fail_score_report(error)
        elif mode == "lint":
            try:
                rendered = _render_lint_output(
                    result,
                    output_format="json" if output_format not in {"json", "text"} else output_format,
                    profile=resolved_profile,
                    policy_pass=policy_eval.policy_pass,
                )
            except NativeReportUnavailableError as error:
                print(str(error), file=sys.stderr)
                return finish(2, render_summary=False, publish_comment=False)
        else:
            if scan_scope != "plugin":
                print(
                    "Submission mode requires a single plugin directory. "
                    "Point plugin_dir at one plugin instead of a repo marketplace root.",
                    file=sys.stderr,
                )
                return finish(1)
            verification = verify_plugin(Path(plugin_dir).resolve(), online=online)
            artifact_path = output_path or "plugin-quality.json"
            try:
                artifact = build_quality_artifact(
                    Path(plugin_dir).resolve(),
                    result,
                    verification,
                    policy_eval,
                    resolved_profile,
                    raw_score=raw_result.score,
                )
            except (
                NativeScoreDimensionsUnavailableError,
                NativeAnalyzerAvailabilityError,
            ) as error:
                return fail_score_report(error)
            except NativeReportUnavailableError as error:
                print(str(error), file=sys.stderr)
                return finish(2, render_summary=False, publish_comment=False)
            except QualityArtifactProjectionError as error:
                print(str(error), file=sys.stderr)
                return finish(2)
            write_quality_artifact(Path(artifact_path), artifact)
            rendered = json.dumps(artifact, indent=2)
            print("Submission artifact written. See the report_path output.")
            verify_pass_for_summary = verification.verify_pass

        severity_failed = should_fail_for_severity(result, fail_on)
        if send_scan_comment and summary_findings is not None:
            requirements = []
            if result.score < min_score:
                requirements.append(f"Raise the score from {result.score} to at least {min_score}.")
            if severity_failed:
                requirements.append(f"Resolve findings rated {fail_on.lower()} or higher.")
            if not policy_eval.policy_pass:
                requirements.append(f"The {resolved_profile} policy failed.")
            try:
                pr_comment_body = build_scan_pr_comment_body(
                    result=replace(result, findings=summary_findings),
                    profile=resolved_profile,
                    policy_pass=policy_eval.policy_pass,
                    style=pr_comment_style,
                    max_findings_to_render=pr_comment_max_findings,
                    listing_hint_repository=pr_comment_listing_repository,
                    requirements=tuple(requirements),
                    minimum_score=min_score,
                    release_line=release_line,
                    raw_score=raw_result.score,
                    effective_score=result.score,
                    source_revision=github_sha or None,
                    now=scan_now,
                )
            except (
                NativePrCommentProjectionError,
                NativeReportUnavailableError,
            ) as error:
                print(str(error), file=sys.stderr)
                return 2
            except (
                NativeScoreDimensionsUnavailableError,
                NativeAnalyzerAvailabilityError,
            ) as error:
                return fail_score_report(error)

        if sidecar is not None:
            write_text_atomic_no_follow(Path(universal_output), sidecar + "\n")
            output_values["universal_path"] = universal_output

        if output_path and mode != "submit":
            target = Path(output_path)
            write_text_atomic_no_follow(target, rendered)
            print("Report written to the report_path output location.")
            report_path_value = str(target)
        elif mode == "submit":
            report_path_value = artifact_path
        else:
            print(rendered)

        output_values["report_path"] = report_path_value

        highest_severity = max_severity(result.findings)
        output_values.update(
            {
                "score": str(result.score),
                "grade": result.grade,
                "grade_label": GRADE_LABELS.get(result.grade, "Unknown"),
                "policy_pass": "true" if policy_eval.policy_pass else "false",
                "verify_pass": "true" if verification is not None and verification.verify_pass else "",
                "max_severity": highest_severity.value if highest_severity is not None else "none",
                "findings_total": str(sum(result.severity_counts.values())),
            }
        )

        if report_to_hol and mode == "scan" and scan_scope == "plugin":
            ci_report_repository = _public_repository_for_publish_hint(
                repository=github_repository,
                server_url=github_server_url,
                event_path=github_event_path,
            )
            if ci_report_repository and github_sha and github_run_id:
                ci_report_status = publish_ci_report(
                    repository=ci_report_repository,
                    commit_sha=github_sha,
                    workflow_run_id=github_run_id,
                    scanner_version=__version__,
                    plugin_dir=plugin_dir,
                    score=result.score,
                    grade=result.grade,
                    max_severity=output_values["max_severity"],
                    severity_counts=result.severity_counts,
                    request_url=_read_env("ACTIONS_ID_TOKEN_REQUEST_URL"),
                    request_token=_read_env("ACTIONS_ID_TOKEN_REQUEST_TOKEN"),
                )
            else:
                ci_report_status = "skipped: only public github.com repositories can report"
            print(f"HOL CI report: {ci_report_status}")

        if submission_enabled or registry_payload_output:
            metadata = resolve_submission_metadata(
                Path(plugin_dir).resolve(),
                result,
                plugin_name=submission_plugin_name,
                plugin_url=submission_plugin_url,
                description=submission_plugin_description,
                author=submission_author,
                category=submission_category,
                github_repository=github_repository or None,
                github_server_url=github_server_url,
            )
            registry_payload = build_submission_payload(
                metadata,
                result,
                source_repository=github_repository,
                source_sha=github_sha,
                workflow_url=workflow_url,
                scanner_version=__version__,
            )
            if registry_payload_output:
                registry_path = Path(registry_payload_output)
                write_text_atomic_no_follow(registry_path, json.dumps(registry_payload, indent=2))
                registry_payload_path_value = str(registry_path)
                output_values["registry_payload_path"] = registry_payload_path_value

            verify_for_submission = verification.verify_pass if verification is not None else True
            submission_eligible = (
                submission_enabled
                and result.score >= submission_threshold
                and not severity_failed
                and policy_eval.policy_pass
                and verify_for_submission
            )

            if submission_eligible:
                if not submission_repos:
                    print(
                        "Submission is enabled but no submission repositories were configured.",
                        file=sys.stderr,
                    )
                    return finish(1)
                if not submission_token:
                    print(
                        "Submission is enabled but no submission token was provided.",
                        file=sys.stderr,
                    )
                    return finish(1)
                if github_api_url_error is not None:
                    print(
                        f"Invalid GITHUB_API_URL: {github_api_url_error}",
                        file=sys.stderr,
                    )
                    return finish(1)
                if not metadata.plugin_url:
                    print(
                        "Submission metadata is missing a plugin repository URL.",
                        file=sys.stderr,
                    )
                    return finish(1)
                title = build_submission_issue_title(metadata)
                body = build_submission_issue_body(
                    metadata,
                    result,
                    payload=registry_payload,
                    workflow_url=workflow_url,
                )
                for submission_repo in submission_repos:
                    existing = find_existing_submission_issue(
                        submission_repo,
                        metadata.plugin_url,
                        submission_token,
                        api_base_url=normalized_github_api_url,
                    )
                    if existing is not None:
                        submission_issues.append(existing)
                        continue
                    submission_issues.append(
                        create_submission_issue(
                            submission_repo,
                            title,
                            body,
                            submission_token,
                            labels=submission_labels,
                            api_base_url=normalized_github_api_url,
                        )
                    )

        output_values["submission_eligible"] = "true" if submission_eligible else "false"
        output_values["submission_performed"] = "true" if submission_issues else "false"
        output_values["submission_issue_urls"] = ",".join(issue.url for issue in submission_issues)
        output_values["submission_issue_numbers"] = ",".join(str(issue.number) for issue in submission_issues)

        if result.score < min_score:
            print(
                f"Score {result.score} is below minimum threshold {min_score}",
                file=sys.stderr,
            )
            return finish(1)
        if severity_failed:
            print(
                f'Findings met or exceeded the "{fail_on}" severity threshold.',
                file=sys.stderr,
            )
            return finish(1)
        if not policy_eval.policy_pass:
            print(f'Policy profile "{resolved_profile}" failed.', file=sys.stderr)
            return finish(1)
        if mode == "submit" and verification is not None and not verification.verify_pass:
            print("Submission blocked: runtime verification failed.", file=sys.stderr)
            return finish(1)

    elif mode == "verify":
        verification = verify_plugin(Path(plugin_dir).resolve(), online=online)
        scan_scope = getattr(verification, "scope", "plugin")
        if scan_scope == "repository":
            local_plugin_count = len(verification.plugin_results)
            skipped_target_count = len(verification.skipped_targets)
        try:
            verification_payload, rendered = prepare_verify_report(verification, output_format)
        except NativeReportUnavailableError as error:
            print(str(error), file=sys.stderr)
            return finish(2, render_summary=False, publish_comment=False)
        except QualityArtifactProjectionError:
            print(
                "Verification report unavailable. Run verify locally for details.",
                file=sys.stderr,
            )
            return finish(2)
        if manage_pr_comment and github_api_url_error is None and github_repository and github_token:
            try:
                pr_comment_body = build_verify_pr_comment_body(
                    verification_payload=verification_payload,
                    style=pr_comment_style,
                    max_findings_to_render=pr_comment_max_findings,
                    listing_hint_repository=pr_comment_listing_repository,
                )
            except (
                NativePrCommentProjectionError,
                NativeReportUnavailableError,
            ) as error:
                print(str(error), file=sys.stderr)
                return 2
        verify_pass_for_summary = verification.verify_pass
        if output_path:
            target = Path(output_path)
            write_text_atomic_no_follow(target, rendered)
            print("Report written to the report_path output location.")
            report_path_value = str(target)
        else:
            print(rendered)
        return_code = 1 if not verification.verify_pass else 0
        output_values["verify_pass"] = "true" if verification.verify_pass else "false"
        output_values["report_path"] = report_path_value
    else:
        print(f"Unsupported mode: {mode}", file=sys.stderr)
        return finish(1)

    if mode == "verify":
        return finish(return_code)
    return finish(0)


if __name__ == "__main__":
    raise SystemExit(main())
