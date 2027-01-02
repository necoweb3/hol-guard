"""GitHub pull request reporting helpers for repo-side Guard workflows."""

from __future__ import annotations

import json
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import cast
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit
from urllib.request import Request, urlopen

from .evidence_lifetime import parse_timestamp
from .github_request import REQUEST_TIMEOUT_SECONDS, github_request_json
from .guard.mdm.runtime_request import runtime_answer
from .models import SEVERITY_ORDER, Finding, ScanResult
from .native_capability_projection import _encode
from .native_report_render import (
    NativeReportUnavailableError,
    decode_codepoints,
    project,
)
from .pr_comment_projection import ScanProjection, project_scan, project_verify
from .universal_result import build_scan_decision_metadata

PR_COMMENT_MARKER = "<!-- hol-guard-pr-comment -->"
VALID_PR_COMMENT_MODES = frozenset({"auto", "always", "off"})
VALID_PR_COMMENT_STYLES = frozenset({"concise", "detailed"})
HOL_PLUGINS_LISTING_URL = "https://hol.org/plugins/connect"
HOL_PLUGINS_SCAN_LIMITS_URL = "https://hol.org/plugins/trust-score/scan-limits"


@dataclass(frozen=True, slots=True)
class GitHubPrCommentConfig:
    mode: str
    style: str
    max_findings: int


@dataclass(frozen=True, slots=True)
class GitHubPrCommentResult:
    status: str
    comment_id: str = ""
    comment_url: str = ""


@dataclass(frozen=True, slots=True)
class ScanQualitySignals:
    """Quality context shown beside the scan verdict without changing its gate."""

    score_delta: int
    check_coverage_percent: int
    points_covered: int
    points_available: int
    confidence: str
    freshness: str
    evidence_age: str
    first_remediation: str | None


def build_scan_quality_signals(
    result: ScanResult,
    *,
    raw_score: int | None = None,
    effective_score: int | None = None,
    source_revision: str | None = None,
    now: datetime | None = None,
    _projection: ScanProjection | None = None,
) -> ScanQualitySignals:
    """Derive display-only scan context from the shared universal result metadata."""

    resolved_effective_score = result.score if effective_score is None else effective_score
    resolved_raw_score = resolved_effective_score if raw_score is None else raw_score
    metadata = build_scan_decision_metadata(
        result,
        profile="default",
        policy_pass=True,
        verify_pass=True,
        raw_score=resolved_raw_score,
        effective_score=resolved_effective_score,
        source_revision=source_revision,
        now=now,
    )
    coverage = metadata.coverage
    decision = metadata.decision
    collected_at = parse_timestamp(result.timestamp)
    current_time = now or datetime.now(timezone.utc)
    if _projection is None:
        age = None if collected_at is None else int((current_time - collected_at).total_seconds())
        _projection = project_scan(result.findings, limit=0, detailed=False, passed=True, age=age)
    evidence_age = _projection.age
    first_remediation = (
        None if _projection.first_remediation is None else result.findings[_projection.first_remediation].remediation
    )
    return ScanQualitySignals(
        score_delta=resolved_effective_score - resolved_raw_score,
        check_coverage_percent=int(coverage["checkCoveragePercent"]),
        points_covered=int(coverage["pointsCovered"]),
        points_available=int(coverage["pointsAvailable"]),
        confidence=str(decision["confidence"]),
        freshness=str(decision["freshness"]),
        evidence_age=evidence_age,
        first_remediation=first_remediation,
    )


def _finding_fact(finding: Finding, *, detailed: bool, first: bool = False) -> dict[str, object]:
    facts: dict[str, object] = {
        "file_path": finding.file_path,
        "line_number": finding.line_number,
        "title": finding.title,
    }
    if not first:
        facts["severity"] = finding.severity.value
    if detailed and not first:
        facts["rule_id"] = finding.rule_id
    if detailed or first:
        facts["remediation"] = finding.remediation
    return facts


def _sorted_findings(findings: tuple[Finding, ...]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda finding: (
            -SEVERITY_ORDER[finding.severity],
            finding.rule_id,
            finding.file_path or "",
            finding.line_number or 0,
        ),
    )


def resolve_pr_comment_config(
    *,
    default_mode: str,
    default_style: str,
    default_max_findings: int,
    configured_mode: str | None,
    configured_style: str | None,
    configured_max_findings: int | None,
) -> GitHubPrCommentConfig:
    mode = default_mode if default_mode in VALID_PR_COMMENT_MODES else "auto"
    if default_mode == "auto" and configured_mode in VALID_PR_COMMENT_MODES:
        mode = configured_mode
    style = default_style if default_style in VALID_PR_COMMENT_STYLES else "concise"
    if default_style == "concise" and configured_style in VALID_PR_COMMENT_STYLES:
        style = configured_style
    max_findings = default_max_findings if default_max_findings > 0 else 5
    if default_max_findings == 5 and configured_max_findings is not None and configured_max_findings > 0:
        max_findings = configured_max_findings
    return GitHubPrCommentConfig(mode=mode, style=style, max_findings=max_findings)


def load_pull_request_number(event_path: str) -> int | None:
    try:
        payload = json.loads(Path(event_path).read_text(encoding="utf-8"))
    except OSError:
        return None
    except json.JSONDecodeError:
        return None
    if not isinstance(payload, dict):
        return None
    pull_request = payload.get("pull_request")
    if isinstance(pull_request, dict):
        number = pull_request.get("number")
        if isinstance(number, int):
            return number
    issue = payload.get("issue")
    if isinstance(issue, dict) and isinstance(issue.get("pull_request"), dict):
        number = issue.get("number")
        if isinstance(number, int):
            return number
    return None


def should_manage_pr_comment(
    *,
    mode: str,
    event_name: str,
    pull_request_number: int | None,
) -> bool:
    if mode == "off":
        return False
    if pull_request_number is None:
        return False
    if mode == "always":
        return True
    return event_name in {"pull_request", "pull_request_target"}


def _render_comment(body: dict[str, object]) -> str:
    # URL encoding historically rejects unpaired surrogates, unlike Markdown
    # display fields. Validate the URL input without replacing display data.
    repository = body["listing_repository"]
    if isinstance(repository, str):
        repository.encode("utf-8")
    packed = _encode(body)
    if not isinstance(packed, dict):
        raise NativeReportUnavailableError("invalid native comment facts")
    result = project(packed, runtime_answer)
    return decode_codepoints(result, NativeReportUnavailableError("invalid native PR report"))


def build_scan_pr_comment_body(
    *,
    result: ScanResult,
    profile: str,
    policy_pass: bool,
    style: str,
    max_findings_to_render: int,
    listing_hint_repository: str = "",
    release_line: str | None = None,
    requirements: tuple[str, ...] = (),
    minimum_score: int = 0,
    raw_score: int | None = None,
    effective_score: int | None = None,
    source_revision: str | None = None,
    now: datetime | None = None,
) -> str:
    scan_now = now or datetime.now(timezone.utc)
    collected = parse_timestamp(result.timestamp)
    age = None if collected is None else int((scan_now - collected).total_seconds())
    ordered = tuple(_sorted_findings(result.findings))
    projection = project_scan(
        ordered,
        limit=max(0, min(max_findings_to_render, 20)),
        detailed=True,
        passed=policy_pass and not requirements,
        age=age,
    )
    selected = tuple(ordered[index] for index, _ in projection.rows)
    first = selected[0] if selected else None
    if projection.first_remediation is not None:
        first = ordered[projection.first_remediation]
    quality = build_scan_quality_signals(
        replace(result, findings=ordered),
        raw_score=raw_score,
        effective_score=effective_score,
        source_revision=source_revision,
        now=scan_now,
        _projection=projection,
    )
    return _render_comment(
        {
            "op": "pr_scan_comment",
            "findings": [_finding_fact(f, detailed=style == "detailed") for f in selected],
            "count": len(ordered),
            "first": None if first is None else _finding_fact(first, detailed=False, first=True),
            "severity": ("none", "info", "low", "medium", "high", "critical")[projection.severity],
            "passed": projection.passed,
            "score": result.score,
            "grade": result.grade,
            "categories": [
                {
                    "name": category.name,
                    "checks": [
                        {
                            "points": check.points,
                            "max_points": check.max_points,
                            "applicable": check.applicable,
                            "completed": check.completed,
                        }
                        for check in category.checks
                    ],
                }
                for category in result.categories
            ],
            "scope": result.scope,
            "plugin_count": len(result.plugin_results),
            "skipped_count": len(result.skipped_targets),
            "quality": {
                "score_delta": quality.score_delta,
                "coverage": quality.check_coverage_percent,
                "confidence": quality.confidence,
                "freshness": quality.freshness,
                "age": quality.evidence_age,
            },
            "profile": profile,
            "detailed": style == "detailed",
            "listing_repository": listing_hint_repository,
            "release_line": release_line,
            "requirements": list(requirements),
            "minimum_score": minimum_score,
        },
    )


def build_verify_pr_comment_body(
    *,
    verification_payload: dict[str, object],
    style: str,
    max_findings_to_render: int,
    listing_hint_repository: str = "",
) -> str:
    cases = verification_payload.get("cases", [])
    case_items = cast(list[object], cases) if isinstance(cases, list) else []
    projection = project_verify(
        case_items,
        limit=max_findings_to_render,
        detailed=style == "detailed",
        passed=bool(verification_payload.get("verify_pass")),
    )
    facts = [
        {
            "component": str(case.get("component") or "unknown"),
            "name": str(case.get("name") or "unnamed"),
            "message": str(case.get("message") or ""),
            "passed": passed,
        }
        for ordinal, passed in projection.rows
        for case in (cast(dict[str, object], case_items[ordinal]),)
    ]
    return _render_comment(
        {
            "op": "pr_verify_comment",
            "cases": facts,
            "verify_pass": projection.passed,
            "count": projection.total,
            "detailed": style == "detailed",
            "listing_repository": listing_hint_repository,
        },
    )


def upsert_pr_comment(
    *,
    repository: str,
    pull_request_number: int,
    token: str,
    api_base_url: str,
    body: str,
) -> GitHubPrCommentResult:
    comments_url = _repo_comments_url(
        api_base_url=api_base_url,
        repository=repository,
        pull_request_number=pull_request_number,
    )
    comments = _list_pr_comments(comments_url, token)
    existing_comment = _find_existing_pr_comment(comments)
    if existing_comment is None:
        created_comment = _request_json("POST", comments_url, token, {"body": body})
        return _parse_comment_result(created_comment, status="created")
    comment_id = existing_comment.get("id")
    existing_body = existing_comment.get("body")
    if isinstance(existing_body, str) and existing_body == body and isinstance(comment_id, int):
        return _parse_comment_result(existing_comment, status="unchanged")
    if not isinstance(comment_id, int):
        raise RuntimeError("GitHub comment response is missing an id.")
    updated_comment = _request_json(
        "PATCH",
        _repo_comment_url(api_base_url=api_base_url, repository=repository, comment_id=comment_id),
        token,
        {"body": body},
    )
    return _parse_comment_result(updated_comment, status="updated")


def _list_pr_comments(
    comments_url: str,
    token: str,
) -> list[dict[str, object]]:
    comments: list[dict[str, object]] = []
    next_url: str | None = _url_with_query_value(comments_url, "per_page", "100")
    while next_url is not None:
        payload, link_header = _request_json_with_headers("GET", next_url, token)
        if not isinstance(payload, list):
            raise RuntimeError("GitHub comment lookup returned an unexpected response.")
        comments.extend(payload)
        next_url = _next_link_url(link_header)
    return comments


def _request_json(
    method: str,
    url: str,
    token: str,
    payload: dict[str, object] | None = None,
) -> dict[str, object] | list[dict[str, object]]:
    return github_request_json(method, url, token, payload, user_agent="hol-guard")


def _request_json_with_headers(
    method: str,
    url: str,
    token: str,
    payload: dict[str, object] | None = None,
) -> tuple[dict[str, object] | list[dict[str, object]], str | None]:
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    request = Request(url, data=data, method=method)
    request.add_header("Accept", "application/vnd.github+json")
    request.add_header("Authorization", f"Bearer {token}")
    request.add_header("User-Agent", "hol-guard")
    if data is not None:
        request.add_header("Content-Type", "application/json")
    with urlopen(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
        return json.loads(response.read().decode("utf-8")), response.headers.get("Link")


def _find_existing_pr_comment(
    comments: list[dict[str, object]],
) -> dict[str, object] | None:
    for item in comments:
        body = item.get("body")
        if isinstance(body, str) and PR_COMMENT_MARKER in body:
            return item
    return None


def _url_with_query_value(url: str, key: str, value: str) -> str:
    parsed = urlsplit(url)
    query_items = dict(parse_qsl(parsed.query, keep_blank_values=True))
    query_items[key] = value
    return urlunsplit(
        (
            parsed.scheme,
            parsed.netloc,
            parsed.path,
            urlencode(query_items),
            parsed.fragment,
        )
    )


def _next_link_url(link_header: str | None) -> str | None:
    if link_header is None or not link_header.strip():
        return None
    for item in link_header.split(","):
        section = item.strip()
        if 'rel="next"' not in section:
            continue
        if not section.startswith("<") or ">" not in section:
            continue
        return section[1 : section.index(">")]
    return None


def _repo_comments_url(
    *,
    api_base_url: str,
    repository: str,
    pull_request_number: int,
) -> str:
    owner, name = repository.split("/", 1)
    encoded_repo = f"{quote(owner, safe='')}/{quote(name, safe='')}"
    return f"{api_base_url.rstrip('/')}/repos/{encoded_repo}/issues/{pull_request_number}/comments"


def _repo_comment_url(
    *,
    api_base_url: str,
    repository: str,
    comment_id: int,
) -> str:
    owner, name = repository.split("/", 1)
    encoded_repo = f"{quote(owner, safe='')}/{quote(name, safe='')}"
    return f"{api_base_url.rstrip('/')}/repos/{encoded_repo}/issues/comments/{comment_id}"


def _parse_comment_result(
    payload: dict[str, object] | list[dict[str, object]],
    *,
    status: str,
) -> GitHubPrCommentResult:
    if not isinstance(payload, dict):
        raise RuntimeError("GitHub comment mutation returned an unexpected response.")
    comment_id = payload.get("id")
    comment_url = payload.get("html_url")
    return GitHubPrCommentResult(
        status=status,
        comment_id=str(comment_id) if isinstance(comment_id, int) else "",
        comment_url=comment_url if isinstance(comment_url, str) else "",
    )
