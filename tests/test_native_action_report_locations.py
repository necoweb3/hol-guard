"""Portable action reports must match across output formats and host spellings."""

from __future__ import annotations

import hashlib
import json
import os
from contextlib import suppress
from pathlib import Path, PurePath, PureWindowsPath
from urllib.parse import quote

import pytest

from codex_plugin_scanner import action_report_native as native
from codex_plugin_scanner import action_scan_reports as reports
from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers
from codex_plugin_scanner.models import Finding, ScanResult, Severity
from codex_plugin_scanner.reporting import build_json_payload


def test_installed_action_report_uses_native_locations(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    offered = runtime_offers("native-scanner-action-report-locations-v2", allow_bundled_helper=True)
    if os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
        assert offered, "Native report location projection is required"
    elif not offered:
        pytest.skip("No matching native report location capability installed")
    root = tmp_path.resolve() / "checkout" / "packages" / "catalog"
    paths = (
        str(root / "docs" / "a file.md"),
        str(tmp_path / "outside.md"),
        "docs/guide.txt",
        "../outside.md",
        "résumé.py",
    )
    findings = tuple(
        Finding(
            f"RULE_{index}",
            Severity.HIGH,
            "security",
            "Synthetic fixture",
            "Fixture",
            file_path=path,
        )
        for index, path in enumerate(paths)
    )
    result = ScanResult(90, "A", (), "2026-12-14T00:00:00Z", str(root), findings=findings)
    prior = build_json_payload(result, profile="default", policy_pass=True, raw_score=90)
    prior["pluginDir"] = r"D:\fixture\checkout"
    prior["universal"] = {
        "findings": [
            {
                "ruleId": "OLD",
                "severity": "low",
                "filePath": r"D:\fixture\checkout\old\tool",
            }
        ],
    }

    def outputs() -> tuple[str, ...]:
        return tuple(
            reports.render_action_scan_output(
                result,
                output_format=mode,
                profile="default",
                policy_pass=True,
                raw_score=90,
                release_baseline=prior,
                workspace=str(tmp_path / "checkout"),
            )
            for mode in ("json", "text", "markdown", "sarif")
        )

    def historical(paths, root, *, uri_prefix=(), include_uri=False):
        # Test-only oracle for the retired lexical fallback, never production.
        result = {}
        for value in dict.fromkeys(paths):
            relative = None
            if value:
                path = type(root)(value)
                if path.is_absolute():
                    try:
                        path = path.relative_to(root)
                    except ValueError:
                        path = None
                elif PureWindowsPath(value).anchor:
                    path = None
                if path is not None and ".." not in path.parts:
                    relative = path.as_posix()
            uri = None
            if relative is not None and include_uri:
                with suppress(UnicodeEncodeError):
                    uri = quote((PurePath(*uri_prefix) / relative).as_posix(), errors="surrogateescape")
            result[value] = native.ProjectedLocation(relative, uri)
        return result

    with monkeypatch.context() as oracle:
        oracle.setattr(reports, "native_locations", historical)
        expected = outputs()
    assert outputs() == expected
    monkeypatch.setattr(native, "_MAX_LOCATIONS", 2)
    assert outputs() == expected

    original = native.runtime_answer
    deadlines: set[float] = set()
    split_sizes: list[int] = []

    def limited(feature, command, build, **options):
        wire = build()
        size = len(json.loads(wire)["paths"])
        deadlines.add(options["deadline"])
        split_sizes.append(size)
        if size > 1:
            return {
                "schema": "guard.scanner-action-report-locations.v2",
                "result": "limit",
            }
        return original(feature, command, wire, **options)

    monkeypatch.setattr(native, "runtime_answer", limited)
    assert list(native.native_locations(["docs/guide.txt", "résumé.py"], root) or ()) == [
        "docs/guide.txt",
        "résumé.py",
    ]
    assert split_sizes == [2, 1, 1]
    assert len(deadlines) == 1


def test_selected_report_projection_does_not_publish_after_bad_reply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(*_args: object, **_options: object) -> None:
        return None

    monkeypatch.setattr(native, "runtime_answer", refuse)
    with pytest.raises(native.NativeActionReportError, match="unavailable"):
        native.native_locations(["docs/example.md"], tmp_path)


def test_surrogate_paths_use_native_typed_locations(tmp_path: Path) -> None:
    if not runtime_offers("native-scanner-action-report-locations-v2", allow_bundled_helper=True):
        if os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
            pytest.fail("matching native typed locations required")
        pytest.skip("matching native runtime unavailable")
    locations = native.native_locations(["filename-\udcff", "filename-\ud800"], tmp_path, include_uri=True)
    assert locations["filename-\udcff"] == native.ProjectedLocation("filename-\udcff", "filename-%FF")
    assert locations["filename-\ud800"] == native.ProjectedLocation("filename-\ud800", None)


def test_no_native_location_helper_refuses(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(native, "runtime_answer", lambda *_args, **_kwargs: None)
    with pytest.raises(native.NativeActionReportError, match="unavailable"):
        native.native_locations(["docs/example.md"], tmp_path)


@pytest.mark.parametrize(
    "failure",
    ["refusal", "input_limit", "output_limit", "nested_reply", "second_batch", "wrong_request"],
)
def test_action_does_not_replace_outputs_after_location_refusal(
    failure: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from codex_plugin_scanner import action_runner

    plugin = tmp_path / "fixture-catalog"
    (plugin / ".codex-plugin").mkdir(parents=True)
    (plugin / ".codex-plugin" / "plugin.json").write_text(
        '{"name":"fixture-catalog","version":"1.0.0","description":"Fixture"}',
        encoding="utf-8",
    )
    report = tmp_path / "report.json"
    sidecar = tmp_path / "sidecar.json"
    report.write_text("previous report", encoding="utf-8")
    sidecar.write_text("previous sidecar", encoding="utf-8")
    for key, value in {
        "MODE": "scan",
        "PLUGIN_DIR": str(plugin),
        "FORMAT": "json",
        "OUTPUT": str(report),
        "UNIVERSAL_OUTPUT": str(sidecar),
        "ONLINE": "false",
        "PUBLISH_HINT": "false",
        "REPORT_TO_HOL": "false",
        "SUBMISSION_ENABLED": "false",
        "WRITE_STEP_SUMMARY": "false",
        "CISCO_SCAN": "off",
        "CISCO_MCP_SCAN": "off",
        "GITHUB_OUTPUT": str(tmp_path / "outputs.txt"),
        "GITHUB_EVENT_PATH": "",
    }.items():
        monkeypatch.setenv(key, value)

    calls = 0
    if failure == "second_batch":
        monkeypatch.setattr(native, "_MAX_LOCATIONS", 1)

    def refuse(_feature: str, _command: str, build: object, **options: object) -> dict[str, object] | None:
        nonlocal calls
        calls += 1
        if failure == "input_limit":
            monkeypatch.setattr(native, "_MAX_WIRE", 1)
        assert callable(build)
        wire = build()
        assert isinstance(wire, str)
        if failure == "second_batch" and calls == 1:
            return {
                "schema": "guard.scanner-action-report-locations.v2",
                "result": "locations",
                "request_sha256": hashlib.sha256(wire.encode("ascii")).hexdigest(),
                "locations": [{"relative": None, "uri": None}],
            }
        if failure == "wrong_request":
            return {
                "schema": "guard.scanner-action-report-locations.v2",
                "result": "locations",
                "request_sha256": "0" * 64,
                "locations": [],
            }
        if failure == "nested_reply":
            raise RecursionError("fixture decode limit")
        if failure == "output_limit":
            return {
                "schema": "guard.scanner-action-report-locations.v2",
                "result": "limit",
            }
        return None

    monkeypatch.setattr(native, "runtime_answer", refuse)
    assert action_runner.main() == 2
    diagnostic = capsys.readouterr().err
    expected = {
        "refusal": "were unavailable",
        "input_limit": "exceeded the input limit",
        "output_limit": "exceeded the output limit",
        "nested_reply": "were unavailable",
        "second_batch": "were unavailable",
        "wrong_request": "were unavailable",
    }
    assert expected[failure] in diagnostic
    if failure == "second_batch":
        assert calls == 2
    assert report.read_text(encoding="utf-8") == "previous report"
    assert sidecar.read_text(encoding="utf-8") == "previous sidecar"
    assert "action_exit_code=2" in (tmp_path / "outputs.txt").read_text(encoding="utf-8")


def test_action_reuses_sarif_and_annotation_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.action_report_native import ProjectedLocation

    root = tmp_path / "plugin"
    path = str(root / "docs" / "a b.md")
    finding = Finding("FIXTURE", Severity.HIGH, "security", "Fixture", "Fixture", file_path=path)
    result = ScanResult(90, "A", (), "2026-12-14T00:00:00Z", str(root), findings=(finding,))
    calls = 0

    def project(paths, base, *, uri_prefix, include_uri):
        nonlocal calls
        calls += 1
        assert list(paths) == [path]
        assert base == root
        assert uri_prefix == ("plugin",)
        assert include_uri
        return {path: ProjectedLocation("docs/a b.md", "plugin/docs/a%20b.md")}

    monkeypatch.setattr(reports, "native_locations", project)
    sarif, annotations = reports.prepare_action_scan_reports(
        result,
        output_format="sarif",
        profile="default",
        policy_pass=True,
        raw_score=90,
        release_baseline=None,
        workspace=str(tmp_path),
        include_annotations=True,
        universal_output="",
    )
    assert calls == 1
    assert annotations[0].file_path == "plugin/docs/a b.md"
    location = json.loads(sarif)["runs"][0]["results"][0]["locations"][0]
    assert location["physicalLocation"]["artifactLocation"]["uri"] == "plugin/docs/a%20b.md"


def test_action_json_sidecar_reuses_primary_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    result = ScanResult(90, "A", (), "2026-12-14T00:00:00Z", str(tmp_path / "plugin"))
    calls = 0
    original = reports.build_action_scan_payload

    def count(*args, **options):
        nonlocal calls
        calls += 1
        return original(*args, **options)

    monkeypatch.setattr(reports, "build_action_scan_payload", count)
    sidecar = tmp_path / "sidecar.json"
    rendered, annotations = reports.prepare_action_scan_reports(
        result,
        output_format="json",
        profile="default",
        policy_pass=True,
        raw_score=90,
        release_baseline=None,
        workspace=str(tmp_path),
        include_annotations=False,
        universal_output=str(sidecar),
    )
    assert annotations == ()
    assert calls == 1
    assert sidecar.read_text(encoding="utf-8") == rendered + "\n"


@pytest.mark.parametrize("mode", ["lint", "submit"])
def test_non_scan_action_skips_paths_without_annotation_consumer(
    mode: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from codex_plugin_scanner import action_runner

    plugin = tmp_path / "fixture-catalog"
    (plugin / ".codex-plugin").mkdir(parents=True)
    (plugin / ".codex-plugin" / "plugin.json").write_text(
        '{"name":"fixture-catalog","version":"1.0.0","description":"Fixture"}',
        encoding="utf-8",
    )
    report = tmp_path / "report.json"
    for key, value in {
        "MODE": mode,
        "PLUGIN_DIR": str(plugin),
        "FORMAT": "json",
        "OUTPUT": str(report),
        "ONLINE": "false",
        "PUBLISH_HINT": "false",
        "REPORT_TO_HOL": "false",
        "PR_COMMENT": "off",
        "SUBMISSION_ENABLED": "false",
        "WRITE_STEP_SUMMARY": "true",
        "GITHUB_STEP_SUMMARY": "",
        "CISCO_SCAN": "off",
        "CISCO_MCP_SCAN": "off",
        "GITHUB_EVENT_PATH": "",
    }.items():
        monkeypatch.setenv(key, value)

    def refuse(*_args: object) -> None:
        pytest.fail("no annotation consumer should have called the path projector")

    monkeypatch.setattr(action_runner, "action_report_findings", refuse)
    action_runner.main()
    assert report.exists()


@pytest.mark.parametrize("failure", ["invalid_format", "native_refusal"])
def test_unprepared_scan_summary_cannot_claim_no_findings(
    failure: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from dataclasses import replace

    from codex_plugin_scanner import action_runner

    plugin = tmp_path / "sample-plugin"
    (plugin / ".codex-plugin").mkdir(parents=True)
    (plugin / ".codex-plugin" / "plugin.json").write_text(
        '{"name":"sample-plugin","version":"1.0.0","description":"Sample plugin"}',
        encoding="utf-8",
    )
    summary = tmp_path / "step-summary.md"
    output = tmp_path / "report.json"
    settings = {
        "MODE": "scan",
        "FORMAT": "json",
        "PLUGIN_DIR": str(plugin),
        "OUTPUT": str(output),
        "ONLINE": "false",
        "REPORT_TO_HOL": "false",
        "PUBLISH_HINT": "false",
        "PR_COMMENT": "off",
        "SUBMISSION_ENABLED": "false",
        "WRITE_STEP_SUMMARY": "true",
        "GITHUB_STEP_SUMMARY": str(summary),
        "UPLOAD_SARIF": str(failure == "invalid_format").lower(),
        "CISCO_SCAN": "off",
        "CISCO_MCP_SCAN": "off",
    }
    for key, value in settings.items():
        monkeypatch.setenv(key, value)
    original = action_runner._scan_with_policy

    def scan_with_finding(*args, **kwargs):
        raw, result, profile, policy, effective, config, baseline = original(*args, **kwargs)
        finding = Finding("FIXTURE", Severity.HIGH, "security", "Synthetic finding", "Fixture")
        return (
            raw,
            replace(result, findings=(finding,)),
            profile,
            policy,
            effective,
            config,
            baseline,
        )

    monkeypatch.setattr(action_runner, "_scan_with_policy", scan_with_finding)
    if failure == "native_refusal":

        def refuse(*_args, **_kwargs):
            raise native.NativeActionReportError("Synthetic report error")

        monkeypatch.setattr(action_runner, "prepare_action_scan_reports", refuse)
    assert action_runner.main() == (1 if failure == "invalid_format" else 2)
    rendered = summary.read_text(encoding="utf-8")
    assert "Finding details could not be prepared." in rendered
    assert "No findings detected." not in rendered
    assert not output.exists()


@pytest.mark.parametrize("failure", ["report", "summary"])
def test_native_render_failure_records_completed_outputs_without_comment(
    failure: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from codex_plugin_scanner import action_runner
    from codex_plugin_scanner.native_report_render import NativeReportUnavailableError

    plugin = tmp_path / "fixture"
    (plugin / ".codex-plugin").mkdir(parents=True)
    (plugin / ".codex-plugin" / "plugin.json").write_text(
        '{"name":"fixture","version":"1.0.0","description":"Fixture"}', encoding="utf-8"
    )
    report, outputs, summary = (tmp_path / name for name in ("report.json", "outputs.txt", "summary.md"))
    event = tmp_path / "event.json"
    event.write_text('{"pull_request":{"number":1}}', encoding="utf-8")
    summary.write_text("previous summary", encoding="utf-8")
    for key, value in {
        "MODE": "scan",
        "PLUGIN_DIR": str(plugin),
        "FORMAT": "json",
        "OUTPUT": str(report),
        "ONLINE": "false",
        "PUBLISH_HINT": "false",
        "REPORT_TO_HOL": "false",
        "SUBMISSION_ENABLED": "false",
        "WRITE_STEP_SUMMARY": "true",
        "CISCO_SCAN": "off",
        "CISCO_MCP_SCAN": "off",
        "GITHUB_OUTPUT": str(outputs),
        "GITHUB_STEP_SUMMARY": str(summary),
        "GITHUB_EVENT_PATH": str(event),
        "GITHUB_EVENT_NAME": "pull_request",
        "GITHUB_TOKEN": "fixture-token-not-a-secret",
        "GITHUB_REPOSITORY": "example-owner/example-repo",
        "PR_COMMENT": "always",
    }.items():
        monkeypatch.setenv(key, value)

    def refuse(*_args, **_kwargs):
        raise NativeReportUnavailableError("synthetic native report refusal")

    def cannot_publish(*_args, **_kwargs):
        pytest.fail("incomplete rendering must not publish a PR comment")

    monkeypatch.setattr(action_runner, "upsert_pr_comment", cannot_publish)
    monkeypatch.setattr(action_runner, "build_scan_pr_comment_body", lambda **_kwargs: "verified synthetic comment")
    monkeypatch.setattr(action_runner, "_build_step_summary_lines", refuse)
    if failure == "report":
        monkeypatch.setattr(action_runner, "prepare_action_scan_reports", refuse)
    assert action_runner.main() == 2
    assert report.exists() == (failure == "summary")
    lines = outputs.read_text(encoding="utf-8").splitlines()
    assert "action_exit_code=2" in lines
    assert "report_path=" + (str(report) if failure == "summary" else "") in lines
    assert summary.read_text(encoding="utf-8") == "previous summary"
