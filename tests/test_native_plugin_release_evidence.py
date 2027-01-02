"""Public plugin-release evidence transport and publication boundary."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import time
from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from codex_plugin_scanner import native_plugin_release_evidence as native
from codex_plugin_scanner import plugin_release_runner as runner
from codex_plugin_scanner.guard import native_runtime
from codex_plugin_scanner.native_release_check import _decode_text
from codex_plugin_scanner.plugin_release_evidence import (
    CLAIM,
    SCHEMA_VERSION,
    PluginReleaseEvidence,
    build_plugin_release_evidence,
    plugin_release_evidence_dict,
    project_plugin_release_public_facts,
)
from codex_plugin_scanner.plugin_release_sbom import PluginReleaseSbom, SbomSummary
from codex_plugin_scanner.score_registry import SCORE_DIMENSION_WEIGHTS
from tests.test_plugin_release_evidence import CHECK_REPORT, _runner_env

FEATURE = "native-scanner-report-render-v1"
COMMANDS = {"scanner-report-render", "scanner-report-render-large"}
STAMP = datetime(2026, 10, 24, 12, 0, tzinfo=timezone.utc)
NORMAL_SHA = "06702686030cb91b2b317554a8802700406d6e9a84b0d3341916931e4733d61d"
SBOM = SbomSummary(format="CycloneDX", spec_version="1.6", sha256="b" * 64, components=4)
SBOM_DOCUMENT = '{"bomFormat":"CycloneDX","specVersion":"1.6"}\n'
PRIVATE_MARKERS = (
    "private-local-argument",
    "private-query-value",
    "private-env-value with spaces",
    "private-diagnostic-message",
    "private-diagnostic-path",
    "private-header-value",
    "private-script-path",
    "private-hook-path",
    "private-scanner-finding",
)


def _parameters(report: dict[str, Any], **overrides: Any) -> dict[str, Any]:
    return {
        "repository": "acme/weather-tools",
        "commit_sha": "a" * 40,
        "ref": "refs/tags/v1.2.0",
        "workflow_run_id": "123",
        "guard_version": "3.57.0",
        "scan_profile": "default",
        "score": 96,
        "grade": "A",
        "max_severity": "low",
        "findings_total": 1,
        "check_report": report,
        "visibility": "public",
        "generated_at": STAMP,
        **overrides,
    }


def _private_report() -> dict[str, Any]:
    report: dict[str, Any] = deepcopy(CHECK_REPORT)
    plugin = report["plugin"]
    plugin["name"] = "météo 🧪"
    plugin["hooks"] = "private-hook-path"
    plugin["mcp_servers"] = {
        # Two names withheld after the raw-name sort surround a normal name.
        "a!": {
            "command": "/private-script-path/npx",
            "args": ["-y", "@acme/first-mcp", "private-local-argument"],
            "env": {"TOKEN": "TOKEN_NAME", "MODE": "private-env-value with spaces"},
        },
        "middle": {"command": "node", "args": ["private-script-path/index.js"]},
        "z!": {
            "url": "https://api.example.com/mcp?token=private-query-value",
            "headers": {"Authorization": "private-header-value ${REMOTE_TOKEN}"},
        },
    }
    report["diagnostics"] = [
        {"code": "Z", "path": "private-diagnostic-path", "message": "private-diagnostic-message"},
        {"code": "A"},
        {"code": "Z"},
    ]
    report["runtimes"] = [
        {"runtime": "x", "supported": True},
        {"runtime": "a", "supported": False},
        {"runtime": "x", "supported": False},
    ]
    report["summary"] = {"errors": 10**110, "warnings": 2}
    return report


def _dimensions() -> dict[str, dict[str, object]]:
    return {
        key: {"score": 42, "weight": weight, "evidence": "météo 🧪"} for key, weight in SCORE_DIMENSION_WEIGHTS.items()
    }


def _assert_public_wire(text: str) -> None:
    wire = json.loads(text)
    assert wire["schema"] == "guard.plugin-release-public-facts.v1"
    assert [row["name"] for row in wire["mcp_servers"]] == ["withheld", "middle", "withheld"]
    assert [row["command"] for row in wire["mcp_servers"]] == ["npx", "node", None]
    assert wire["mcp_servers"][2]["host"] == "api.example.com"
    assert wire["mcp_servers"][0]["env_vars"] == ["TOKEN_NAME"]
    assert wire["mcp_servers"][2]["env_vars"] == ["REMOTE_TOKEN"]
    assert wire["check_codes"] == ["A", "Z"]
    assert wire["runtimes"] == [
        {"runtime": "a", "supported": False},
        {"runtime": "x", "supported": True},
        {"runtime": "x", "supported": False},
    ]
    assert wire["check_errors"] == 10**110
    assert all(marker not in text for marker in PRIVATE_MARKERS)
    assert not {"check_report", "diagnostics", "findings", "raw_manifest", "credentials"} & set(wire)
    for server in wire["mcp_servers"]:
        assert set(server) == {"name", "transport", "command", "package", "host", "env_vars"}


def _compose_input(frame: str) -> str:
    raw = json.loads(frame)
    assert raw["schema"] == "guard.scanner-report-render.v1"
    assert raw["offset"] == 0
    body = json.loads(raw["body"])
    assert body["op"] == "release_evidence_compose"
    return json.dumps(_decode_text(body["facts"]), sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _page(frame: str, raw: str) -> dict[str, object]:
    data = raw.encode("ascii")
    return {
        "schema": "guard.scanner-report-render.v1",
        "result": "page",
        "start": 0,
        "next": len(data),
        "total": len(data),
        "request_sha256": hashlib.sha256(frame.encode("ascii")).hexdigest(),
        "result_sha256": hashlib.sha256(data).hexdigest(),
        "data": base64.b64encode(data).decode("ascii"),
    }


def _historical_json(evidence: PluginReleaseEvidence) -> str:
    # Frozen test oracle only, never a production fallback.
    return json.dumps(plugin_release_evidence_dict(evidence), sort_keys=True, indent=2, ensure_ascii=True) + "\n"


def _canonical_reply(input_text: str) -> dict[str, Any]:
    wire = json.loads(input_text)
    document = {key: value for key, value in wire.items() if key != "schema"}
    document.update(schema_version=SCHEMA_VERSION, claim=CLAIM, sensitive_content_included=False)
    body = json.dumps(document, sort_keys=True, indent=2, ensure_ascii=True) + "\n"
    return {
        "schema": "guard.plugin-release-evidence-result.v1",
        "request_sha256": hashlib.sha256(input_text.encode("ascii")).hexdigest(),
        "body": body,
        "sha256": hashlib.sha256(body.encode("ascii")).hexdigest(),
        "check_passed": wire["check_passed"],
        "weighted_score": wire.get("weighted_score"),
        "supported_runtimes": sum(row["supported"] is True for row in wire["runtimes"]),
    }


def _runner_setup(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, report: dict[str, Any]) -> Path:
    for key in ("SCANNER_JSON_PATH", "WEIGHTED_SCORE", "SBOM_PATH", "PLUGIN_DIR"):
        monkeypatch.delenv(key, raising=False)
    output = _runner_env(monkeypatch, tmp_path, report)

    def fixed(**kwargs: Any) -> dict[str, object]:
        return project_plugin_release_public_facts(generated_at=STAMP, **kwargs)

    monkeypatch.setattr(runner, "project_plugin_release_public_facts", fixed)
    return output


def _runner_expected(report: dict[str, Any], *, sbom: SbomSummary | None = None, **kwargs: Any) -> str:
    evidence = build_plugin_release_evidence(
        **_parameters(
            report,
            ref="refs/heads/main",
            workflow_run_id="9",
            score=88,
            grade="B",
            max_severity="medium",
            findings_total=3,
            **kwargs,
        )
    )
    return _historical_json(replace(evidence, sbom=sbom))


def _no_legacy(*_args: Any, **_kwargs: Any) -> Any:
    pytest.fail("unexpected native dispatch or legacy composer call")


def _artifact_bytes(text: str) -> bytes:
    # Keep Path.write_text's existing platform newline behavior unchanged.
    return text.replace("\n", os.linesep).encode("ascii")


def test_runner_current_public_wire_and_exact_outputs(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    report = _private_report()
    output = _runner_setup(monkeypatch, tmp_path, report)
    scanner = tmp_path / "scanner.json"
    scanner.write_text(
        json.dumps(
            {
                "findings": [{"description": "private-scanner-finding"}],
                "universal": {"decision": {"weightedScore": 77, "scoreDimensions": _dimensions()}},
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("SCANNER_JSON_PATH", str(scanner))
    sbom = tmp_path / "sbom.json"
    monkeypatch.setenv("SBOM_PATH", str(sbom))
    monkeypatch.setattr(runner, "build_plugin_release_sbom", lambda **_kwargs: PluginReleaseSbom(SBOM_DOCUMENT, SBOM))
    expected = _runner_expected(report, sbom=SBOM, weighted_score=77, score_dimensions=_dimensions())
    calls: list[str] = []

    def reply(feature: str, command: str, frame: str, **options: Any) -> dict[str, object]:
        assert feature == FEATURE and command in COMMANDS and options["reject_duplicate_reply_keys"] is True
        input_text = _compose_input(frame)
        calls.append(input_text)
        _assert_public_wire(input_text)
        return _page(frame, json.dumps(_canonical_reply(input_text)))

    monkeypatch.setattr(native, "runtime_answer", reply)
    assert runner.main(["evidence"]) == 0
    assert len(calls) == 1
    assert (tmp_path / "evidence.json").read_bytes() == _artifact_bytes(expected)
    assert sbom.read_bytes() == _artifact_bytes(SBOM_DOCUMENT)
    fields = dict(line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines())
    assert fields == {
        "evidence_path": str(tmp_path / "evidence.json"),
        "sbom_path": str(sbom),
        "sbom_components": "4",
        "evidence_sha256": hashlib.sha256(expected.encode("ascii")).hexdigest(),
        "check_passed": "true",
        "weighted_score": "77",
        "supported_runtimes": "1",
    }


@pytest.mark.parametrize(
    "fault",
    [
        "exit",
        "timeout",
        "output-limit",
        "containment",
        "capture-incomplete",
        "not-json",
        "outer-duplicate",
        "outer-nan",
        "outer-infinity",
        "outer-overflow",
        "outer-float",
        "outer-depth",
        "schema",
        "request-digest",
        "body-digest",
        "body-extra",
        "body-duplicate",
        "body-noncanonical",
        "body-extra-newline",
        "body-nan",
        "body-infinity",
        "body-overflow",
        "body-float",
        "body-depth",
        "body-near-depth",
        "check-bool",
        "weighted-bool",
        "supported-bool",
    ],
)
def test_selected_failure_keeps_all_existing_artifacts(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str], fault: str
) -> None:
    output = _runner_setup(monkeypatch, tmp_path, _private_report())
    evidence = tmp_path / "evidence.json"
    sbom = tmp_path / "sbom.json"
    for path in (evidence, sbom, output):
        path.write_bytes(b"previous artifact\n")
    monkeypatch.setenv("SBOM_PATH", str(sbom))
    monkeypatch.setattr(runner, "build_plugin_release_sbom", lambda **_kwargs: PluginReleaseSbom(SBOM_DOCUMENT, SBOM))
    calls: list[str] = []

    def reply(feature: str, command: str, frame: str, **_options: Any) -> dict[str, object] | None:
        assert feature == FEATURE and command in COMMANDS
        input_text = _compose_input(frame)
        calls.append(input_text)
        _assert_public_wire(input_text)
        answer = _canonical_reply(input_text)
        if fault in {"exit", "timeout", "output-limit", "containment", "capture-incomplete"}:
            return None
        elif fault == "schema":
            answer["schema"] = "wrong"
        elif fault == "request-digest":
            answer["request_sha256"] = "0" * 64
        elif fault == "body-digest":
            answer["sha256"] = "0" * 64
        elif fault.startswith("body-"):
            body = answer["body"]
            if fault == "body-extra":
                document = json.loads(body)
                document["private"] = "private-scanner-finding"
                body = json.dumps(document, sort_keys=True, indent=2, ensure_ascii=True) + "\n"
            elif fault == "body-duplicate":
                body = body.replace('"agents": 0', '"agents": 0, "agents": 0', 1)
            elif fault == "body-noncanonical":
                body = json.dumps(json.loads(body), separators=(",", ":"), ensure_ascii=True) + "\n"
            elif fault == "body-extra-newline":
                body += "\n"
            elif fault in {"body-nan", "body-infinity", "body-overflow", "body-float", "body-depth", "body-near-depth"}:
                depth = 1_200 if fault == "body-depth" else 900
                token = {
                    "body-nan": "NaN",
                    "body-infinity": "Infinity",
                    "body-overflow": "1e400",
                    "body-float": "0.0",
                }.get(fault, "[" * depth + "0" + "]" * depth)
                body = body.replace('"agents": 0', f'"agents": {token}', 1)
            answer["body"] = body
            answer["sha256"] = hashlib.sha256(body.encode("ascii")).hexdigest()
        elif fault == "check-bool":
            answer["check_passed"] = 1
        elif fault == "weighted-bool":
            answer["weighted_score"] = False
        elif fault == "supported-bool":
            answer["supported_runtimes"] = True
        raw = json.dumps(answer)
        if fault == "not-json":
            raw = "private-scanner-finding"
        elif fault == "outer-duplicate":
            raw = raw.replace('"check_passed": true', '"check_passed": true, "check_passed": true', 1)
        elif fault in {"outer-nan", "outer-infinity", "outer-overflow", "outer-float", "outer-depth"}:
            token = {
                "outer-nan": "NaN",
                "outer-infinity": "Infinity",
                "outer-overflow": "1e400",
                "outer-float": "0.0",
            }.get(fault, "[" * 1_200 + "0" + "]" * 1_200)
            raw = raw.replace('"weighted_score": null', f'"weighted_score": {token}', 1)
        return _page(frame, raw)

    monkeypatch.setattr(native, "runtime_answer", reply)
    assert runner.main(["evidence"]) == 2
    assert len(calls) == 1
    for path in (evidence, sbom, output):
        assert path.read_bytes() == b"previous artifact\n"
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "Could not build native release evidence.\n"


@pytest.mark.parametrize("variant", ["lone", "output-bound", "input-bound"])
def test_native_composer_accepts_prior_python_only_shapes(variant: str) -> None:
    report = _private_report()
    if variant == "lone":
        report["plugin"]["name"] = "x\ud800"
    else:
        report["diagnostics"] = [{"code": "x" * (1_100_000 if variant == "output-bound" else 6 * 1024 * 1024)}]
    facts = project_plugin_release_public_facts(**_parameters(report))
    expected = _historical_json(build_plugin_release_evidence(**_parameters(report)))
    answer = native.compose_required(facts, None)
    assert answer.body == expected
    assert answer.sha256 == hashlib.sha256(expected.encode("ascii")).hexdigest()


def test_unavailable_native_composer_does_not_publish(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    output = _runner_setup(monkeypatch, tmp_path, _private_report())
    evidence = tmp_path / "evidence.json"
    for path in (evidence, output):
        path.write_bytes(b"previous artifact\n")
    monkeypatch.setattr(native, "runtime_answer", lambda *_args, **_kwargs: None)
    assert runner.main(["evidence"]) == 2
    assert evidence.read_bytes() == output.read_bytes() == b"previous artifact\n"


@pytest.mark.parametrize("name", ["x\ud800", "x\ud83e\uddea"])
def test_explicit_python_surrogate_code_units_round_trip(name: str) -> None:
    report: dict[str, Any] = deepcopy(CHECK_REPORT)
    report["plugin"]["name"] = name
    facts = project_plugin_release_public_facts(**_parameters(report))
    assert facts["plugin_name"] == name
    expected = _historical_json(build_plugin_release_evidence(**_parameters(report)))
    assert native.compose_required(facts, None).body == expected


def _assert_installed_plugin_release_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, kind: str, selected: tuple[Path, str, str]
) -> None:
    """Actual installed current/prior proof called by the existing CI selector."""
    from zipfile import ZipFile

    import codex_plugin_scanner

    package = Path(codex_plugin_scanner.__file__).resolve().parent
    with ZipFile(os.environ["HOL_GUARD_SURFACE_INSTALLED_WHEEL"]) as archive:
        for filename in ("native_plugin_release_evidence.py", "plugin_release_evidence.py", "plugin_release_runner.py"):
            assert (package / filename).read_bytes() == archive.read("codex_plugin_scanner/" + filename)
    for module in (native, runner):
        assert Path(module.__file__).resolve().is_relative_to(package)
    status = native_runtime.native_runtime_status()
    assert status.capabilities is not None
    if FEATURE in status.capabilities.features:
        assert kind == "current" and status.identity is not None
        expected_path = selected[0]
    else:
        assert kind == "previous"
        assert status.identity is not None and status.identity.path.resolve() == selected[0].resolve()
        bundled = native_runtime.native_bundled_helper_status(deadline_monotonic=time.monotonic() + 10.0)
        assert bundled.available and bundled.compatible and bundled.manifest is not None
        assert bundled.identity is not None and bundled.capabilities is not None
        assert FEATURE in bundled.capabilities.features
        expected_path = bundled.identity.path.resolve()
    real_call = native_runtime._run_native_process
    calls: list[str] = []

    def observe(path: Path, args: tuple[str, ...], **kwargs: Any):
        if args[0] in COMMANDS:
            frame = json.loads(kwargs["input_text"])
            body = json.loads(frame["body"])
            if body["op"] == "release_evidence_compose":
                assert path.resolve() == expected_path
                calls.append(_compose_input(kwargs["input_text"]))
        return real_call(path, args, **kwargs)

    monkeypatch.setattr(native_runtime, "_run_native_process", observe)
    normal = _parameters(CHECK_REPORT)
    old = _historical_json(build_plugin_release_evidence(**normal))
    assert hashlib.sha256(old.encode("ascii")).hexdigest() == NORMAL_SHA
    answer = native.compose_required(project_plugin_release_public_facts(**normal), None)
    assert answer.body == old and answer.sha256 == NORMAL_SHA
    assert answer.check_passed is True and answer.weighted_score is None and answer.supported_runtimes == 2
    assert len(calls) == 1
    report = _private_report()
    wide = _parameters(
        report,
        workflow_run_id="１２²",
        findings_total=10**80,
        visibility="private",
        weighted_score=77,
        score_dimensions=_dimensions(),
    )
    expected = _historical_json(replace(build_plugin_release_evidence(**wide), sbom=SBOM))
    answer = native.compose_required(project_plugin_release_public_facts(**wide), SBOM)
    assert answer.body == expected and answer.sha256 == hashlib.sha256(expected.encode("ascii")).hexdigest()
    assert answer.weighted_score == 77 and answer.supported_runtimes == 1
    assert len(calls) == 2
    _assert_public_wire(calls[-1])
    output = _runner_setup(monkeypatch, tmp_path, report)
    expected = _runner_expected(report)
    assert runner.main(["evidence"]) == 0
    assert (tmp_path / "evidence.json").read_bytes() == _artifact_bytes(expected)
    assert len(calls) == 3
    _assert_public_wire(calls[-1])
    fields = dict(line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines())
    assert fields["evidence_sha256"] == hashlib.sha256(expected.encode("ascii")).hexdigest()
    assert fields["check_passed"] == "true" and fields["supported_runtimes"] == "1"


def test_release_check_transport_omits_private_report_fields() -> None:
    from codex_plugin_scanner.release_surface_wire import report_wire

    facts = report_wire(_private_report())
    serialized = json.dumps(facts)
    assert all(marker not in serialized for marker in PRIVATE_MARKERS)
    servers = facts["plugin"]["mcp_servers"]
    assert servers["a!"]["command"] == "npx"
    assert servers["a!"]["args"] == ["--", "@acme/first-mcp"]
    assert servers["z!"]["url"] == "https://api.example.com"
    assert "REMOTE_TOKEN" in serialized


def test_registered_release_receipt_survives_optional_native_display_failure(monkeypatch, tmp_path: Path) -> None:
    output = _runner_setup(monkeypatch, tmp_path, CHECK_REPORT)
    Path(os.environ["EVIDENCE_PATH"]).write_text("{}", encoding="utf-8")
    monkeypatch.setenv("REGISTER_RELEASE", "true")
    monkeypatch.setattr(
        runner,
        "register_plugin_release_evidence",
        lambda **_: {
            "status": "recorded",
            "releaseUrl": "https://hol.org/registry/plugins/sample/releases",
            "offerUrl": "https://hol.org/guard/plugins/promote?plugin=sample",
            "changes": {"previousVersion": "1", "flags": [{"kind": "server", "text": "sample"}]},
        },
    )

    def no_projection(*_args, **_kwargs):
        raise runner.NativeReportUnavailableError("synthetic unavailable")

    monkeypatch.setattr(runner, "runtime_answer", no_projection)
    assert runner.register_step() == 0
    lines = output.read_text(encoding="utf-8").splitlines()
    assert "release_status=recorded" in lines
    assert "release_url=https://hol.org/registry/plugins/sample/releases" in lines
    assert "offer_url=" in lines and "changes=" in lines
