"""Installed current and previous score decisions use only the selected runtime."""

from __future__ import annotations

import json
import time
from pathlib import Path
from zipfile import ZipFile

import pytest
from codex_plugin_scanner.guard.mdm import runtime_request
from codex_plugin_scanner.models import ScanResult

import codex_plugin_scanner
from codex_plugin_scanner import score_registry
from codex_plugin_scanner.guard import native_runtime
from tests import score_registry_historical_oracle as historical


def assert_installed_score_decision(
    kind: str, monkeypatch: pytest.MonkeyPatch, wheel: Path, selected_binary: Path
) -> None:
    package = Path(codex_plugin_scanner.__file__).resolve().parent
    with ZipFile(wheel) as archive:
        for name in (
            "score_registry.py",
            "score_decision.py",
            "guard/contracts/data/scanner/public-score-contract.v1.json",
        ):
            assert (package / name).read_bytes() == archive.read("codex_plugin_scanner/" + name)
    status = native_runtime.native_runtime_status()
    assert status.available and status.compatible and status.identity and status.capabilities
    assert status.identity.path.resolve() == selected_binary
    features = status.capabilities.features
    assert ("native-scanner-score-decision-v1" in features) == (kind == "current")
    helper = native_runtime.native_bundled_helper_status(deadline_monotonic=time.monotonic() + 5)
    assert helper.available and helper.compatible and helper.identity and helper.manifest and helper.capabilities
    assert "native-scanner-score-decision-v1" in helper.capabilities.features
    assert helper.identity.sha256 == helper.manifest.runtime_sha256
    target = selected_binary if kind == "current" else helper.identity.path.resolve()
    result = ScanResult(100, "A", (), "2026-12-30T00:00:00Z", "synthetic")
    coverage: score_registry.ScoreCoverage = {
        "applicableCheckCount": 2,
        "completedCheckCount": 2,
        "integrationCount": 0,
        "incompleteIntegrationCount": 0,
        "pointsCovered": 100,
        "pointsAvailable": 100,
        "coveragePercent": 100,
        "checkCoveragePercent": 100,
        "coverageFingerprint": "c" * 64,
        "analyzerGapCount": 0,
        "analyzerGaps": [],
    }

    def evaluate(registry=score_registry):
        return registry.evaluate_security_score(
            result,
            security_result=None,
            coverage=coverage,
            source_revision="a" * 40,
            package_digest="b" * 64,
            raw_score=100,
            effective_score=100,
            policy_pass=True,
            verify_pass=False,
            runtime_verified=False,
            freshness="fresh",
        )

    with monkeypatch.context() as prior:
        prior.setattr(runtime_request, "runtime_answer", lambda *args, **kwargs: None)
        expected = evaluate(historical)
    assert expected["safetyGate"] == "review"
    calls = []
    original = native_runtime._run_native_process

    def observe(path, args, **kwargs):
        if args == ("scanner-score-dimensions", "--stdin"):
            assert Path(path).resolve() == target
            payload = kwargs["input_text"]
            assert "synthetic" not in payload and "a" * 40 not in payload and "b" * 64 not in payload
            request = json.loads(payload)
            calls.append(request)
        return original(path, args, **kwargs)

    with monkeypatch.context() as current:
        current.setattr(native_runtime, "_run_native_process", observe)
        assert evaluate() == expected
    [request] = calls
    assert "decision" in request
    assert native_runtime.native_runtime_status().identity.path.resolve() == selected_binary
