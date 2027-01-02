"""Native drift preserves evidence authority and discloses only observed labels."""

from __future__ import annotations

import json
import os

import pytest

from codex_plugin_scanner import capabilities
from codex_plugin_scanner.capability_snapshot import json_hash
from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers
from codex_plugin_scanner.native_report_render import NativeReportUnavailableError


def _snapshot(*labels: str) -> dict[str, object]:
    facts = {"declared": ["fixture-private-claim"], "observed": list(labels)}
    return {**facts, "digest": json_hash(facts), "stdioDiscoveryVerified": True, "extra": "private-extra"}


def test_observed_drift_native_receipt_boundary(monkeypatch: pytest.MonkeyPatch) -> None:
    if not runtime_offers("native-scanner-report-render-v1", allow_bundled_helper=True):
        if os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
            pytest.fail("matching native report runtime required")
        pytest.skip("matching native report runtime not installed")
    current = _snapshot("transport:stdio", "capability:tools")
    former = _snapshot("transport:stdio", "capability:tasks")
    calls: list[str] = []
    original = capabilities.runtime_answer

    def inspect(feature, command, wire, **kwargs):
        body = json.loads(json.loads(wire)["body"])
        assert body["op"] == "observed_drift_ordered"
        assert set(body["current"]) == {"observed", "digest"}
        assert body["previous"] is None or set(body["previous"]) == {"observed", "digest"}
        assert "fixture-private-claim" not in wire and "private-extra" not in wire
        return original(feature, command, wire, **kwargs)

    def receipt():
        calls.append("measured")
        return True

    monkeypatch.setattr(capabilities, "runtime_answer", inspect)
    assert capabilities.observed_capability_drift(current, None, current_task_absence=receipt)["status"] == "observed"
    assert not calls
    unknown = capabilities.observed_capability_drift(current, former)
    assert unknown["status"] == "unknown"
    assert unknown["changedCapabilities"] == ["added:capability:tools"]
    changed = capabilities.observed_capability_drift(current, former, current_task_absence=receipt)
    assert calls == ["measured"]
    assert changed == {
        "status": "changed",
        "changedCapabilities": ["added:capability:tools", "removed:capability:tasks"],
        "observedCapabilities": ["capability:tools", "transport:stdio"],
        "observedCapabilityDigest": current["digest"],
        "baselineCapabilityDigest": former["digest"],
    }
    assert capabilities.observed_capability_drift(
        current, {**former, "digest": "bad"}, current_task_absence=receipt
    ) == {
        "status": "unknown",
        "changedCapabilities": [],
    }
    assert calls == ["measured"]

    monkeypatch.setattr(capabilities, "runtime_answer", lambda *_a, **_k: None)
    with pytest.raises(NativeReportUnavailableError):
        capabilities.observed_capability_drift(current, former)
