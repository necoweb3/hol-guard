"""Artifact graph endpoint filtering uses one bounded native verdict per unique URL."""

from __future__ import annotations

import pytest

from codex_plugin_scanner import artifact_graph_wire, native_release_check
from codex_plugin_scanner.native_report_render import NativeReportUnavailableError


def test_report_endpoint_batch_preserves_order_and_rejects_private_destinations(monkeypatch) -> None:
    sent = []

    def surface(kind, values, name=""):
        assert kind == "hosts"
        sent.append(values)
        return ["example.org", None] if len(values) == 2 else None

    monkeypatch.setattr(native_release_check, "surface", surface)
    labels = (
        "tools:sample",
        "network_destinations:example.org",
        "network_destinations:example.org",
        "network_destinations:local.internal",
        "network_destinations:https://example.org/private?secret=synthetic",
    )
    assert artifact_graph_wire.without_private_endpoints(labels) == labels[:3]
    assert sent == [["https://example.org", "https://local.internal"]]


def test_invalid_endpoint_batch_refuses_the_report(monkeypatch) -> None:
    monkeypatch.setattr(native_release_check, "surface", lambda *_a, **_k: ["wrong", "extra"])
    with pytest.raises(NativeReportUnavailableError):
        _ = artifact_graph_wire.without_private_endpoints(("network_destinations:example.org",))
