"""Installed report output keeps historical field order and exact Unicode."""

from __future__ import annotations

import json
import os
from itertools import pairwise

import pytest
from codex_plugin_scanner.guard.mdm.runtime_request import runtime_answer, runtime_offers

from codex_plugin_scanner.native_capability_projection import _encode, decode_report_tree, project_ordered_report
from codex_plugin_scanner.native_report_render import project


@pytest.mark.parametrize("repetitions", [1, 6_000], ids=["small", "large-paged"])
@pytest.mark.parametrize("with_baseline", [False, True], ids=["no-baseline", "release-baseline"])
def test_installed_native_report_wires_preserve_exact_scalars(repetitions: int, with_baseline: bool) -> None:
    feature = "native-scanner-report-render-v1" + ("-large" if repetitions > 1 else "")
    if not runtime_offers(feature, allow_bundled_helper=True):
        if os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
            pytest.fail("matching native report runtime required")
        pytest.skip("matching native report runtime not installed")
    scalar = "fixture-\udcff-\ud800\udc80-\U00010080-\U000f0800-\U000f0000" * repetitions
    metadata = {"z": scalar, "a": {"z": 1, "a": 2}}
    request = {
        "op": "report_json_ordered",
        "has_release_baseline": with_baseline,
        "result": {
            "scope": "repository" if with_baseline else "plugin",
            "score": 100,
            "grade": "A",
            "ecosystems": [],
            "packages": [],
            "categories": [],
            "findings": [],
            "integrations": [
                {"name": scalar, "status": "complete", "message": scalar, "findings_count": 0, "metadata": metadata}
            ],
            "timestamp": "2027-01-01T00:00:00Z",
            "plugin_dir": scalar,
            "trust_report": None,
            "severity_counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
        },
        "guidance": {},
        "profile": "default",
        "policy_pass": True,
        "verify_pass": True,
        "tool_version": "fixture",
        "grade_label": "Excellent",
        "contributor_review": {"fixture": scalar},
        "universal": {"schemaVersion": "universal-scan-result.v1", "fixture": scalar, "resultHash": "original"},
        "verification": {"verify_pass": True} if with_baseline else None,
        "verification_payload": {"verify_pass": True} if with_baseline else None,
        "guard_coverage": {"fixture": True} if with_baseline else None,
    }
    encoded = _encode(request)
    assert isinstance(encoded, dict)
    observed: list[tuple[str, int]] = []

    def actual_answer(selected: str, command: str, frame: str, **kwargs):
        assert selected == feature
        assert command == "scanner-report-render" + ("-large" if repetitions > 1 else "")
        observed.append((command, json.loads(frame)["offset"]))
        return runtime_answer(selected, command, frame, **kwargs)

    reply = project(encoded, actual_answer)
    assert observed and observed[0][1] == 0
    assert (len(observed) > 1) == (repetitions > 1)
    assert all(a[1] < b[1] for a, b in pairwise(observed))
    assert isinstance(reply, str)
    report = decode_report_tree(json.loads(reply))
    assert isinstance(report, dict)
    assert list(report) == [
        "schema_version",
        "contributorReview",
        "tool_version",
        "profile",
        "policy_pass",
        "verify_pass",
        "scope",
        "score",
        "raw_score",
        "effective_score",
        "grade",
        "ecosystems",
        "packages",
        "summary",
        "trust",
        "categories",
        "findings",
        "timestamp",
        "pluginDir",
        "universal",
        *(
            ["verification", "releaseDiff", "repository", "plugins", "skippedTargets", "guardCoverage"]
            if with_baseline
            else []
        ),
    ]
    if with_baseline:
        assert report["releaseDiff"] is None
        keys = list(report)
        report["releaseDiff"] = {"scoreChange": 0}
        assert list(report) == keys
    assert report["pluginDir"] == scalar
    assert json.dumps(report["universal"]) == json.dumps(request["universal"])
    assert json.dumps(report["summary"]["integrations"][0]["metadata"]) == json.dumps(metadata)
    trust = project_ordered_report({"op": "trust_ordered", "timestamp": scalar, "trust_report": None}, runtime_answer)
    assert trust == {"total": 0.0, "execution": {"includeExternal": False, "computedAt": scalar}, "domains": []}
