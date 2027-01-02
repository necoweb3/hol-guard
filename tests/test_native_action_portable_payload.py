"""Report location edits cannot alter the original source-bound evidence."""

from __future__ import annotations

import json
import os
from pathlib import PurePosixPath

import pytest

from codex_plugin_scanner.action_report_native import NativeActionReportError
from codex_plugin_scanner.action_scan_reports import _apply_path_edits, _portable_payload
from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers


def _fixture() -> dict[str, object]:
    return {
        "pluginDir": "/sample/project",
        "name": "/sample/project",
        "findings": [{"filePath": "/sample/project/file-\udcff"}, {"filePath": "/outside"}],
        "evidenceLocation": {"filePath": "/outside", "line": 7},
        "universal": {"findings": [{"filePath": "/sample/project/embedded.py"}], "resultHash": "source-bound"},
    }


def test_portable_payload_uses_separate_comparison() -> None:
    for feature in ("native-scanner-report-render-v1", "native-scanner-action-report-locations-v2"):
        if not runtime_offers(feature, allow_bundled_helper=True):
            if os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
                pytest.fail(f"matching native runtime must provide {feature}")
            pytest.skip(f"matching native runtime has no {feature}")
    original = _fixture()
    portable, comparison = _portable_payload(original, PurePosixPath("/sample/project"), with_diff=True)
    assert portable["pluginDir"] == "."
    assert portable["name"] == "plugin"
    assert portable["findings"] == [{"filePath": "file-\udcff"}, {"filePath": None}]
    assert portable["evidenceLocation"] == {"line": 7}
    assert json.dumps(portable["universal"]) == json.dumps(original["universal"])
    assert comparison["universal"] == {
        "findings": [{"filePath": "embedded.py"}],
        "resultHash": "source-bound",
    }
    assert original["pluginDir"] == "/sample/project"


def test_report_rejects_native_edits_to_hashed_evidence() -> None:
    original = _fixture()

    def key(text: str) -> list[int]:
        return list(map(ord, text))

    with pytest.raises(NativeActionReportError, match="source-bound evidence"):
        _apply_path_edits(original, [[[key("universal"), key("findings"), 0, key("filePath")], "set", key("wrong")]])
    with pytest.raises(NativeActionReportError, match="comparison edit"):
        _apply_path_edits(original, [[[key("pluginDir")], "set", key("wrong")]], comparison=True)
    for invalid_index in (-1, 2, True):
        invalid = [[[key("findings"), invalid_index, key("filePath")], "set", key("wrong")]]
        with pytest.raises(NativeActionReportError):
            _apply_path_edits(original, invalid)
    assert original == _fixture()
