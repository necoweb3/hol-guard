"""Native release admission keeps the attested document exactly compatible."""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import cast

import pytest

from codex_plugin_scanner import plugin_release_runner, plugin_release_sbom
from codex_plugin_scanner import plugin_release_sbom_admission as admission
from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers
from tests.test_plugin_release_evidence import CHECK_REPORT, _runner_env
from tests.test_plugin_release_sbom import _plugin, _sbom

_FEATURE = "native-release-sbom-admission-v1"


def _require_native() -> None:
    if not all(
        runtime_offers(feature, allow_bundled_helper=True) for feature in (_FEATURE, "native-scanner-report-render-v1")
    ):
        if os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
            pytest.fail("matching release SBOM runtime required")
        pytest.skip("matching release SBOM runtime unavailable")


def _absent(*_args: object, **_kwargs: object) -> None:
    return None


def test_cross_frame_component_selection_preserves_exact_release_bytes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _require_native()
    plugin = _plugin(tmp_path)
    # Duplicate a requirement across files. The lexically earlier non-ASCII
    # filename wins and remains escaped only in Python's canonical JSON.
    _ = (plugin / "requirements-測定.txt").write_text(
        "Foo_Bar==1.0.0\nnew-synthetic-package==1.2.3\n", encoding="utf-8"
    )
    monkeypatch.setattr(admission, "_FRAME_ROWS", 3)

    # Historical selection is an independent test oracle, not a production fallback.
    def historical(plugin_dir, servers):
        found = plugin_release_sbom._locked_components(plugin_dir)
        locked = {(row.ecosystem, row.name) for row in found}
        found.extend(
            row
            for row in plugin_release_sbom.launcher_components(servers)
            if row.version is not None or (row.ecosystem, row.name) not in locked
        )
        unique = {}
        for row in found:
            unique.setdefault(row.purl, row)
        return sorted(unique.values(), key=lambda row: row.purl)

    with monkeypatch.context() as old:
        old.setattr(plugin_release_sbom, "_release_components", historical)
        expected = _sbom(plugin)
    with monkeypatch.context() as absent:
        absent.setattr(admission, "runtime_answer", _absent)
        with pytest.raises(admission.NativeReleaseSbomAdmissionError):
            _sbom(plugin)

    original: Callable[..., dict[str, object] | None] = admission.runtime_answer
    deadlines: list[float] = []
    observed_starts: list[int] = []

    def checked(
        feature: str,
        command: str,
        prepare: Callable[[], dict[str, object]],
        *,
        deadline: float,
        **kwargs: object,
    ) -> dict[str, object] | None:
        deadlines.append(deadline)

        def materialize() -> dict[str, object]:
            frame = prepare()
            assert set(frame) == {"schema", "cap", "start", "prior", "rows"}
            observed_starts.append(cast(int, frame["start"]))
            rows = cast(list[tuple[int, bool, bool]], frame["rows"])
            assert all((type(row[0]), type(row[1]), type(row[2])) == (int, bool, bool) for row in rows)
            prior = cast(list[tuple[int, int]], frame["prior"])
            assert all((type(rank), type(ordinal)) == (int, int) for rank, ordinal in prior)
            serialized = json.dumps(frame)
            for private in ("weather", "requirements", "https", "0123abc", "1.2.3", "synthetic"):
                assert private not in serialized
            return frame

        return original(feature, command, materialize, deadline=deadline, **kwargs)

    monkeypatch.setattr(admission, "runtime_answer", checked)
    assert not hasattr(plugin_release_sbom, "_legacy_selection")
    actual = _sbom(plugin)
    assert actual == expected and actual is not None
    assert actual.summary.sha256 == hashlib.sha256(actual.document.encode()).hexdigest()
    assert "\\u6e2c\\u5b9a" in actual.document
    components = cast(list[dict[str, object]], json.loads(actual.document)["components"])
    selected = next(component for component in components if component["purl"] == "pkg:pypi/foo-bar@1.0.0")
    assert selected["properties"] == [{"name": "hol:source", "value": "requirements-測定.txt"}]
    assert len(observed_starts) > 2 and observed_starts == [3 * index for index in range(len(observed_starts))]
    assert len(set(deadlines)) == 1


def test_native_cap_is_global_and_does_not_truncate() -> None:
    _require_native()
    # More than one natural frame, with a repeated candidate in the second.
    purls = [f"pkg:pypi/example-{index:05d}@1" for index in range(40_001)]
    purls.insert(34_000, purls[0])
    facts = [(False, False)] * len(purls)
    assert admission.select_component_ordinals(purls, facts, 40_000) == []
    selected = admission.select_component_ordinals(purls, facts, 40_001)
    assert selected is not None
    assert len(selected) == 40_001 and selected[0] == 0 and 34_000 not in selected


@pytest.mark.parametrize("failure", ["refusal", "malformed", "false-omit", "deep"])
def test_later_native_refusal_preserves_both_release_outputs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    failure: str,
) -> None:
    outputs = _runner_env(monkeypatch, tmp_path, cast(dict[str, object], CHECK_REPORT))
    monkeypatch.setenv("PLUGIN_DIR", str(_plugin(tmp_path)))
    sbom_path = tmp_path / "sbom.cdx.json"
    evidence_path = tmp_path / "evidence.json"
    monkeypatch.setenv("SBOM_PATH", str(sbom_path))
    _ = sbom_path.write_bytes(b"existing sbom")
    _ = evidence_path.write_bytes(b"existing evidence")
    monkeypatch.setattr(admission, "_FRAME_ROWS", 1)
    calls: list[float] = []

    def answer(
        _feature: str,
        _command: str,
        prepare: Callable[[], dict[str, object]],
        *,
        deadline: float,
        **_kwargs: object,
    ) -> dict[str, object] | None:
        calls.append(deadline)
        payload = prepare()
        rows = cast(list[tuple[int, bool, bool]], payload["rows"])
        if len(calls) == 1:
            return {"schema": payload["schema"], "oversize": False, "winners": [[rows[0][0], 0]]}
        if failure in {"malformed", "false-omit"}:
            return {"schema": payload["schema"], "oversize": failure == "false-omit", "winners": []}
        if failure == "deep":
            raise RecursionError
        return None

    monkeypatch.setattr(admission, "runtime_answer", answer)
    assert not hasattr(plugin_release_sbom, "_legacy_selection")
    assert plugin_release_runner.main(["evidence"]) == 2
    assert capsys.readouterr().err == "Could not build release SBOM: native_release_sbom_admission_unavailable\n"
    assert len(calls) == 2 and calls[0] == calls[1]
    assert sbom_path.read_bytes() == b"existing sbom"
    assert evidence_path.read_bytes() == b"existing evidence"
    assert not outputs.exists() or outputs.read_text(encoding="utf-8") == ""


@pytest.mark.parametrize("flag", ["dev", "link"])
def test_ignored_npm_entries_do_not_frame_unused_oversized_text(flag: str) -> None:
    from codex_plugin_scanner import plugin_release_sbom as sbom

    oversized = '"' * (9 * 1024 * 1024)
    candidate = sbom._npm_fields("sample", {flag: True, "version": oversized, "integrity": oversized})
    assert candidate["entry"] == {
        "dev": flag == "dev",
        "link": flag == "link",
        "optional": False,
        "devOptional": False,
        "version": None,
        "integrity": None,
    }
    assert len(json.dumps(candidate)) < 256
