"""Native stored artifact export accepts only evidence for captured rows."""

from __future__ import annotations

import json
import os
from datetime import datetime, tzinfo
from pathlib import Path
from types import SimpleNamespace
from typing import cast

import pytest

from codex_plugin_scanner.guard import aibom_cli, native_aibom_stored_export
from codex_plugin_scanner.guard.harness_context import HarnessContext
from tests.aibom_historical_row_oracle import _artifact_rows_from_store as historical_rows

_SCHEMA = "guard.aibom-stored-export.v2"
_GENERATED = "2030-01-01T00:00:00Z"


class CapturedStore:
    def __init__(self, row: dict[str, object]) -> None:
        self.row = row
        self.reads = 0

    def list_inventory(self) -> list[dict[str, object]]:
        self.reads += 1
        return [dict(self.row)]


def _row(home: Path) -> dict[str, object]:
    return {
        "harness": "sample",
        "artifact_id": "notes",
        "artifact_name": "Fixture Notes",
        "artifact_type": "skill_file",
        "config_path": str(home / "notes.md"),
        "present": True,
    }


@pytest.mark.parametrize("mismatch", [False, True])
def test_projected_rows_only_enrich_the_captured_skill(
    mismatch: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = CapturedStore(_row(tmp_path))
    context = HarnessContext(tmp_path, None, tmp_path)
    requests: list[dict[str, object]] = []
    observed: list[object] = []
    nonce = "a" * 64

    def report(_feature: str, _command: str, wire: str, **_kwargs: object) -> dict[str, object]:
        request = cast("dict[str, object]", json.loads(wire))
        requests.append(request)
        if len(requests) == 1:
            artifact = {
                "artifact_id": "notes",
                "name": "Fixture Notes",
                "artifact_type": "skill_file",
                "config_path": str(tmp_path / ("different.md" if mismatch else "notes.md")),
            }
            return {
                "schema": _SCHEMA,
                "result": "needs_local_trust",
                "binding": nonce,
                "requests": [{"index": 0, "artifact_json": json.dumps(artifact)}],
            }
        assert request == {
            "schema": _SCHEMA,
            "action": {
                "kind": "complete",
                "batch": cast("dict[str, object]", requests[0]["action"])["batch"],
                "binding": nonce,
                "evidence": [{"index": 0, "metadata": '{"versionInfo":{"label":"fixture"}}'}],
            },
        }
        projected = {**store.row, "config_path": "{home}/notes.md", "trust_verdict": "unknown"}
        return {"schema": _SCHEMA, "result": "complete", "rows_json": [json.dumps(projected)]}

    def enrich(artifact: SimpleNamespace, **_kwargs: object) -> dict[str, object]:
        observed.append(artifact)
        return {"versionInfo": {"label": "fixture"}}

    monkeypatch.setattr(native_aibom_stored_export, "runtime_offers", lambda _feature, **_kwargs: True)
    monkeypatch.setattr(native_aibom_stored_export, "runtime_answer", report)
    monkeypatch.setattr(aibom_cli, "apply_local_trust_metadata", enrich)
    monkeypatch.setattr(
        native_aibom_stored_export, "project_attributions", lambda artifacts, *_args, **_kwargs: [None] * len(artifacts)
    )
    if mismatch:
        with pytest.raises(native_aibom_stored_export.NativeStoredExportError):
            native_aibom_stored_export.project_stored_export(store, (), context, generated_at=_GENERATED)
        assert observed == [] and len(requests) == 1
    else:
        rows = native_aibom_stored_export.project_stored_export(store, (), context, generated_at=_GENERATED)
        assert rows and rows[0]["config_path"] == "{home}/notes.md"
        assert len(requests) == 2 and len(observed) == 1
        assert str(tmp_path) not in json.dumps(rows)
    assert store.reads == 1


def test_capable_stored_export_refuses_a_wrong_result_without_rereading(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = CapturedStore(_row(tmp_path))
    context = HarnessContext(tmp_path, None, tmp_path)
    monkeypatch.setattr(native_aibom_stored_export, "runtime_offers", lambda _feature, **_kwargs: True)
    monkeypatch.setattr(
        native_aibom_stored_export,
        "runtime_answer",
        lambda *_args, **_kwargs: {"schema": _SCHEMA, "result": "complete", "rows_json": []},
    )
    with pytest.raises(native_aibom_stored_export.NativeStoredExportError):
        native_aibom_stored_export.project_stored_export(store, (), context, generated_at=_GENERATED)
    assert store.reads == 1


def test_older_runtime_does_not_read_store_in_compatibility_selection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = CapturedStore(_row(tmp_path))
    context = HarnessContext(tmp_path, None, tmp_path)
    monkeypatch.setattr(native_aibom_stored_export, "runtime_offers", lambda _feature, **_kwargs: False)
    with pytest.raises(native_aibom_stored_export.NativeStoredExportError):
        native_aibom_stored_export.project_stored_export(store, (), context, generated_at=_GENERATED)
    assert store.reads == 0


def test_matching_native_runtime_completes_the_same_stored_export(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers

    if not runtime_offers("native-aibom-stored-export-v2", allow_bundled_helper=True):
        if os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
            pytest.fail("matching native stored export runtime required")
        pytest.skip("matching native stored export runtime is not installed")
    row = {
        **_row(tmp_path),
        "source_scope": "user",
        "last_policy_action": "allow",
        "launch_command": f"python {tmp_path}/sample.py",
    }
    (tmp_path / "notes.md").write_text("# A synthetic note\n", encoding="utf-8")
    store = CapturedStore(row)
    context = HarnessContext(tmp_path, None, tmp_path)
    enrichment_inputs: list[str] = []

    def enrich(artifact: SimpleNamespace, **_kwargs: object) -> dict[str, object]:
        path = str(artifact.config_path)
        enrichment_inputs.append(path)
        return {"versionInfo": {"label": "native fixture"}}

    monkeypatch.setattr(aibom_cli, "apply_local_trust_metadata", enrich)
    expected = historical_rows(store, (), context=context, generated_at=_GENERATED)

    def cannot_fallback(*_args: object, **_kwargs: object) -> None:
        pytest.fail("matching native runtime used Python's stored-report fallback")

    assert not hasattr(native_aibom_stored_export, "_legacy")
    generated = native_aibom_stored_export.project_stored_export(store, (), context, generated_at=_GENERATED)
    assert generated == expected and generated is not None
    assert generated[0]["config_path"] == "{home}/notes.md"
    assert str(tmp_path) not in json.dumps(generated)
    assert enrichment_inputs == [str(tmp_path / "notes.md")] * 2
    assert store.reads == 2


@pytest.mark.parametrize("opaque_home", [False, True])
def test_public_aibom_export_matches_legacy_json_content_and_markdown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], opaque_home: bool
) -> None:
    from codex_plugin_scanner.cli import main
    from codex_plugin_scanner.guard import native_runtime
    from codex_plugin_scanner.guard.cli import _commands_shared
    from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers
    from codex_plugin_scanner.guard.models import GuardArtifact
    from codex_plugin_scanner.guard.store import GuardStore

    if not runtime_offers("native-aibom-stored-export-v2", allow_bundled_helper=True):
        if os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
            pytest.fail("matching native stored export runtime required")
        pytest.skip("matching native stored export runtime is not installed")

    home = tmp_path / "fixture-home"
    home.mkdir()
    guard_home = tmp_path / "guard"
    store = GuardStore(guard_home)
    for item in ("first", "second"):
        store.record_inventory_artifact(
            artifact=GuardArtifact(
                artifact_id=item,
                name=item,
                harness="codex",
                artifact_type="skill_file",
                source_scope="global",
                config_path=str(home / f"{item}.md"),
            ),
            artifact_hash=f"sample-{item}",
            policy_action="allow",
            changed=False,
            now=_GENERATED,
            approved=True,
        )
    (home / "first.md").write_text("# A synthetic local note\n", encoding="utf-8")
    monkeypatch.setattr(aibom_cli, "collect_aibom_snapshots", lambda *_args, **_kwargs: ())
    monkeypatch.setattr(aibom_cli, "_resolve_trust_attestation_context", lambda *_args, **_kwargs: {})

    class FixedDatetime(datetime):
        @classmethod
        def now(cls, tz: tzinfo | None = None) -> datetime:
            stamp = datetime.fromisoformat(_GENERATED.replace("Z", "+00:00"))
            return stamp.astimezone(tz) if tz is not None else stamp.replace(tzinfo=None)

    monkeypatch.setattr(_commands_shared, "datetime", FixedDatetime)

    def enrich(_artifact: object, **_kwargs: object) -> dict[str, object]:
        return {"versionInfo": {"label": "sample installed skill"}}

    monkeypatch.setattr(aibom_cli, "apply_local_trust_metadata", enrich)

    def invoke(fmt: str) -> str:
        code = main(
            [
                "guard",
                "aibom",
                "export",
                "--home",
                str(home),
                "--guard-home",
                str(guard_home),
                "--workspace",
                str(home),
                "--format",
                fmt,
            ]
        )
        captured = capsys.readouterr()
        assert code == 0, captured.err
        return captured.out

    with monkeypatch.context() as prior:
        from codex_plugin_scanner.guard import aibom_commands

        def historical_projection(store, snapshots, context, *, generated_at, **_kwargs):
            return historical_rows(store, snapshots, context=context, generated_at=generated_at)

        prior.setattr(aibom_commands, "project_stored_export", historical_projection)
        old_json = invoke("json")
        old_markdown = invoke("markdown")

    def cannot_fallback(*_args: object, **_kwargs: object) -> None:
        pytest.fail("matching runtime used the legacy stored rows")

    assert not hasattr(aibom_cli, "_artifact_rows_from_store")
    if opaque_home:
        if os.name == "nt":
            pytest.skip("Unix undecodable caller home")
        monkeypatch.setenv("HOME", str(tmp_path / os.fsdecode(b"caller-\xff")))
        native_runtime._clear_capabilities_probe_state()
    current = invoke("json")
    assert json.loads(current) == json.loads(old_json)
    if opaque_home:
        native_runtime._clear_capabilities_probe_state()
    assert invoke("markdown") == old_markdown
    assert str(home) not in current
    payload = json.loads(current)
    assert [item["present"] for item in payload["artifacts"]] == [True, False]
    assert all(item["present"] is True for item in store.list_inventory())


@pytest.mark.parametrize(
    ("config_path", "drive_relative"),
    [
        (r"~another\notes.md", False),
        (r"C:notes.md", True),
        (r"\notes.md", False),
        (r"~\notes.md", False),
        (r"C:\Sample\notes.md", False),
        ("notes.md", False),
        ("//example-host/share/notes.md", False),
        (r"\\example-host/share/notes.md", False),
        (r"\\example-host\share\notes.md", False),
        ("C:/Example/notes.md", False),
    ],
)
def test_windows_native_context_only_captures_drive_relative_working_directory(
    config_path: str, drive_relative: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from pathlib import PureWindowsPath

    requested = []

    def abspath(path):
        requested.append(path)
        return r"C:\drive"

    monkeypatch.setattr(
        native_aibom_stored_export, "os", SimpleNamespace(name="nt", path=SimpleNamespace(abspath=abspath))
    )
    monkeypatch.setattr(native_aibom_stored_export, "Path", PureWindowsPath)
    row = {**_row(tmp_path), "config_path": config_path}
    assert native_aibom_stored_export._drive_context([row]) == ({"C:": r"C:\drive"} if drive_relative else {})
    assert requested == (["C:."] if drive_relative else [])


class CapturedRows:
    def __init__(self, rows: list[dict[str, object]]) -> None:
        self.rows = rows
        self.reads = 0

    def list_inventory(self) -> list[dict[str, object]]:
        self.reads += 1
        return [dict(row) for row in self.rows]


def _multiple_skills(root: Path, count: int) -> CapturedRows:
    rows: list[dict[str, object]] = []
    for index in range(count):
        label = f"sample-{index:02}"
        path = root / f"{label}.md"
        path.write_text("# Synthetic local note\n", encoding="utf-8")
        rows.append({**_row(root), "artifact_id": label, "artifact_name": label, "config_path": str(path)})
    return CapturedRows(rows)


def test_matching_runtime_splits_large_skill_evidence_and_preserves_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers

    if not runtime_offers("native-aibom-stored-export-v2", allow_bundled_helper=True):
        if os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
            pytest.fail("matching native stored export runtime required")
        pytest.skip("matching native stored export runtime is not installed")
    store = _multiple_skills(tmp_path, 8)
    context = HarnessContext(tmp_path, None, tmp_path)
    enrichment: list[str] = []
    transmitted: list[tuple[int, int]] = []
    answer = native_aibom_stored_export._answer  # pyright: ignore[reportPrivateUsage]

    def enrich(artifact: SimpleNamespace, **_kwargs: object) -> dict[str, object]:
        enrichment.append(str(artifact.artifact_id))
        return {"versionInfo": {"label": ("ordinary synthetic evidence\n" * 7000)}}

    def observe(action: dict[str, object]) -> dict[str, object]:
        if action["kind"] == "complete":
            items = cast("list[dict[str, object]]", action["evidence"])
            transmitted.append((len(items), sum(len(cast("str", item["metadata"])) for item in items)))
        return answer(action)

    def reject_legacy(*_args: object, **_kwargs: object) -> None:
        pytest.fail("large multi-skill report should stay on the native path")

    monkeypatch.setattr(aibom_cli, "apply_local_trust_metadata", enrich)
    monkeypatch.setattr(native_aibom_stored_export, "_answer", observe)
    monkeypatch.setattr(native_aibom_stored_export, "_BATCH_BYTES", 1024 * 1024)
    assert not hasattr(native_aibom_stored_export, "_legacy")
    result = native_aibom_stored_export.project_stored_export(store, (), context, generated_at=_GENERATED)
    expected = [row["artifact_id"] for row in store.rows]
    assert result is not None and [row["artifact_id"] for row in result] == expected
    assert store.reads == 1 and enrichment == expected
    assert len(transmitted) > 1 and sum(count for count, _ in transmitted) == len(expected)
    assert all(size <= 1024 * 1024 for _, size in transmitted)


def test_a_late_native_subbatch_failure_never_returns_partial_rows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = _multiple_skills(tmp_path, 2)
    context = HarnessContext(tmp_path, None, tmp_path)
    monkeypatch.setattr(native_aibom_stored_export, "runtime_offers", lambda _feature, **_kwargs: True)
    monkeypatch.setattr(native_aibom_stored_export, "_BATCH_BYTES", 1400)
    enriched: list[str] = []
    completed: list[str] = []

    def enrich(artifact: SimpleNamespace, **_kwargs: object) -> dict[str, object]:
        enriched.append(str(artifact.artifact_id))
        return {"versionInfo": {"label": "fixture " * 105}}

    def answer(action: dict[str, object]) -> dict[str, object]:
        batch = cast("dict[str, object]", json.loads(cast("str", action["batch"])))
        rows = cast("list[dict[str, object]]", batch["rows"])
        if action["kind"] == "prepare":
            return {
                "schema": _SCHEMA,
                "result": "needs_local_trust",
                "binding": "a" * 64,
                "requests": [
                    {
                        "index": index,
                        "artifact_json": json.dumps(
                            {
                                "artifact_type": "skill_file",
                                "artifact_id": row["artifact_id"],
                                "name": row["artifact_name"],
                                "config_path": row["config_path"],
                            }
                        ),
                    }
                    for index, row in enumerate(rows)
                ],
            }
        assert len(rows) == 1
        assert [item["index"] for item in cast("list[dict[str, object]]", action["evidence"])] == [0]
        completed.append(cast("str", rows[0]["artifact_id"]))
        if len(completed) == 2:
            return {"schema": _SCHEMA, "result": "unavailable"}
        return {
            "schema": _SCHEMA,
            "result": "complete",
            "rows_json": [json.dumps({**rows[0], "trust_verdict": "unknown"})],
        }

    def reject_legacy(*_args: object, **_kwargs: object) -> None:
        pytest.fail("an unavailable later batch must not cause fallback")

    monkeypatch.setattr(aibom_cli, "apply_local_trust_metadata", enrich)
    monkeypatch.setattr(
        native_aibom_stored_export, "project_attributions", lambda artifacts, *_args, **_kwargs: [None] * len(artifacts)
    )
    monkeypatch.setattr(native_aibom_stored_export, "_answer", answer)
    assert not hasattr(native_aibom_stored_export, "_legacy")
    with pytest.raises(native_aibom_stored_export.NativeStoredExportError):
        native_aibom_stored_export.project_stored_export(store, (), context, generated_at=_GENERATED)
    assert completed == enriched == ["sample-00", "sample-01"] and store.reads == 1


@pytest.mark.parametrize("missing", ["present", "artifact_name"])
def test_capable_stored_export_rejects_omitted_original_fields(
    missing: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = CapturedStore(_row(tmp_path))
    context = HarnessContext(tmp_path, None, tmp_path)
    row = {key: value for key, value in store.row.items() if key != missing}
    row["trust_verdict"] = "unknown"
    monkeypatch.setattr(native_aibom_stored_export, "runtime_offers", lambda _feature, **_kwargs: True)
    monkeypatch.setattr(
        native_aibom_stored_export,
        "runtime_answer",
        lambda *_args, **_kwargs: {"schema": _SCHEMA, "result": "complete", "rows_json": [json.dumps(row)]},
    )
    with pytest.raises(native_aibom_stored_export.NativeStoredExportError):
        native_aibom_stored_export.project_stored_export(store, (), context, generated_at=_GENERATED)
    assert store.reads == 1


@pytest.mark.parametrize("path_kind", ["cwd", "report_home", "user_home"])
def test_non_utf8_caller_paths_use_the_same_captured_rows(
    path_kind: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os

    if os.name == "nt":
        pytest.skip("Unix path decoding keeps undecodable bytes as surrogates")
    caller_path = tmp_path / os.fsdecode(b"sample-\xff")
    if path_kind == "cwd":
        try:
            caller_path.mkdir()
            monkeypatch.chdir(caller_path)
        except OSError:
            # Some Unix filesystems reject such a name, but the caller wire
            # validation still has to recognize a surrogate from another host.
            monkeypatch.setattr(Path, "cwd", classmethod(lambda _cls: caller_path))
    if path_kind == "user_home":
        monkeypatch.setenv("HOME", str(caller_path))
    context = HarnessContext(caller_path if path_kind == "report_home" else tmp_path, None, tmp_path)
    store = CapturedStore({**_row(tmp_path), "artifact_type": "plugin"})
    from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers

    if not runtime_offers("native-aibom-stored-export-v2", allow_bundled_helper=True):
        if os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
            pytest.fail("matching native stored export runtime required")
        pytest.skip("matching native stored export runtime is not installed")
    original_answer = native_aibom_stored_export.runtime_answer
    dispatched = []

    def observe(feature, command, wire, **kwargs):
        assert wire.isascii()
        dispatched.append(command)
        return original_answer(feature, command, wire, **kwargs)

    monkeypatch.setattr(native_aibom_stored_export, "runtime_answer", observe)
    expected = historical_rows(CapturedStore(store.row), (), context=context, generated_at=_GENERATED)
    assert native_aibom_stored_export.project_stored_export(store, (), context, generated_at=_GENERATED) == expected
    assert store.reads == 1 and dispatched


def test_large_reply_is_one_bounded_native_call_without_batch_replay(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    payload = {"schema": _SCHEMA, "result": "complete", "rows_json": ["synthetic" * 650_000]}

    def answer(feature: str, command: str, wire: str, **kwargs):
        assert feature == "native-aibom-stored-export-v2"
        assert command == "aibom-stored-export"
        assert kwargs["output_limit"] == 64 * 1024 * 1024
        assert kwargs["bounded_input"] and kwargs["reject_duplicate_reply_keys"]
        calls.append(wire)
        return payload

    monkeypatch.setattr(native_aibom_stored_export, "runtime_answer", answer)
    action: dict[str, object] = {"kind": "prepare", "batch": "synthetic"}
    assert native_aibom_stored_export._answer(action) is payload
    assert len(calls) == 1
    assert json.loads(calls[0]) == {"schema": _SCHEMA, "action": action}


@pytest.mark.parametrize(
    ("feature", "command"),
    [
        ("native-aibom-stored-export-v2", "aibom-stored-export"),
        ("native-aibom-stored-export-large-v2", "aibom-stored-export-large"),
        ("native-aibom-scanner-attribution-v1", "aibom-scanner-attribution"),
        ("native-aibom-report-display-v1", "aibom-report-display"),
    ],
)
def test_opaque_home_is_omitted_only_from_the_explicit_report_environment(
    tmp_path, monkeypatch, feature, command
) -> None:
    if os.name == "nt":
        pytest.skip("Unix undecodable home")
    from codex_plugin_scanner.guard import native_runtime
    from codex_plugin_scanner.guard.mdm.runtime_request import runtime_answer

    home = str(tmp_path / os.fsdecode(b"sample-\xff"))
    monkeypatch.setenv("HOME", home)
    monkeypatch.setenv("LANG", "C")
    monkeypatch.setattr(
        native_runtime,
        "native_runtime_status",
        lambda **_: SimpleNamespace(
            available=True,
            compatible=True,
            identity=SimpleNamespace(path=tmp_path / "runtime"),
            capabilities=SimpleNamespace(features=(feature, "some-authority-feature")),
        ),
    )
    calls = []

    def process(path, args, *, input_text, **kwargs):
        calls.append((path, args, input_text, kwargs))
        return "{}"

    monkeypatch.setattr(native_runtime, "_run_native_process", process)
    # The caller home remains in the exact ASCII JSON request.
    wire = json.dumps({"user_home": home}, ensure_ascii=True)
    assert runtime_answer(feature, command, wire, output_limit=1024, timeout_seconds=1, bounded_input=True) == {}
    assert calls[0][2] == wire
    assert calls[0][3]["isolated_environment_snapshot"].get("LANG") == "C"
    assert "HOME" not in calls[0][3]["isolated_environment_snapshot"]
    assert os.environ["HOME"] == home
    assert (
        runtime_answer("some-authority-feature", "native-authority", wire, output_limit=1024, timeout_seconds=1) == {}
    )
    assert "isolated_environment_snapshot" not in calls[1][3]


def test_cold_capabilities_probe_can_omit_only_opaque_home(tmp_path, monkeypatch) -> None:
    if os.name == "nt":
        pytest.skip("Unix undecodable home")
    from codex_plugin_scanner.guard import native_runtime

    native_runtime._clear_capabilities_probe_state()
    home = str(tmp_path / os.fsdecode(b"cold-\xff"))
    monkeypatch.setenv("HOME", home)
    monkeypatch.setenv("LANG", "C")
    calls = []

    def process(path, args, **kwargs):
        calls.append((path, args, kwargs))
        return None

    monkeypatch.setattr(native_runtime, "_run_native_process", process)
    try:
        assert native_runtime._capabilities_for_identity(str(tmp_path / "runtime"), 1, 1, "a" * 64) is None
        assert calls[0][1] == ("capabilities", "--json")
        snapshot = calls[0][2]["isolated_environment_snapshot"]
        assert "HOME" not in snapshot and snapshot["LANG"] == "C"
        assert os.environ["HOME"] == home
    finally:
        native_runtime._clear_capabilities_probe_state()
