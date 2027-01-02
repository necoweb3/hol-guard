"""Exercise paged stored AIBOM inventory through the public CLI."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path

import pytest

from codex_plugin_scanner.cli import main
from codex_plugin_scanner.guard import aibom_cli, native_aibom_stored_export
from codex_plugin_scanner.guard.mdm.runtime_request import runtime_offers
from codex_plugin_scanner.guard.models import GuardArtifact
from codex_plugin_scanner.guard.store import GuardStore

_GENERATED = "2030-01-01T00:00:00Z"


def test_public_aibom_follows_actual_inventory_pages_and_rejects_a_late_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    if not runtime_offers("native-aibom-stored-export-v2", allow_bundled_helper=True):
        if os.environ.get("HOL_GUARD_NATIVE_REGRESSION") == "1":
            pytest.fail("matching native stored export runtime required")
        pytest.skip("matching native stored export runtime is not installed")

    home = tmp_path / "home"
    home.mkdir()
    guard_home = tmp_path / "guard"
    store = GuardStore(guard_home)
    for artifact_id, name in (("c", "Beta"), ("b", "Alpha"), ("a", "Alpha"), ("d", "Gamma")):
        store.record_inventory_artifact(
            artifact=GuardArtifact(
                artifact_id=artifact_id,
                name=name,
                harness="codex",
                artifact_type="plugin",
                source_scope="global",
                config_path=str(home / f"{artifact_id}.json"),
                # Four distinct rows exceed the native store's 1 MiB page.
                publisher="ordinary sample " * 23_000,
            ),
            artifact_hash=f"sample-{artifact_id}",
            policy_action="allow",
            changed=False,
            now=_GENERATED,
            approved=True,
        )
    expected = [row["artifact_id"] for row in store.list_inventory()]
    assert expected == ["a", "b", "c", "d"]
    calls: list[dict[str, object]] = []
    dispatches: list[str] = []
    fail_later = False
    real_call = GuardStore._native_store_call  # pyright: ignore[reportPrivateUsage]
    real_answer = native_aibom_stored_export._answer  # pyright: ignore[reportPrivateUsage]

    def observe(
        owner: GuardStore, method: str, args: dict[str, object], *, busy_timeout_seconds: float | None = None
    ) -> object:
        if method == "list_artifact_inventory":
            calls.append(args)
            if fail_later and "after" in args:
                raise sqlite3.DatabaseError("synthetic interrupted later inventory read")
        return real_call(owner, method, args, busy_timeout_seconds=busy_timeout_seconds)

    def answer(action: dict[str, object]) -> dict[str, object]:
        dispatches.append(str(action["kind"]))
        return real_answer(action)

    monkeypatch.setattr(GuardStore, "_native_store_call", observe)
    monkeypatch.setattr(aibom_cli, "collect_aibom_snapshots", lambda *_args, **_kwargs: ())
    monkeypatch.setattr(aibom_cli, "_resolve_trust_attestation_context", lambda *_args, **_kwargs: {})
    monkeypatch.setattr(native_aibom_stored_export, "_answer", answer)
    assert not hasattr(aibom_cli, "_artifact_rows_from_store")
    monkeypatch.setattr(native_aibom_stored_export, "_BATCH_BYTES", 1024 * 1024)
    argv = ["guard", "aibom", "export", "--home", str(home), "--guard-home", str(guard_home), "--format", "json"]
    assert main(argv) == 0
    output = json.loads(capsys.readouterr().out)
    assert [item["artifact_id"] for item in output["artifacts"]] == expected
    assert len(calls) >= 2 and all("after" in page for page in calls[1:])
    assert "after" not in calls[0] and dispatches.count("prepare") >= 2

    calls.clear()
    dispatches.clear()
    fail_later = True
    assert main(argv) == 1
    output = json.loads(capsys.readouterr().out)
    assert output == {"error": "native_aibom_stored_export_unavailable"}
    assert len(calls) == 2 and "after" not in calls[0] and "after" in calls[1]
    assert not dispatches


def test_inventory_native_unavailable_returns_error_without_sync(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from codex_plugin_scanner.guard.runtime import fleet_posture

    home = tmp_path / "home"
    home.mkdir()
    guard_home = tmp_path / "guard"
    monkeypatch.setattr(aibom_cli, "collect_aibom_snapshots", lambda *_args, **_kwargs: ())
    monkeypatch.setattr(aibom_cli, "_resolve_trust_attestation_context", lambda *_args, **_kwargs: {})
    monkeypatch.setattr(native_aibom_stored_export, "runtime_offers", lambda *_args, **_kwargs: False)

    def no_sync(*_args: object, **_kwargs: object) -> None:
        pytest.fail("an incomplete native inventory must not request a sync")

    monkeypatch.setattr(fleet_posture, "request_full_inventory", no_sync)
    argv = ["guard", "inventory", "--home", str(home), "--guard-home", str(guard_home), "--json", "--sync"]
    assert main(argv) == 1
    assert json.loads(capsys.readouterr().out) == {"error": "native_aibom_stored_export_unavailable"}
