"""Steps of the HOL Plugin Release composite action.

``evidence`` builds the release evidence and its CycloneDX SBOM from the
scanner outputs, the Plugin Kit check report and the plugin's lockfiles,
``register`` sends it to HOL when enabled, and ``summary`` writes the job
summary, annotates what changed since the previous release and applies the
check gate. Each step reads
its inputs from the environment the action sets.
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Mapping
from pathlib import Path

from .guard.mdm.runtime_request import runtime_answer
from .native_capability_projection import _encode
from .native_plugin_release_evidence import (
    NativePluginReleaseEvidenceError,
    compose_required,
)
from .native_report_render import (
    NativeReportUnavailableError,
    decode_codepoints,
    project,
)
from .plugin_release_evidence import (
    project_plugin_release_public_facts,
)
from .plugin_release_registration import (
    DEFAULT_ENDPOINT,
    register_plugin_release_evidence,
)
from .plugin_release_sbom import build_plugin_release_sbom
from .plugin_release_sbom_admission import NativeReleaseSbomAdmissionError


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def _write_outputs(values: Mapping[str, str]) -> None:
    target = _env("GITHUB_OUTPUT")
    if not target:
        return
    with Path(target).open("a", encoding="utf-8") as handle:
        for key, value in values.items():
            handle.write(f"{key}={value.replace(chr(10), ' ').replace(chr(13), ' ')}\n")


def _int_env(name: str) -> int:
    value = _env(name)
    return int(value) if value.isdigit() else 0


def _optional_int_env(name: str) -> int | None:
    value = _env(name)
    return int(value) if value.isdigit() else None


def _scanner_score_evidence() -> tuple[int | None, Mapping[str, object] | None]:
    weighted_score = _optional_int_env("WEIGHTED_SCORE")
    dimensions: Mapping[str, object] | None = None
    scanner_path = _env("SCANNER_JSON_PATH")
    if not scanner_path:
        return weighted_score, dimensions
    try:
        scanner_payload = json.loads(Path(scanner_path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return weighted_score, dimensions
    if not isinstance(scanner_payload, Mapping):
        return weighted_score, dimensions
    universal = scanner_payload.get("universal")
    decision = universal.get("decision") if isinstance(universal, Mapping) else None
    if not isinstance(decision, Mapping):
        return weighted_score, dimensions
    candidate_weighted_score = decision.get("weightedScore")
    if (
        weighted_score is None
        and isinstance(candidate_weighted_score, int)
        and not isinstance(candidate_weighted_score, bool)
    ):
        weighted_score = candidate_weighted_score
    score_dimensions = decision.get("scoreDimensions")
    if score_dimensions is not None and not isinstance(score_dimensions, Mapping):
        raise ValueError("scanner scoreDimensions must be an object when supplied")
    if isinstance(score_dimensions, Mapping):
        candidate_dimensions: dict[str, object] = {}
        for key, value in score_dimensions.items():
            if isinstance(key, str):
                candidate_dimensions[key] = value
        dimensions = candidate_dimensions
    return weighted_score, dimensions


def evidence_step() -> int:
    check_report = json.loads(Path(_env("CHECK_PATH")).read_text(encoding="utf-8"))
    if not isinstance(check_report, Mapping):
        raise ValueError("Plugin Kit check report must be a JSON object")
    weighted_score, score_dimensions = _scanner_score_evidence()
    facts = project_plugin_release_public_facts(
        repository=_env("REPOSITORY"),
        commit_sha=_env("COMMIT_SHA"),
        ref=_env("REF"),
        workflow_run_id=_env("RUN_ID"),
        guard_version=_env("HOL_GUARD_VERSION"),
        scan_profile=_env("PROFILE") or "default",
        score=_int_env("SCORE"),
        grade=_env("GRADE") or "unknown",
        max_severity=_env("MAX_SEVERITY") or "none",
        findings_total=_int_env("FINDINGS_TOTAL"),
        check_report=check_report,
        visibility="private" if _env("VISIBILITY") == "private" else "public",
        weighted_score=weighted_score,
        score_dimensions=score_dimensions,
    )
    sbom_path = _env("SBOM_PATH")
    sbom = (
        build_plugin_release_sbom(
            plugin_dir=Path(_env("PLUGIN_DIR") or "."),
            servers=facts["mcp_servers"],
            repository=facts["repository"],
            commit_sha=facts["commit_sha"],
            plugin_name=facts["plugin_name"],
            plugin_version=facts["plugin_version"],
            guard_version=facts["guard_version"],
        )
        if sbom_path
        else None
    )
    sbom_summary = sbom.summary if sbom is not None else None
    native = compose_required(facts, sbom_summary)
    body = native.body
    digest = native.sha256
    check_passed = native.check_passed
    projected_weighted_score = native.weighted_score
    supported_runtimes = native.supported_runtimes

    # Only write the existing artifacts once the selected composition settles.
    if sbom is None:
        sbom_path = ""
    else:
        Path(sbom_path).write_text(sbom.document, encoding="utf-8")
    path = Path(_env("EVIDENCE_PATH"))
    path.write_text(body, encoding="utf-8")
    _write_outputs(
        {
            "evidence_path": str(path),
            "sbom_path": sbom_path,
            "sbom_components": str(sbom_summary.components) if sbom_summary else "0",
            "evidence_sha256": digest,
            "check_passed": "true" if check_passed else "false",
            "weighted_score": str(projected_weighted_score) if projected_weighted_score is not None else "",
            "supported_runtimes": str(supported_runtimes),
        }
    )
    return 0


def register_step() -> int:
    if _env("REGISTER_RELEASE") != "true":
        _write_outputs(
            {
                "release_status": "disabled",
                "release_url": "",
                "offer_url": "",
                "changes": "",
            }
        )
        return 0
    try:
        result = register_plugin_release_evidence(
            evidence_json=Path(_env("EVIDENCE_PATH")).read_text(encoding="utf-8"),
            attestation_url=_env("ATTESTATION_URL"),
            attestation_id=_env("ATTESTATION_ID"),
            endpoint=_env("RELEASE_ENDPOINT") or DEFAULT_ENDPOINT,
            oidc_request_url=_env("ACTIONS_ID_TOKEN_REQUEST_URL"),
            oidc_request_token=os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN", ""),
        )
    except Exception as error:  # Registration is best effort; the attested evidence still stands.
        status_code = getattr(error, "code", None)
        detail = f" {status_code}" if isinstance(status_code, int) else ""
        print(f"HOL Plugin Release registration unavailable: {type(error).__name__}{detail}")
        result = {"status": "unavailable"}
    status = result.get("status")
    try:
        changes = release_changes(result.get("changes"))
    except NativeReportUnavailableError:
        changes = None
    url = result.get("releaseUrl")
    offer = result.get("offerUrl")
    allowed = _env("OFFER_LINE", "true") != "false"
    try:
        offer_url = offer if allowed and isinstance(offer, str) and _is_offer_url(offer) else ""
    except NativeReportUnavailableError:
        offer_url = ""
    _write_outputs(
        {
            "release_status": status if isinstance(status, str) else "unavailable",
            "release_url": url if isinstance(url, str) and url.startswith("https://") else "",
            "offer_url": offer_url,
            "changes": json.dumps(changes, sort_keys=True, separators=(",", ":")) if changes else "",
        }
    )
    return 0


def _release_operation(kind: str, **facts: object) -> object:
    packed = _encode(
        {
            "op": "release_summary",
            "kind": kind,
            "python_minor": sys.version_info.minor,
            **facts,
        }
    )
    if not isinstance(packed, dict):
        raise NativeReportUnavailableError("invalid release report facts")
    return project(packed, runtime_answer)


def _display_text(value: object) -> str:
    return decode_codepoints(value, NativeReportUnavailableError("invalid native release report text"))


def release_changes(value: object) -> dict[str, object] | None:
    """Accept only the bounded native public change projection."""
    # The native input carries only the service's proposed public display fields.
    if not isinstance(value, Mapping):
        return None
    flags = value.get("flags")
    facts = {
        "previousVersion": value.get("previousVersion") if isinstance(value.get("previousVersion"), str) else None,
        "flags": [
            {
                "kind": flag.get("kind") if isinstance(flag.get("kind"), str) else None,
                "text": flag.get("text") if isinstance(flag.get("text"), str) else None,
            }
            for flag in flags
            if isinstance(flag, Mapping)
        ]
        if isinstance(flags, list)
        else None,
    }
    reply = _release_operation("changes", value=facts)
    if reply is None:
        return None
    if (
        not isinstance(reply, dict)
        or reply.keys() != {"previousVersion", "flags"}
        or not isinstance(reply["flags"], list)
        or len(reply["flags"]) > 20
    ):
        raise NativeReportUnavailableError("invalid native release changes")
    result = []
    for flag in reply["flags"]:
        if not isinstance(flag, dict) or flag.keys() != {"kind", "text"} or not isinstance(flag["kind"], str):
            raise NativeReportUnavailableError("invalid native release change")
        result.append({"kind": flag["kind"], "text": _display_text(flag["text"])})
    return {"previousVersion": _display_text(reply["previousVersion"]), "flags": result}


def _is_offer_url(value: object) -> bool:
    reply = _release_operation("offer", value=value if isinstance(value, str) else None)
    if type(reply) is not bool:
        raise NativeReportUnavailableError("invalid native offer URL verdict")
    return reply


def _project_summary(
    evidence: Mapping[str, object],
    *,
    attestation_url: str,
    status: str,
    url: str,
    offer_url: str = "",
    changes: Mapping[str, object] | None = None,
    fail_on_check_errors: bool = False,
    threshold: str = "none",
) -> tuple[list[str], list[str], str | None]:
    runtimes, servers, sbom = (evidence.get(key) for key in ("runtimes", "mcp_servers", "sbom"))
    facts: dict[str, object] = {
        f"{key}Text": str(evidence.get(key))
        for key in (
            "score",
            "grade",
            "findings_total",
            "max_severity",
            "check_errors",
            "check_warnings",
            "claim",
        )
    }
    facts.update(
        plugin_nameText=str(evidence.get("plugin_name") or "unnamed"),
        plugin_versionText=str(evidence.get("plugin_version") or ""),
        check_passed=bool(evidence.get("check_passed")),
        check_passed_is_true=evidence.get("check_passed") is True,
        max_severity=evidence.get("max_severity") if isinstance(evidence.get("max_severity"), str) else None,
        hooks=bool(evidence.get("hooks")),
        runtimes=[
            {
                "runtimeText": str(item.get("runtime")),
                "supported": item.get("supported") is True,
            }
            for item in runtimes
            if isinstance(item, Mapping)
        ]
        if isinstance(runtimes, list)
        else [],
        server_count=len(servers) if isinstance(servers, list) else 0,
        sbom={f"{key}Text": str(sbom.get(key)) for key in ("spec_version", "components", "sha256")}
        if isinstance(sbom, Mapping)
        else None,
    )
    change_facts = None
    if changes is not None:
        flags = changes.get("flags")
        change_facts = {
            "previousVersionText": str(changes.get("previousVersion")),
            "flagTexts": [str(flag.get("text")) for flag in flags if isinstance(flag, Mapping)]
            if isinstance(flags, list)
            else [],
        }
    reply = _release_operation(
        "summary",
        evidence=facts,
        attestation_url=attestation_url,
        status=status,
        url=url,
        offer_url=offer_url,
        changes=change_facts,
        fail_on_check_errors=fail_on_check_errors,
        threshold=threshold,
    )
    if (
        not isinstance(reply, dict)
        or reply.keys() != {"lines", "annotations", "gate"}
        or not isinstance(reply["lines"], list)
        or not isinstance(reply["annotations"], list)
    ):
        raise NativeReportUnavailableError("invalid native release summary")
    return (
        [_display_text(line) for line in reply["lines"]],
        [_display_text(line) for line in reply["annotations"]],
        None if reply["gate"] is None else _display_text(reply["gate"]),
    )


def summary_step() -> int:
    evidence = json.loads(Path(_env("EVIDENCE_PATH")).read_text(encoding="utf-8"))
    if not isinstance(evidence, Mapping):
        raise ValueError("release evidence must be a JSON object")
    try:
        raw_changes = json.loads(_env("CHANGES")) if _env("CHANGES") else None
    except ValueError:
        raw_changes = None
    changes = release_changes(raw_changes)
    lines, annotations, gate = _project_summary(
        evidence,
        attestation_url=_env("ATTESTATION_URL"),
        status=_env("RELEASE_STATUS") or "unavailable",
        url=_env("RELEASE_URL"),
        offer_url=_env("OFFER_URL"),
        changes=changes,
        fail_on_check_errors=_env("FAIL_ON_CHECK_ERRORS", "true") == "true",
        threshold=_env("FAIL_ON_SEVERITY", "none"),
    )
    for annotation in annotations:
        print(annotation)
    summary_path = _env("GITHUB_STEP_SUMMARY")
    if summary_path:
        with Path(summary_path).open("a", encoding="utf-8") as handle:
            handle.write("\n".join(lines))
    else:
        print("\n".join(lines))
    if gate is not None:
        print(gate, file=sys.stderr)
        return 1
    return 0


_STEPS = {"evidence": evidence_step, "register": register_step, "summary": summary_step}


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1 or args[0] not in _STEPS:
        print(f"usage: plugin_release_runner {{{','.join(_STEPS)}}}", file=sys.stderr)
        return 2
    try:
        return _STEPS[args[0]]()
    except (NativePluginReleaseEvidenceError, NativeReportUnavailableError):
        print("Could not build native release evidence.", file=sys.stderr)
        return 2
    except NativeReleaseSbomAdmissionError as error:
        print(f"Could not build release SBOM: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
