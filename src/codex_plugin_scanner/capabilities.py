"""Safe normalization and comparison of AI integration capabilities.

The scanner records capability *claims* for comparison with behavior evidence.
Values are deliberately reduced to names, bounded paths, or URL origins so a
manifest secret cannot become part of a public scan result.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from typing import TYPE_CHECKING

from .capability_snapshot import public_observation as public_observation
from .capability_snapshot import valid_snapshot
from .guard.mdm.runtime_request import runtime_answer
from .native_capability_projection import digest, extract, limit, project_ordered_report
from .native_report_render import NativeReportUnavailableError
from .task_coverage import TASK_LABEL

if TYPE_CHECKING:
    from .ecosystems.types import NormalizedPackage

CAPABILITY_MANIFEST_KEYS = frozenset(
    {
        "account_scopes",
        "allowed-tools",
        "bin",
        "capabilities",
        "command",
        "commands",
        "endpoint",
        "endpoints",
        "entrypoint",
        "env",
        "envVars",
        "env_vars",
        "environment",
        "environmentVariables",
        "exec",
        "execution",
        "file_access",
        "files",
        "filesystem",
        "hook",
        "hooks",
        "mounts",
        "oauthScopes",
        "oauth_scopes",
        "paths",
        "permissions",
        "processes",
        "prompt",
        "prompts",
        "read",
        "reads",
        "remotes",
        "resource",
        "resourceTemplates",
        "resource_templates",
        "resources",
        "runtime",
        "scopes",
        "servers",
        "sideEffects",
        "side_effects",
        "subprocesses",
        "task",
        "tasks",
        "tool",
        "toolNames",
        "tool_names",
        "tools",
        "url",
        "urls",
        "write",
        "writes",
    }
)


def extract_declared_capabilities(
    packages: Iterable[NormalizedPackage],
) -> tuple[str, ...]:
    """Return deterministic, redacted claims from the native package projector."""
    return extract(packages)


def limit_capabilities(values: Iterable[str]) -> tuple[str, ...]:
    """Apply the public snapshot size bound after aggregating packages."""
    return limit(values)


def capability_digest(declared: Iterable[str]) -> str | None:
    """Hash normalized declarations without retaining raw manifest content."""
    return digest(declared)


def observed_capability_drift(
    snapshot: Mapping[str, object] | None,
    previous: Mapping[str, object] | None,
    *,
    current_task_absence: Callable[[], bool] | None = None,
) -> dict[str, object]:
    """Compare observations; a v1 snapshot alone cannot prove task absence."""
    if snapshot is None or not valid_snapshot(snapshot) or not snapshot["observed"]:
        return {"status": "unknown", "changedCapabilities": []}
    if previous is not None and (not valid_snapshot(previous) or not previous["observed"]):
        return {"status": "unknown", "changedCapabilities": []}
    observed = snapshot["observed"]
    previous_observed = previous["observed"] if previous is not None else None
    assert isinstance(observed, list)
    assert previous_observed is None or isinstance(previous_observed, list)
    current = {"observed": observed, "digest": snapshot["digest"]}
    prior = {"observed": previous["observed"], "digest": previous["digest"]} if previous is not None else None
    # Do not evaluate a receipt callback for unmeasured or unchanged tasks.
    measured = bool(
        prior is not None
        and isinstance(previous_observed, list)
        and TASK_LABEL in previous_observed
        and TASK_LABEL not in observed
        and "transport:stdio" in previous_observed
        and current_task_absence is not None
        and current_task_absence()
    )
    answer = project_ordered_report(
        {"op": "observed_drift_ordered", "current": current, "previous": prior, "task_absence": measured},
        runtime_answer,
    )
    if not isinstance(answer, dict):
        raise NativeReportUnavailableError("invalid native observed drift")
    return answer
