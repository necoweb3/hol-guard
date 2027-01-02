"""Native-owned trust presentation for direct quality-report consumers."""

from __future__ import annotations

from dataclasses import asdict

from .guard.mdm.runtime_request import runtime_answer
from .models import ScanResult
from .native_capability_projection import project_ordered_report
from .native_report_render import NativeReportUnavailableError


def serialize_scan_trust(result: ScanResult) -> dict[str, object]:
    value = project_ordered_report(
        {
            "op": "trust_ordered",
            "timestamp": result.timestamp,
            "trust_report": asdict(result.trust_report) if result.trust_report is not None else None,
        },
        runtime_answer,
    )
    if not isinstance(value, dict) or value.keys() != {"total", "execution", "domains"}:
        raise NativeReportUnavailableError("invalid native trust projection")
    return value
