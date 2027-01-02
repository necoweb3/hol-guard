"""`hol-guard doctor reliability`: the native daemon reliability report, rendered.

The current native runtime owns both the report and human text.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import TextIO

from ..native_daemon_reliability import daemon_reliability_report, daemon_reliability_text

DEFAULT_DAYS = 30


def crash_reports_directory(home_dir: Path) -> Path | None:
    """Where macOS keeps crash reports for this user; other platforms have none Guard reads."""

    if sys.platform != "darwin":
        return None
    return home_dir / "Library" / "Logs" / "DiagnosticReports"


def reliability_report(guard_home: Path, *, home_dir: Path, days: int = DEFAULT_DAYS) -> dict[str, object]:
    return daemon_reliability_report(
        guard_home,
        days=days,
        crash_reports_dir=crash_reports_directory(home_dir),
        processes=True,
    )


def run_reliability_command(
    args: argparse.Namespace,
    *,
    guard_home: Path,
    home_dir: Path,
    output_stream: TextIO | None = None,
) -> int:
    """Reads only: nothing is started, repaired or signalled, so it runs before the lifecycle gate."""

    days = int(getattr(args, "days", DEFAULT_DAYS))
    stream = output_stream if output_stream is not None else sys.stdout
    if getattr(args, "json", False):
        report = reliability_report(guard_home, home_dir=home_dir, days=days)
        _ = stream.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    else:
        answer = daemon_reliability_text(guard_home, days=days, crash_reports_dir=crash_reports_directory(home_dir))
        _ = stream.write(answer)
    return 0


__all__ = [
    "crash_reports_directory",
    "reliability_report",
    "run_reliability_command",
]
