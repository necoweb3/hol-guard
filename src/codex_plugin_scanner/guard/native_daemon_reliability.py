"""Read-only reliability replies from the selected native daemon manager."""

from __future__ import annotations

import re
from pathlib import Path

from .native_daemon_manage import _MANAGE_OUTPUT_LIMIT, _checked_manage_answer, _daemon_manage

_RELIABILITY_TEXT_FEATURE = "daemon-reliability-text-v1"
_RELIABILITY_TEXT_LIMIT = 2 * _MANAGE_OUTPUT_LIMIT + 4 * 1024


# Rust's daemon_manage_reliability_text.rs owns rendering. Check the stable v1
# envelope where it is received so incomplete transport replies cannot print
# as reports. A selected older runtime must use the verified current report helper.
# Indented rows and parenthesized source notes are display copy, not markers.
_SECTIONS = (
    ("Daemon exits: ", r"[0-9]+", True),
    ("Daemon starts: ", r"[0-9]+", True),
    ("Failed launches: ", r"[0-9]+(?: \(.+\))?", True),
    ("Crash reports: ", r"(?:[0-9]+(?: \(.+\))?|[a-z_]+)", True),
    ("Repairs run: ", r"[0-9]+", False),
    ("Recovery requests: ", r"[0-9]+", True),
    ("Daemons besides the published one: ", r"(?:[a-z_]+|[0-9]+(?:, [0-9]+)*)", False),
)
_JOURNAL_DAY = r"(?:none|[0-9]{4}-[0-9]{2}-[0-9]{2})"
_JOURNAL_STATUS = (
    r"(?:ok|journal_unavailable|journal_path_unsafe|journal_scan_limit|"
    r"journal_entries_unreadable|invalid_entries_omitted)"
)
_JOURNAL_LINE = re.compile(
    rf"Journal: {_JOURNAL_STATUS}; lifecycle records from {_JOURNAL_DAY}, recovery records from {_JOURNAL_DAY}"
)


def _complete_text(text: str, *, days: int) -> bool:
    lines = text.split("\n")
    if (
        len(lines) < 5
        or lines[:2] != [f"Guard daemon reliability, last {days} days", ""]
        or lines[-3] != ""
        or lines[-1] != ""
        or _JOURNAL_LINE.fullmatch(lines[-2]) is None
    ):
        return False

    # Require each unindented heading exactly once and in order. Count-free
    # diagnostics such as an unavailable crash directory are real reports.
    section = 0
    for line in lines[2:-3]:
        if line.startswith("  ") and section > 0 and _SECTIONS[section - 1][2]:
            continue
        if section == len(_SECTIONS):
            return False
        prefix, shape, _ = _SECTIONS[section]
        if not line.startswith(prefix) or re.fullmatch(shape, line[len(prefix) :]) is None:
            return False
        section += 1
    return section == len(_SECTIONS)


def _report_args(days: int, crash_reports_dir: Path | None, *, processes: bool) -> dict[str, object]:
    args: dict[str, object] = {"days": days, "processes": processes}
    if crash_reports_dir is not None:
        args["crash_reports_dir"] = str(crash_reports_dir)
    return args


def daemon_reliability_report(
    guard_home: Path,
    *,
    days: int = 30,
    crash_reports_dir: Path | None = None,
    processes: bool = False,
) -> dict[str, object]:
    """The native reliability report for ``guard_home``; raises without the native runtime."""

    return _checked_manage_answer(
        _daemon_manage(
            "reliability",
            guard_home,
            args=_report_args(days, crash_reports_dir, processes=processes),
        )
    )


def daemon_reliability_text(guard_home: Path, *, days: int, crash_reports_dir: Path | None) -> str:
    """Get the complete native text from a versioned, verified report helper."""
    answer = _daemon_manage(
        "reliability",
        guard_home,
        args={**_report_args(days, crash_reports_dir, processes=True), "format": "text"},
        output_limit=_RELIABILITY_TEXT_LIMIT,
        extra_features=(_RELIABILITY_TEXT_FEATURE,),
    )
    if answer is None:
        raise RuntimeError("Guard daemon management requires the native runtime.")
    if answer.keys() == {"schema", "text"} and answer["schema"] == _RELIABILITY_TEXT_FEATURE:
        text = answer["text"]
        if isinstance(text, str) and _complete_text(text, days=days):
            return text
    raise RuntimeError("Guard daemon reliability returned an invalid native reply.")
