"""Human-readable and JSON reports."""

from __future__ import annotations

import json
from pathlib import Path

from netconfig.models import RunReport


def format_human(report: RunReport) -> str:
    lines = [
        "Netconfig report",
        f"Generated: {report.generated_at}",
    ]
    if report.config_path:
        lines.append(f"Config: {report.config_path}")
    lines.append("")
    lines.append(f"{'TARGET':<20} {'CHECK':<8} {'STATUS':<7} SUMMARY")
    lines.append("-" * 72)
    for result in report.results:
        lines.append(
            f"{result.target:<20} {result.check:<8} {result.status.upper():<7} {result.summary}"
        )
    lines.append("")
    summary = report.summary
    lines.append(
        "Summary: "
        f"{summary.get('pass', 0)} passed, "
        f"{summary.get('fail', 0)} failed, "
        f"{summary.get('error', 0)} errors, "
        f"{summary.get('skip', 0)} skipped"
    )
    return "\n".join(lines) + "\n"


def write_json(report: RunReport, path: str | Path) -> None:
    output = Path(path)
    output.write_text(
        json.dumps(report.to_dict(), indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
    )
