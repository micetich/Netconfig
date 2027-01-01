"""Load-and-run loop. Sequential today; swap in a pool later without changing checks."""

from __future__ import annotations

from datetime import datetime, timezone

from netconfig import __version__
from netconfig.checks import get_check
from netconfig.models import (
    STATUS_ERROR,
    STATUS_FAIL,
    STATUS_PASS,
    STATUS_SKIP,
    CheckResult,
    RunConfig,
    RunReport,
)


def run_checks(config: RunConfig) -> RunReport:
    """Run each configured check against each listed target.

    A concurrent runner can replace this loop later: checks already take one
    target at a time and return a self-contained CheckResult.
    """
    results: list[CheckResult] = []
    for target in config.targets:
        for check_name in config.checks:
            check = get_check(check_name)
            if not check.applies_to(target):
                results.append(
                    CheckResult(
                        target=target.name,
                        check=check_name,
                        status=STATUS_SKIP,
                        summary=f"{check_name} does not apply to target {target.name}",
                        details={"host": target.host},
                    )
                )
                continue
            try:
                results.append(check.timed_run(target, config))
            except Exception as exc:  # noqa: BLE001 - skeleton isolates check bugs
                results.append(
                    CheckResult(
                        target=target.name,
                        check=check_name,
                        status=STATUS_ERROR,
                        summary=f"{check_name} raised an unexpected error",
                        details={"error": str(exc)},
                    )
                )

    summary = {
        STATUS_PASS: 0,
        STATUS_FAIL: 0,
        STATUS_ERROR: 0,
        STATUS_SKIP: 0,
    }
    for result in results:
        summary[result.status] = summary.get(result.status, 0) + 1

    return RunReport(
        tool="netconfig",
        version=__version__,
        generated_at=datetime.now(timezone.utc).isoformat(),
        config_path=config.source_path,
        results=results,
        summary=summary,
    )
