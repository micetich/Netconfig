"""Load-and-run loop. Sequential today; swap in a pool later without changing checks."""

from __future__ import annotations

from datetime import datetime, timezone

from netconfig import __version__
from netconfig.checks import get_check
from netconfig.endpoints import build_endpoint_record, checks_for
from netconfig.models import (
    STATUS_ERROR,
    STATUS_FAIL,
    STATUS_PASS,
    STATUS_SKIP,
    CheckResult,
    EndpointRecord,
    RunConfig,
    RunReport,
)


def run_checks(config: RunConfig) -> RunReport:
    """Run each configured check against each listed endpoint.

    A concurrent runner can replace this loop later: checks already take one
    endpoint at a time and return a self-contained CheckResult.
    """
    results: list[CheckResult] = []
    records: list[EndpointRecord] = []
    for endpoint in config.endpoints:
        endpoint_results: list[CheckResult] = []
        for check_name in checks_for(endpoint, config.checks):
            check = get_check(check_name)
            if not check.applies_to(endpoint):
                result = CheckResult(
                    target=endpoint.name,
                    check=check_name,
                    status=STATUS_SKIP,
                    summary=f"{check_name} does not apply to endpoint {endpoint.name}",
                    details={"host": endpoint.host},
                )
            else:
                try:
                    result = check.timed_run(endpoint, config)
                except Exception as exc:  # noqa: BLE001 - isolate check bugs
                    result = CheckResult(
                        target=endpoint.name,
                        check=check_name,
                        status=STATUS_ERROR,
                        summary=f"{check_name} raised an unexpected error",
                        details={"error": str(exc)},
                    )
            endpoint_results.append(result)
            results.append(result)
        records.append(build_endpoint_record(endpoint, endpoint_results, config.checks))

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
        endpoints=records,
    )
