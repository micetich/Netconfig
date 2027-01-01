"""Open a TCP connection to listed ports on a listed host and record timing."""

from __future__ import annotations

import socket
import time

from netconfig.checks.base import Check
from netconfig.models import (
    STATUS_ERROR,
    STATUS_FAIL,
    STATUS_PASS,
    STATUS_SKIP,
    CheckResult,
    RunConfig,
    Target,
)
from netconfig.parsers.tcp import classify_tcp_error, parse_tcp_attempts


class TcpCheck(Check):
    name = "tcp"
    description = "Connect to each listed TCP port and record outcome and timing."

    def applies_to(self, target: Target) -> bool:
        return bool(target.ports)

    def run(self, target: Target, config: RunConfig) -> CheckResult:
        if not target.ports:
            return CheckResult(
                target=target.name,
                check=self.name,
                status=STATUS_SKIP,
                summary="no ports listed for this endpoint",
                details={"host": target.host, "ports": [], "attempts": []},
            )

        attempts: list[dict] = []
        for port in target.ports:
            started = time.perf_counter()
            try:
                with socket.create_connection(
                    (target.host, port), timeout=config.timeout_seconds
                ):
                    elapsed = round((time.perf_counter() - started) * 1000, 2)
                    attempts.append(
                        {
                            "port": port,
                            "outcome": "open",
                            "connect_ms": elapsed,
                        }
                    )
            except (socket.timeout, TimeoutError, OSError) as exc:
                elapsed = round((time.perf_counter() - started) * 1000, 2)
                attempts.append(
                    {
                        "port": port,
                        "outcome": classify_tcp_error(exc),
                        "connect_ms": elapsed,
                        "error": str(exc),
                    }
                )

        details = parse_tcp_attempts(target.host, attempts)
        open_ports = details["open"]
        closed = details["closed"]
        if closed and not open_ports:
            return CheckResult(
                target=target.name,
                check=self.name,
                status=STATUS_FAIL,
                summary=f"no listed ports accepted a TCP connection on {target.host}",
                details=details,
            )
        if closed:
            return CheckResult(
                target=target.name,
                check=self.name,
                status=STATUS_FAIL,
                summary=(
                    f"{len(open_ports)} of {len(target.ports)} listed ports open "
                    f"on {target.host}"
                ),
                details=details,
            )
        if not open_ports:
            return CheckResult(
                target=target.name,
                check=self.name,
                status=STATUS_ERROR,
                summary=f"TCP check produced no results for {target.host}",
                details=details,
            )
        timings = ", ".join(
            f"{item['port']}={item['connect_ms']}ms" for item in details["attempts"]
        )
        return CheckResult(
            target=target.name,
            check=self.name,
            status=STATUS_PASS,
            summary=(
                f"listed ports open on {target.host}: "
                f"{', '.join(str(p) for p in open_ports)} ({timings})"
            ),
            details=details,
        )
