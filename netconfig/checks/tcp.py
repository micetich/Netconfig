"""Open a TCP connection to listed ports on a listed host."""

from __future__ import annotations

import socket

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


class TcpCheck(Check):
    name = "tcp"
    description = "Connect to each listed TCP port on the target host."

    def applies_to(self, target: Target) -> bool:
        return bool(target.ports)

    def run(self, target: Target, config: RunConfig) -> CheckResult:
        if not target.ports:
            return CheckResult(
                target=target.name,
                check=self.name,
                status=STATUS_SKIP,
                summary="no ports listed for this target",
                details={"host": target.host, "ports": []},
            )

        open_ports: list[int] = []
        closed: dict[str, str] = {}
        for port in target.ports:
            try:
                with socket.create_connection(
                    (target.host, port), timeout=config.timeout_seconds
                ):
                    open_ports.append(port)
            except socket.timeout:
                closed[str(port)] = "timeout"
            except OSError as exc:
                closed[str(port)] = str(exc)

        details = {
            "host": target.host,
            "ports": list(target.ports),
            "open": open_ports,
            "closed": closed,
        }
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
                summary=f"{len(open_ports)} of {len(target.ports)} listed ports open on {target.host}",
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
        return CheckResult(
            target=target.name,
            check=self.name,
            status=STATUS_PASS,
            summary=f"listed ports open on {target.host}: {', '.join(str(p) for p in open_ports)}",
            details=details,
        )
