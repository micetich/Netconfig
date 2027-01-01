"""Resolve a listed hostname or confirm a listed IP address."""

from __future__ import annotations

import socket

from netconfig.checks.base import Check
from netconfig.models import STATUS_ERROR, STATUS_FAIL, STATUS_PASS, CheckResult, RunConfig, Target


class DnsCheck(Check):
    name = "dns"
    description = "Resolve the listed host to one or more IP addresses."

    def applies_to(self, target: Target) -> bool:
        return bool(target.host)

    def run(self, target: Target, config: RunConfig) -> CheckResult:
        try:
            infos = socket.getaddrinfo(target.host, None, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            return CheckResult(
                target=target.name,
                check=self.name,
                status=STATUS_FAIL,
                summary=f"DNS lookup failed for {target.host}",
                details={"host": target.host, "error": str(exc)},
            )
        except OSError as exc:
            return CheckResult(
                target=target.name,
                check=self.name,
                status=STATUS_ERROR,
                summary=f"DNS lookup error for {target.host}",
                details={"host": target.host, "error": str(exc)},
            )

        addresses: list[str] = []
        for info in infos:
            address = info[4][0]
            if address not in addresses:
                addresses.append(address)

        if not addresses:
            return CheckResult(
                target=target.name,
                check=self.name,
                status=STATUS_FAIL,
                summary=f"no addresses returned for {target.host}",
                details={"host": target.host, "addresses": []},
            )

        return CheckResult(
            target=target.name,
            check=self.name,
            status=STATUS_PASS,
            summary=f"resolved {target.host} to {len(addresses)} address(es)",
            details={"host": target.host, "addresses": addresses},
        )
