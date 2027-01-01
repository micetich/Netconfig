"""Resolve a listed hostname and collect the DNS records that come back."""

from __future__ import annotations

import socket

from netconfig.checks.base import Check
from netconfig.models import STATUS_ERROR, STATUS_FAIL, STATUS_PASS, CheckResult, RunConfig, Target
from netconfig.parsers.dns import collect_dns_records


class DnsCheck(Check):
    name = "dns"
    description = "Resolve the listed host and collect returned DNS records."

    def applies_to(self, target: Target) -> bool:
        return bool(target.host)

    def run(self, target: Target, config: RunConfig) -> CheckResult:
        try:
            facts = collect_dns_records(target.host, config.timeout_seconds)
        except socket.gaierror as exc:
            return CheckResult(
                target=target.name,
                check=self.name,
                status=STATUS_FAIL,
                summary=f"DNS lookup failed for {target.host}",
                details={"host": target.host, "error": str(exc), "records": [], "addresses": []},
            )
        except OSError as exc:
            return CheckResult(
                target=target.name,
                check=self.name,
                status=STATUS_ERROR,
                summary=f"DNS lookup error for {target.host}",
                details={"host": target.host, "error": str(exc), "records": [], "addresses": []},
            )

        addresses = list(facts.get("addresses") or [])
        records = list(facts.get("records") or [])
        details = {
            "host": target.host,
            "addresses": addresses,
            "records": records,
            "by_type": facts.get("by_type") or {},
            "source": facts.get("source"),
            "nameserver": facts.get("nameserver"),
            "rcode_name": facts.get("rcode_name"),
            "queries": facts.get("queries") or [],
        }
        if facts.get("error"):
            details["error"] = facts["error"]

        if facts.get("rcode_name") == "NXDOMAIN" and not records:
            return CheckResult(
                target=target.name,
                check=self.name,
                status=STATUS_FAIL,
                summary=f"DNS lookup failed for {target.host}: NXDOMAIN",
                details=details,
            )
        if not addresses and not records:
            return CheckResult(
                target=target.name,
                check=self.name,
                status=STATUS_FAIL,
                summary=f"no DNS records returned for {target.host}",
                details=details,
            )
        if not addresses:
            return CheckResult(
                target=target.name,
                check=self.name,
                status=STATUS_FAIL,
                summary=f"no addresses returned for {target.host}",
                details=details,
            )

        types = ", ".join(sorted((facts.get("by_type") or {}).keys())) or "none"
        return CheckResult(
            target=target.name,
            check=self.name,
            status=STATUS_PASS,
            summary=(
                f"resolved {target.host} to {len(addresses)} address(es); "
                f"records: {types}"
            ),
            details=details,
        )
