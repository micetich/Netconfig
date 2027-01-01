"""Build structured endpoint records from listed config and check results."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

from netconfig.models import (
    STATUS_ERROR,
    STATUS_FAIL,
    STATUS_PASS,
    STATUS_SKIP,
    CheckResult,
    Endpoint,
    EndpointRecord,
)
from netconfig.parsers.tcp import service_name


def checks_for(endpoint: Endpoint, default_checks: tuple[str, ...]) -> tuple[str, ...]:
    return endpoint.checks or default_checks


def implied_services(endpoint: Endpoint, default_checks: tuple[str, ...]) -> list[dict[str, Any]]:
    """Services implied by the endpoint listing and the checks that will run."""
    checks = checks_for(endpoint, default_checks)
    services: list[dict[str, Any]] = []
    seen: set[tuple[Any, ...]] = set()

    def add(item: dict[str, Any]) -> None:
        key = (item.get("check"), item.get("protocol"), item.get("port"), item.get("name"))
        if key in seen:
            return
        seen.add(key)
        services.append(item)

    if "dns" in checks:
        add({"check": "dns", "name": "dns", "protocol": "dns", "host": endpoint.host})
    if "tcp" in checks:
        for port in endpoint.ports:
            add(
                {
                    "check": "tcp",
                    "name": service_name(port),
                    "protocol": "tcp",
                    "host": endpoint.host,
                    "port": port,
                }
            )
    if "http" in checks:
        url = endpoint.url or f"https://{endpoint.host}/"
        parsed = urlparse(url)
        scheme = parsed.scheme or "https"
        port = parsed.port or (443 if scheme == "https" else 80)
        add(
            {
                "check": "http",
                "name": scheme,
                "protocol": scheme,
                "host": endpoint.host,
                "port": port,
                "url": url,
            }
        )
    if "tls" in checks:
        add(
            {
                "check": "tls",
                "name": "tls",
                "protocol": "tls",
                "host": endpoint.host,
                "port": endpoint.tls_port,
            }
        )
    return services


def facts_from_results(results: list[CheckResult]) -> dict[str, Any]:
    facts: dict[str, Any] = {}
    for result in results:
        if result.status == STATUS_SKIP:
            continue
        facts[result.check] = dict(result.details)
    return facts


def endpoint_status(results: list[CheckResult]) -> str:
    statuses = {result.status for result in results}
    if STATUS_ERROR in statuses:
        return STATUS_ERROR
    if STATUS_FAIL in statuses:
        return STATUS_FAIL
    if STATUS_PASS in statuses:
        return STATUS_PASS
    return STATUS_SKIP


def build_endpoint_record(
    endpoint: Endpoint,
    results: list[CheckResult],
    default_checks: tuple[str, ...],
) -> EndpointRecord:
    found: list[str] = []
    failed: list[str] = []
    for result in results:
        line = f"{result.check}: {result.summary}"
        if result.status == STATUS_PASS:
            found.append(line)
        elif result.status in {STATUS_FAIL, STATUS_ERROR}:
            failed.append(line)
        elif result.status == STATUS_SKIP:
            found.append(line)

    return EndpointRecord(
        name=endpoint.name,
        host=endpoint.host,
        url=endpoint.url,
        ports=endpoint.ports,
        tls_port=endpoint.tls_port,
        checks=checks_for(endpoint, default_checks),
        services=implied_services(endpoint, default_checks),
        status=endpoint_status(results),
        found=found,
        failed=failed,
        facts=facts_from_results(results),
        results=results,
    )
