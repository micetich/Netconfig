"""Consultant-style human report and JSON report."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from netconfig.models import EndpointRecord, RunReport


def format_human(report: RunReport) -> str:
    lines = [
        "Netconfig consultant report",
        f"Generated: {report.generated_at}",
    ]
    if report.config_path:
        lines.append(f"Config: {report.config_path}")
    lines.append("")

    if report.endpoints:
        for record in report.endpoints:
            lines.extend(_format_endpoint(record))
            lines.append("")
    else:
        lines.append(f"{'TARGET':<20} {'CHECK':<8} {'STATUS':<7} SUMMARY")
        lines.append("-" * 72)
        for result in report.results:
            lines.append(
                f"{result.target:<20} {result.check:<8} {result.status.upper():<7} {result.summary}"
            )
        lines.append("")

    summary = report.summary
    endpoint_fail = sum(
        1 for record in report.endpoints if record.status in {"fail", "error"}
    )
    lines.append(
        "Summary: "
        f"{len(report.endpoints)} endpoint(s), "
        f"{endpoint_fail} with failures, "
        f"{summary.get('pass', 0)} checks passed, "
        f"{summary.get('fail', 0)} failed, "
        f"{summary.get('error', 0)} errors, "
        f"{summary.get('skip', 0)} skipped"
    )
    return "\n".join(lines) + "\n"


def _format_endpoint(record: EndpointRecord) -> list[str]:
    lines = [
        f"Endpoint: {record.name}",
        f"  Host: {record.host}",
    ]
    if record.url:
        lines.append(f"  URL: {record.url}")
    if record.ports:
        lines.append(f"  Ports: {', '.join(str(port) for port in record.ports)}")
    lines.append(f"  TLS port: {record.tls_port}")
    lines.append(f"  Checks: {', '.join(record.checks)}")
    if record.services:
        service_bits = []
        for service in record.services:
            label = service.get("name") or service.get("check")
            rendered = f"{label}/{service['port']}" if service.get("port") else str(label)
            if rendered not in service_bits:
                service_bits.append(rendered)
        lines.append(f"  Services: {', '.join(service_bits)}")
    lines.append(f"  Status: {record.status.upper()}")
    lines.append("  Found:")
    if record.found:
        for item in record.found:
            lines.append(f"    - {item}")
    else:
        lines.append("    - nothing recorded")
    lines.append("  Failed:")
    if record.failed:
        for item in record.failed:
            lines.append(f"    - {item}")
    else:
        lines.append("    - none")
    lines.append("  Facts:")
    fact_lines = _format_facts(record.facts)
    if fact_lines:
        lines.extend(fact_lines)
    else:
        lines.append("    (no parsed facts)")
    return lines


def _format_facts(facts: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    dns = facts.get("dns")
    if isinstance(dns, dict):
        lines.append("    DNS:")
        by_type = dns.get("by_type") or {}
        if by_type:
            for rtype, values in by_type.items():
                rendered = ", ".join(_render_dns_value(value) for value in values)
                lines.append(f"      {rtype}: {rendered}")
        elif dns.get("addresses"):
            lines.append(f"      addresses: {', '.join(dns['addresses'])}")
        else:
            lines.append(f"      {dns.get('error') or 'no records'}")
        queries = dns.get("queries") or []
        if queries:
            rendered = ", ".join(
                f"{query.get('type')}={query.get('answer_count', query.get('rcode'))}"
                for query in queries
            )
            lines.append(f"      queried: {rendered}")
        if dns.get("rcode_name"):
            lines.append(f"      rcode: {dns['rcode_name']}")
        if dns.get("source"):
            lines.append(f"      source: {dns['source']}")

    tcp = facts.get("tcp")
    if isinstance(tcp, dict):
        lines.append("    TCP:")
        for attempt in tcp.get("attempts") or []:
            timing = attempt.get("connect_ms")
            timing_text = f", {timing} ms" if timing is not None else ""
            lines.append(
                f"      {attempt.get('port')} ({attempt.get('service')}): "
                f"{attempt.get('outcome')}{timing_text}"
            )

    http = facts.get("http")
    if isinstance(http, dict):
        lines.append("    HTTP:")
        lines.append(f"      status: {http.get('status_code')}")
        lines.append(f"      final URL: {http.get('final_url')}")
        chain = http.get("redirect_chain") or []
        if chain:
            lines.append("      redirects:")
            for hop in chain:
                lines.append(
                    f"        {hop.get('status')} {hop.get('url')} -> {hop.get('location')}"
                )
        else:
            lines.append("      redirects: none")
        headers = http.get("headers") or {}
        if headers:
            lines.append("      headers:")
            for key, value in headers.items():
                lines.append(f"        {key}: {value}")
        cookies = http.get("cookies") or []
        if cookies:
            rendered = ", ".join(
                f"{cookie.get('name')}"
                f"{' Secure' if cookie.get('secure') else ''}"
                f"{' HttpOnly' if cookie.get('httponly') else ''}"
                for cookie in cookies
            )
            lines.append(f"      cookies: {rendered}")
        if http.get("left_listed_host"):
            lines.append("      note: final URL left the listed host")

    tls = facts.get("tls")
    if isinstance(tls, dict):
        lines.append("    TLS:")
        lines.append(f"      verified: {tls.get('verified')}")
        lines.append(f"      subject: {tls.get('subject')}")
        lines.append(f"      issuer: {tls.get('issuer')}")
        sans = tls.get("sans") or []
        lines.append(f"      SANs: {', '.join(sans) if sans else 'none'}")
        if tls.get("not_after"):
            days = tls.get("days_remaining")
            extra = f" ({days} days remaining)" if days is not None else ""
            lines.append(f"      expires: {tls['not_after']}{extra}")
        if tls.get("error"):
            lines.append(f"      error: {tls['error']}")
    return lines


def _render_dns_value(value: Any) -> str:
    if isinstance(value, dict):
        if "exchange" in value:
            return f"{value.get('preference')} {value.get('exchange')}"
        return json.dumps(value, sort_keys=True)
    if isinstance(value, list):
        return " | ".join(str(item) for item in value)
    return str(value)


def write_json(report: RunReport, path: str | Path) -> None:
    output = Path(path)
    output.write_text(
        json.dumps(report.to_dict(), indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
    )
