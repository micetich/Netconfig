"""Parse TCP connect attempts into outcome and timing facts."""

from __future__ import annotations

import errno
import socket
from typing import Any


WELL_KNOWN_SERVICES = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    123: "ntp",
    143: "imap",
    443: "https",
    465: "smtps",
    587: "submission",
    993: "imaps",
    995: "pop3s",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    8080: "http-alt",
    8443: "https-alt",
}


def service_name(port: int) -> str:
    return WELL_KNOWN_SERVICES.get(port, f"tcp/{port}")


def classify_tcp_error(exc: BaseException) -> str:
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return "timeout"
    err = getattr(exc, "errno", None)
    if err in {errno.ECONNREFUSED, getattr(errno, "WSAECONNREFUSED", None)}:
        return "refused"
    if err in {errno.ETIMEDOUT, getattr(errno, "WSAETIMEDOUT", None)}:
        return "timeout"
    if err in {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ENETDOWN}:
        return "unreachable"
    text = str(exc).lower()
    if "refused" in text:
        return "refused"
    if "timed out" in text or "timeout" in text:
        return "timeout"
    if "unreachable" in text:
        return "unreachable"
    return "error"


def parse_tcp_attempts(host: str, attempts: list[dict[str, Any]]) -> dict[str, Any]:
    parsed_attempts: list[dict[str, Any]] = []
    open_ports: list[int] = []
    closed: dict[str, str] = {}
    for attempt in attempts:
        port = int(attempt["port"])
        outcome = str(attempt["outcome"])
        item = {
            "port": port,
            "service": service_name(port),
            "outcome": outcome,
            "connect_ms": attempt.get("connect_ms"),
        }
        if attempt.get("error"):
            item["error"] = attempt["error"]
        parsed_attempts.append(item)
        if outcome == "open":
            open_ports.append(port)
        else:
            closed[str(port)] = outcome if not attempt.get("error") else str(attempt["error"])
    return {
        "host": host,
        "attempts": parsed_attempts,
        "open": open_ports,
        "closed": closed,
        "ports": [item["port"] for item in parsed_attempts],
    }
