"""Check registry. Add a module and register it here to grow the tool."""


from __future__ import annotations

from netconfig.checks.base import Check
from netconfig.checks.dns import DnsCheck
from netconfig.checks.http import HttpCheck
from netconfig.checks.tcp import TcpCheck
from netconfig.checks.tls import TlsCheck

_CHECKS: dict[str, Check] = {
    check.name: check
    for check in (DnsCheck(), TcpCheck(), HttpCheck(), TlsCheck())
}


def known_check_names() -> frozenset[str]:
    return frozenset(_CHECKS)


def get_check(name: str) -> Check:
    try:
        return _CHECKS[name]
    except KeyError as exc:
        raise KeyError(f"unknown check: {name}") from exc


def registered_checks() -> tuple[Check, ...]:
    return tuple(_CHECKS.values())
