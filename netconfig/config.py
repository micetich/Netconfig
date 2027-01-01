"""Load and validate a TOML config of listed targets and checks."""

from __future__ import annotations

import ipaddress
import re
import tomllib
from pathlib import Path
from urllib.parse import urlparse

from netconfig.checks import known_check_names
from netconfig.models import RunConfig, Target

_HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)
_RANGE_HINTS = ("/", "-", "*", ",")


class ConfigError(ValueError):
    """Raised when a config file is missing or invalid."""


def load_config(path: str | Path) -> RunConfig:
    config_path = Path(path)
    if not config_path.is_file():
        raise ConfigError(f"config file not found: {config_path}")

    try:
        raw = tomllib.loads(config_path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"invalid TOML in {config_path}: {exc}") from exc

    if not isinstance(raw, dict):
        raise ConfigError("config root must be a table")

    timeout = raw.get("timeout_seconds", 5)
    if not isinstance(timeout, (int, float)) or timeout <= 0:
        raise ConfigError("timeout_seconds must be a positive number")

    warn_days = raw.get("warn_days", 14)
    if not isinstance(warn_days, int) or warn_days < 0:
        raise ConfigError("warn_days must be a non-negative integer")

    checks = raw.get("checks")
    if not isinstance(checks, list) or not checks:
        raise ConfigError("checks must be a non-empty list of check names")
    known = known_check_names()
    normalized_checks: list[str] = []
    for item in checks:
        if not isinstance(item, str) or not item.strip():
            raise ConfigError("each check name must be a non-empty string")
        name = item.strip().lower()
        if name not in known:
            raise ConfigError(
                f"unknown check {item!r}; known checks: {', '.join(sorted(known))}"
            )
        if name not in normalized_checks:
            normalized_checks.append(name)

    targets_raw = raw.get("targets")
    if not isinstance(targets_raw, list) or not targets_raw:
        raise ConfigError("targets must be a non-empty list of tables")

    targets: list[Target] = []
    seen_names: set[str] = set()
    for index, item in enumerate(targets_raw, start=1):
        target = _parse_target(item, index)
        if target.name in seen_names:
            raise ConfigError(f"duplicate target name: {target.name}")
        seen_names.add(target.name)
        targets.append(target)

    return RunConfig(
        timeout_seconds=float(timeout),
        checks=tuple(normalized_checks),
        targets=tuple(targets),
        warn_days=warn_days,
        source_path=str(config_path),
    )


def _parse_target(item: object, index: int) -> Target:
    if not isinstance(item, dict):
        raise ConfigError(f"target {index} must be a table")

    name = item.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ConfigError(f"target {index} needs a non-empty name")
    name = name.strip()

    url = item.get("url")
    host = item.get("host")
    if url is not None:
        if not isinstance(url, str) or not url.strip():
            raise ConfigError(f"target {name!r} has an invalid url")
        url = url.strip()
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"}:
            raise ConfigError(f"target {name!r} url must use http or https")
        if parsed.username or parsed.password:
            raise ConfigError(f"target {name!r} url must not include credentials")
        if not parsed.hostname:
            raise ConfigError(f"target {name!r} url is missing a hostname")
        _reject_range_or_wildcard(parsed.hostname, f"target {name!r} url host")
        _validate_host(parsed.hostname, f"target {name!r} url host")
        if host is None:
            host = parsed.hostname
        elif not isinstance(host, str) or host.strip().lower() != parsed.hostname.lower():
            raise ConfigError(
                f"target {name!r} host must match the hostname in url"
            )

    if not isinstance(host, str) or not host.strip():
        raise ConfigError(f"target {name!r} needs a host or url")
    host = host.strip()
    _reject_range_or_wildcard(host, f"target {name!r} host")
    _validate_host(host, f"target {name!r} host")

    ports = _parse_ports(item.get("ports"), name)
    tls_port = item.get("tls_port", 443)
    if not isinstance(tls_port, int) or not (1 <= tls_port <= 65535):
        raise ConfigError(f"target {name!r} tls_port must be an integer 1-65535")

    extra = set(item) - {"name", "host", "url", "ports", "tls_port"}
    if extra:
        raise ConfigError(
            f"target {name!r} has unknown fields: {', '.join(sorted(extra))}"
        )

    return Target(
        name=name,
        host=host,
        url=url,
        ports=ports,
        tls_port=tls_port,
    )


def _parse_ports(value: object, name: str) -> tuple[int, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or not value:
        raise ConfigError(f"target {name!r} ports must be a non-empty list of integers")
    ports: list[int] = []
    for port in value:
        if isinstance(port, str):
            raise ConfigError(
                f"target {name!r} ports must be explicit integers, not ranges"
            )
        if not isinstance(port, int) or not (1 <= port <= 65535):
            raise ConfigError(f"target {name!r} has an invalid port: {port!r}")
        if port not in ports:
            ports.append(port)
    return tuple(ports)


def _reject_range_or_wildcard(value: str, label: str) -> None:
    if any(hint in value for hint in _RANGE_HINTS):
        raise ConfigError(
            f"{label} {value!r} looks like a range or wildcard; list each target"
        )


def _validate_host(value: str, label: str) -> None:
    try:
        ipaddress.ip_address(value)
        return
    except ValueError:
        pass
    if value.lower() == "localhost" or _HOST_RE.match(value):
        return
    raise ConfigError(f"{label} {value!r} is not a hostname or IP address")
