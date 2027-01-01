"""Load and validate a TOML config of listed endpoints and checks."""

from __future__ import annotations

import ipaddress
import re
import tomllib
from pathlib import Path
from urllib.parse import urlparse

from netconfig.checks import known_check_names
from netconfig.models import Endpoint, RunConfig

_HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)
_RANGE_HINTS = ("/", "-", "*", ",")
_ENDPOINT_FIELDS = {"name", "host", "url", "ports", "tls_port", "checks"}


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

    default_checks = _parse_check_list(raw.get("checks"), required=False, label="checks")

    if "endpoints" in raw and "targets" in raw:
        raise ConfigError("use either endpoints or targets, not both")

    listed = raw.get("endpoints", raw.get("targets"))
    listing_name = "endpoints" if "endpoints" in raw else "targets"
    if not isinstance(listed, list) or not listed:
        raise ConfigError(f"{listing_name} must be a non-empty list of tables")

    endpoints: list[Endpoint] = []
    seen_names: set[str] = set()
    for index, item in enumerate(listed, start=1):
        endpoint = _parse_endpoint(item, index, default_checks)
        if endpoint.name in seen_names:
            raise ConfigError(f"duplicate endpoint name: {endpoint.name}")
        seen_names.add(endpoint.name)
        endpoints.append(endpoint)

    if not default_checks:
        missing = [endpoint.name for endpoint in endpoints if not endpoint.checks]
        if missing:
            raise ConfigError(
                "checks must be a non-empty list of check names, "
                "or every endpoint must list its own checks"
            )

    union: list[str] = list(default_checks)
    for endpoint in endpoints:
        for name in endpoint.checks:
            if name not in union:
                union.append(name)

    return RunConfig(
        timeout_seconds=float(timeout),
        checks=tuple(union if not default_checks else default_checks),
        endpoints=tuple(endpoints),
        warn_days=warn_days,
        source_path=str(config_path),
    )


def _parse_endpoint(
    item: object, index: int, default_checks: tuple[str, ...]
) -> Endpoint:
    if not isinstance(item, dict):
        raise ConfigError(f"endpoint {index} must be a table")

    name = item.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ConfigError(f"endpoint {index} needs a non-empty name")
    name = name.strip()

    url = item.get("url")
    host = item.get("host")
    if url is not None:
        if not isinstance(url, str) or not url.strip():
            raise ConfigError(f"endpoint {name!r} has an invalid url")
        url = url.strip()
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"}:
            raise ConfigError(f"endpoint {name!r} url must use http or https")
        if parsed.username or parsed.password:
            raise ConfigError(f"endpoint {name!r} url must not include credentials")
        if not parsed.hostname:
            raise ConfigError(f"endpoint {name!r} url is missing a hostname")
        _reject_range_or_wildcard(parsed.hostname, f"endpoint {name!r} url host")
        _validate_host(parsed.hostname, f"endpoint {name!r} url host")
        if host is None:
            host = parsed.hostname
        elif not isinstance(host, str) or host.strip().lower() != parsed.hostname.lower():
            raise ConfigError(
                f"endpoint {name!r} host must match the hostname in url"
            )

    if not isinstance(host, str) or not host.strip():
        raise ConfigError(f"endpoint {name!r} needs a host or url")
    host = host.strip()
    _reject_range_or_wildcard(host, f"endpoint {name!r} host")
    _validate_host(host, f"endpoint {name!r} host")

    ports = _parse_ports(item.get("ports"), name)
    tls_port = item.get("tls_port", 443)
    if not isinstance(tls_port, int) or not (1 <= tls_port <= 65535):
        raise ConfigError(f"endpoint {name!r} tls_port must be an integer 1-65535")

    endpoint_checks = _parse_check_list(
        item.get("checks"), required=False, label=f"endpoint {name!r} checks"
    )
    if "checks" in item and not endpoint_checks:
        raise ConfigError(f"endpoint {name!r} checks must be a non-empty list")
    if not endpoint_checks and not default_checks:
        raise ConfigError(
            f"endpoint {name!r} needs checks, or the config needs a default checks list"
        )

    extra = set(item) - _ENDPOINT_FIELDS
    if extra:
        raise ConfigError(
            f"endpoint {name!r} has unknown fields: {', '.join(sorted(extra))}"
        )

    return Endpoint(
        name=name,
        host=host,
        url=url,
        ports=ports,
        tls_port=tls_port,
        checks=endpoint_checks,
    )


def _parse_check_list(value: object, *, required: bool, label: str) -> tuple[str, ...]:
    if value is None:
        if required:
            raise ConfigError(f"{label} must be a non-empty list of check names")
        return ()
    if not isinstance(value, list) or not value:
        raise ConfigError(f"{label} must be a non-empty list of check names")
    known = known_check_names()
    normalized: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise ConfigError("each check name must be a non-empty string")
        name = item.strip().lower()
        if name not in known:
            raise ConfigError(
                f"unknown check {item!r}; known checks: {', '.join(sorted(known))}"
            )
        if name not in normalized:
            normalized.append(name)
    return tuple(normalized)


def _parse_ports(value: object, name: str) -> tuple[int, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or not value:
        raise ConfigError(f"endpoint {name!r} ports must be a non-empty list of integers")
    ports: list[int] = []
    for port in value:
        if isinstance(port, str):
            raise ConfigError(
                f"endpoint {name!r} ports must be explicit integers, not ranges"
            )
        if not isinstance(port, int) or not (1 <= port <= 65535):
            raise ConfigError(f"endpoint {name!r} has an invalid port: {port!r}")
        if port not in ports:
            ports.append(port)
    return tuple(ports)


def _reject_range_or_wildcard(value: str, label: str) -> None:
    if any(hint in value for hint in _RANGE_HINTS):
        raise ConfigError(
            f"{label} {value!r} looks like a range or wildcard; list each endpoint"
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
