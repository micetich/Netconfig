"""Shared data types for config, checks, endpoints, and reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


STATUS_PASS = "pass"
STATUS_FAIL = "fail"
STATUS_ERROR = "error"
STATUS_SKIP = "skip"


@dataclass(frozen=True)
class Endpoint:
    """One user-listed host or URL. Checks never leave this set."""

    name: str
    host: str
    url: str | None = None
    ports: tuple[int, ...] = ()
    tls_port: int = 443
    checks: tuple[str, ...] = ()


# Skeleton configs and tests still say "target"; the record is an endpoint.
Target = Endpoint


@dataclass(frozen=True)
class RunConfig:
    timeout_seconds: float
    checks: tuple[str, ...]
    endpoints: tuple[Endpoint, ...]
    warn_days: int = 14
    source_path: str | None = None

    @property
    def targets(self) -> tuple[Endpoint, ...]:
        return self.endpoints


@dataclass
class CheckResult:
    """Outcome of one check against one listed endpoint."""

    target: str
    check: str
    status: str
    summary: str
    details: dict[str, Any] = field(default_factory=dict)
    duration_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class EndpointRecord:
    """Structured view of one listed endpoint after checks have run."""

    name: str
    host: str
    url: str | None
    ports: tuple[int, ...]
    tls_port: int
    checks: tuple[str, ...]
    services: list[dict[str, Any]]
    status: str
    found: list[str]
    failed: list[str]
    facts: dict[str, Any]
    results: list[CheckResult] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "host": self.host,
            "url": self.url,
            "ports": list(self.ports),
            "tls_port": self.tls_port,
            "checks": list(self.checks),
            "services": self.services,
            "status": self.status,
            "found": self.found,
            "failed": self.failed,
            "facts": self.facts,
            "results": [result.to_dict() for result in self.results],
        }


@dataclass
class RunReport:
    tool: str
    version: str
    generated_at: str
    config_path: str | None
    results: list[CheckResult]
    summary: dict[str, int]
    endpoints: list[EndpointRecord] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "version": self.version,
            "generated_at": self.generated_at,
            "config_path": self.config_path,
            "summary": self.summary,
            "endpoints": [endpoint.to_dict() for endpoint in self.endpoints],
            "results": [result.to_dict() for result in self.results],
        }
