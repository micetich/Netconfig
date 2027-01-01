"""Shared data types for config, checks, and reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


STATUS_PASS = "pass"
STATUS_FAIL = "fail"
STATUS_ERROR = "error"
STATUS_SKIP = "skip"


@dataclass(frozen=True)
class Target:
    """One user-listed host or URL. Checks never leave this set."""

    name: str
    host: str
    url: str | None = None
    ports: tuple[int, ...] = ()
    tls_port: int = 443


@dataclass(frozen=True)
class RunConfig:
    timeout_seconds: float
    checks: tuple[str, ...]
    targets: tuple[Target, ...]
    warn_days: int = 14
    source_path: str | None = None


@dataclass
class CheckResult:
    """Outcome of one check against one listed target."""

    target: str
    check: str
    status: str
    summary: str
    details: dict[str, Any] = field(default_factory=dict)
    duration_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RunReport:
    tool: str
    version: str
    generated_at: str
    config_path: str | None
    results: list[CheckResult]
    summary: dict[str, int]

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "version": self.version,
            "generated_at": self.generated_at,
            "config_path": self.config_path,
            "summary": self.summary,
            "results": [result.to_dict() for result in self.results],
        }
