"""Check interface. New checks implement this and join the registry."""

from __future__ import annotations

import time
from abc import ABC, abstractmethod

from netconfig.models import CheckResult, RunConfig, Target


class Check(ABC):
    name: str
    description: str

    @abstractmethod
    def applies_to(self, target: Target) -> bool:
        """Return False to skip this check for the given listed target."""

    @abstractmethod
    def run(self, target: Target, config: RunConfig) -> CheckResult:
        """Run against one listed target and return a CheckResult."""

    def timed_run(self, target: Target, config: RunConfig) -> CheckResult:
        started = time.perf_counter()
        result = self.run(target, config)
        result.duration_ms = round((time.perf_counter() - started) * 1000, 2)
        return result
