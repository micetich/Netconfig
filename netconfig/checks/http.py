"""Fetch the listed URL and record the HTTP status. No credentials are sent."""

from __future__ import annotations

import ssl
import urllib.error
import urllib.request
from urllib.parse import urlparse

from netconfig.checks.base import Check
from netconfig.models import (
    STATUS_ERROR,
    STATUS_FAIL,
    STATUS_PASS,
    STATUS_SKIP,
    CheckResult,
    RunConfig,
    Target,
)

_USER_AGENT = "netconfig/0.1 (skeleton; listed-target checks only)"


class HttpCheck(Check):
    name = "http"
    description = "GET the listed URL and require a 2xx or 3xx status."

    def applies_to(self, target: Target) -> bool:
        return bool(target.url or target.host)

    def run(self, target: Target, config: RunConfig) -> CheckResult:
        url = target.url or f"https://{target.host}/"
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return CheckResult(
                target=target.name,
                check=self.name,
                status=STATUS_SKIP,
                summary="target has no http(s) URL",
                details={"url": url},
            )
        if parsed.hostname.lower() != target.host.lower():
            return CheckResult(
                target=target.name,
                check=self.name,
                status=STATUS_ERROR,
                summary="refusing to request a URL whose host is not the listed target",
                details={"url": url, "host": target.host},
            )

        request = urllib.request.Request(
            url,
            method="GET",
            headers={"User-Agent": _USER_AGENT},
        )
        context = ssl.create_default_context()
        try:
            with urllib.request.urlopen(
                request, timeout=config.timeout_seconds, context=context
            ) as response:
                status_code = int(response.status)
                final_url = response.geturl()
        except urllib.error.HTTPError as exc:
            status_code = int(exc.code)
            final_url = exc.geturl() if hasattr(exc, "geturl") else url
            return _status_result(target, url, status_code, final_url)
        except urllib.error.URLError as exc:
            return CheckResult(
                target=target.name,
                check=self.name,
                status=STATUS_FAIL,
                summary=f"HTTP request failed for {url}",
                details={"url": url, "error": str(exc.reason)},
            )
        except TimeoutError:
            return CheckResult(
                target=target.name,
                check=self.name,
                status=STATUS_FAIL,
                summary=f"HTTP request timed out for {url}",
                details={"url": url, "timeout_seconds": config.timeout_seconds},
            )
        except OSError as exc:
            return CheckResult(
                target=target.name,
                check=self.name,
                status=STATUS_ERROR,
                summary=f"HTTP request error for {url}",
                details={"url": url, "error": str(exc)},
            )

        return _status_result(target, url, status_code, final_url)


def _status_result(
    target: Target, url: str, status_code: int, final_url: str
) -> CheckResult:
    details = {"url": url, "status_code": status_code, "final_url": final_url}
    if 200 <= status_code < 400:
        return CheckResult(
            target=target.name,
            check="http",
            status=STATUS_PASS,
            summary=f"HTTP {status_code} from {url}",
            details=details,
        )
    return CheckResult(
        target=target.name,
        check="http",
        status=STATUS_FAIL,
        summary=f"HTTP {status_code} from {url}",
        details=details,
    )
