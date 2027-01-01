"""Fetch the listed URL and record status, redirects, and selected headers."""

from __future__ import annotations

import ssl
import urllib.error
import urllib.request
from typing import Any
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
from netconfig.parsers.http import parse_http_facts

_USER_AGENT = "netconfig/0.2 (listed-endpoint checks only)"


class _RecordingRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self) -> None:
        super().__init__()
        self.chain: list[dict[str, Any]] = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        parsed = urlparse(newurl)
        hop = {
            "url": req.full_url,
            "status": int(code),
            "location": newurl,
        }
        self.chain.append(hop)
        if parsed.scheme not in {"http", "https"}:
            raise urllib.error.HTTPError(
                req.full_url, code, "redirect to a non-http URL", headers, fp
            )
        if parsed.username or parsed.password:
            raise urllib.error.HTTPError(
                req.full_url, code, "redirect URL includes credentials", headers, fp
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class HttpCheck(Check):
    name = "http"
    description = "GET the listed URL and record status, redirects, and headers."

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
                summary="endpoint has no http(s) URL",
                details={"url": url},
            )
        if parsed.hostname.lower() != target.host.lower():
            return CheckResult(
                target=target.name,
                check=self.name,
                status=STATUS_ERROR,
                summary="refusing to request a URL whose host is not the listed endpoint",
                details={"url": url, "host": target.host},
            )

        request = urllib.request.Request(
            url,
            method="GET",
            headers={"User-Agent": _USER_AGENT},
        )
        context = ssl.create_default_context()
        redirect_handler = _RecordingRedirectHandler()
        opener = urllib.request.build_opener(
            redirect_handler,
            urllib.request.HTTPSHandler(context=context),
        )
        try:
            with opener.open(request, timeout=config.timeout_seconds) as response:
                status_code = int(response.status)
                final_url = response.geturl()
                headers = response.headers
            return _status_result(
                target,
                url,
                status_code,
                final_url,
                redirect_handler.chain,
                headers,
            )
        except urllib.error.HTTPError as exc:
            status_code = int(exc.code)
            final_url = exc.geturl() if hasattr(exc, "geturl") else url
            return _status_result(
                target,
                url,
                status_code,
                final_url,
                redirect_handler.chain,
                exc.headers,
                error=str(exc.reason) if exc.reason else None,
            )
        except urllib.error.URLError as exc:
            facts = parse_http_facts(
                requested_url=url,
                status_code=None,
                final_url=url,
                redirect_chain=redirect_handler.chain,
                listed_host=target.host,
                error=str(exc.reason),
            )
            return CheckResult(
                target=target.name,
                check=self.name,
                status=STATUS_FAIL,
                summary=f"HTTP request failed for {url}",
                details=facts,
            )
        except TimeoutError:
            facts = parse_http_facts(
                requested_url=url,
                status_code=None,
                final_url=url,
                redirect_chain=redirect_handler.chain,
                listed_host=target.host,
                error="timeout",
            )
            facts["timeout_seconds"] = config.timeout_seconds
            return CheckResult(
                target=target.name,
                check=self.name,
                status=STATUS_FAIL,
                summary=f"HTTP request timed out for {url}",
                details=facts,
            )
        except OSError as exc:
            facts = parse_http_facts(
                requested_url=url,
                status_code=None,
                final_url=url,
                redirect_chain=redirect_handler.chain,
                listed_host=target.host,
                error=str(exc),
            )
            return CheckResult(
                target=target.name,
                check=self.name,
                status=STATUS_ERROR,
                summary=f"HTTP request error for {url}",
                details=facts,
            )


def _status_result(
    target: Target,
    url: str,
    status_code: int,
    final_url: str,
    redirect_chain: list[dict[str, Any]],
    headers: Any,
    error: str | None = None,
) -> CheckResult:
    details = parse_http_facts(
        requested_url=url,
        status_code=status_code,
        final_url=final_url,
        redirect_chain=redirect_chain,
        headers=headers,
        listed_host=target.host,
        error=error,
    )
    hops = details["redirect_count"]
    summary = f"HTTP {status_code} from {url}"
    if hops:
        summary += f" after {hops} redirect(s) to {final_url}"
    if 200 <= status_code < 400:
        return CheckResult(
            target=target.name,
            check="http",
            status=STATUS_PASS,
            summary=summary,
            details=details,
        )
    return CheckResult(
        target=target.name,
        check="http",
        status=STATUS_FAIL,
        summary=summary,
        details=details,
    )
