"""Parse HTTP status, redirects, and selected response headers."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any
from urllib.parse import urlparse


SELECTED_HEADERS = (
    "content-type",
    "content-length",
    "server",
    "date",
    "location",
    "cache-control",
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
)


def select_headers(headers: Mapping[str, str] | Iterable[tuple[str, str]]) -> dict[str, str]:
    items = headers.items() if isinstance(headers, Mapping) else headers
    selected: dict[str, str] = {}
    for key, value in items:
        lowered = key.lower()
        if lowered in SELECTED_HEADERS and lowered not in selected:
            selected[lowered] = value.strip()
    return selected


def parse_set_cookie_headers(values: Iterable[str]) -> list[dict[str, Any]]:
    cookies: list[dict[str, Any]] = []
    for raw in values:
        parts = [part.strip() for part in raw.split(";") if part.strip()]
        if not parts:
            continue
        name, _, _value = parts[0].partition("=")
        flags = {part.split("=", 1)[0].strip().lower(): part for part in parts[1:]}
        cookie: dict[str, Any] = {
            "name": name,
            "secure": "secure" in flags,
            "httponly": "httponly" in flags,
        }
        if "samesite" in flags:
            cookie["samesite"] = flags["samesite"].split("=", 1)[-1]
        cookies.append(cookie)
    return cookies


def header_values(headers: Any, name: str) -> list[str]:
    if headers is None:
        return []
    if hasattr(headers, "get_all"):
        found = headers.get_all(name)
        return list(found) if found else []
    value = headers.get(name) if hasattr(headers, "get") else None
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item) for item in value]
    return [str(value)]


def parse_http_facts(
    *,
    requested_url: str,
    status_code: int | None,
    final_url: str | None,
    redirect_chain: list[dict[str, Any]],
    headers: Any = None,
    listed_host: str | None = None,
    error: str | None = None,
) -> dict[str, Any]:
    selected = (
        select_headers(headers.items())
        if headers is not None and hasattr(headers, "items")
        else {}
    )
    cookies = parse_set_cookie_headers(header_values(headers, "Set-Cookie"))
    final = final_url or requested_url
    final_host = urlparse(final).hostname
    left_listed_host = bool(
        listed_host and final_host and final_host.lower() != listed_host.lower()
    )
    facts: dict[str, Any] = {
        "url": requested_url,
        "status_code": status_code,
        "final_url": final,
        "redirect_chain": redirect_chain,
        "redirect_count": len(redirect_chain),
        "headers": selected,
        "cookies": cookies,
        "left_listed_host": left_listed_host,
    }
    if error:
        facts["error"] = error
    return facts
