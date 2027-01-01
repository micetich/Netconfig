"""Parse TLS certificates and handshake observations."""

from __future__ import annotations

import ssl
from datetime import datetime, timezone
from typing import Any

from netconfig.parsers.x509 import (
    CertificateParseError,
    hostname_matches_certificate,
    parse_certificate_der,
)


def parse_peer_certificate(cert: dict[str, Any] | None) -> dict[str, Any]:
    """Normalize the dict returned by ssl.SSLSocket.getpeercert()."""
    if not cert:
        return {}
    sans = []
    for kind, value in cert.get("subjectAltName") or ():
        sans.append(f"{kind}:{value}")
    not_after = cert.get("notAfter")
    not_before = cert.get("notBefore")
    parsed: dict[str, Any] = {
        "subject": _name_tuple(cert.get("subject")),
        "issuer": _name_tuple(cert.get("issuer")),
        "sans": sans,
        "not_before": _openssl_time(not_before) if not_before else None,
        "not_after": _openssl_time(not_after) if not_after else None,
        "serial_number": cert.get("serialNumber"),
    }
    return {key: value for key, value in parsed.items() if value not in (None, "", [])}


def merge_certificate_facts(
    der_facts: dict[str, Any] | None, peer_facts: dict[str, Any] | None
) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    for source in (peer_facts or {}, der_facts or {}):
        for key, value in source.items():
            if value not in (None, "", [], {}):
                merged[key] = value
    return merged


def certificate_timing(parsed: dict[str, Any], warn_days: int) -> dict[str, Any]:
    not_after = parsed.get("not_after")
    if not not_after:
        return {}
    expires_at = datetime.fromisoformat(not_after)
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc)
    days_remaining = (expires_at - now).total_seconds() / 86400
    return {
        "not_after": expires_at.isoformat(),
        "days_remaining": round(days_remaining, 2),
        "warn_days": warn_days,
        "expired": days_remaining < 0,
        "expiring_soon": 0 <= days_remaining <= warn_days,
    }


def parse_tls_facts(
    *,
    host: str,
    port: int,
    der: bytes | None,
    peer_cert: dict[str, Any] | None,
    verified: bool,
    warn_days: int,
    protocol: str | None = None,
    cipher: tuple | None = None,
    error: str | None = None,
) -> dict[str, Any]:
    der_facts = None
    parse_error = None
    if der:
        try:
            der_facts = parse_certificate_der(der)
        except CertificateParseError as exc:
            parse_error = str(exc)
    merged = merge_certificate_facts(der_facts, parse_peer_certificate(peer_cert))
    facts: dict[str, Any] = {
        "host": host,
        "port": port,
        "verified": verified,
        "certificate": merged,
        "subject": merged.get("subject"),
        "issuer": merged.get("issuer"),
        "sans": merged.get("sans") or [],
        "hostname_matches": hostname_matches_certificate(host, merged) if merged else False,
    }
    facts.update(certificate_timing(merged, warn_days))
    if protocol:
        facts["protocol"] = protocol
    if cipher:
        facts["cipher"] = cipher[0]
        facts["cipher_bits"] = cipher[2] if len(cipher) > 2 else None
    if error:
        facts["error"] = error
    if parse_error:
        facts["parse_error"] = parse_error
    return facts


def _name_tuple(value: object) -> str | None:
    if not value:
        return None
    parts: list[str] = []
    for rdn in value:  # type: ignore[union-attr]
        for key, item in rdn:
            parts.append(f"{key}={item}")
    return ", ".join(parts) if parts else None


def _openssl_time(value: str) -> str:
    parsed = datetime.fromtimestamp(ssl.cert_time_to_seconds(value), tz=timezone.utc)
    return parsed.isoformat()
