"""Inspect the TLS certificate on a listed host and port."""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone

from netconfig.checks.base import Check
from netconfig.models import STATUS_ERROR, STATUS_FAIL, STATUS_PASS, CheckResult, RunConfig, Target


class TlsCheck(Check):
    name = "tls"
    description = "Check TLS certificate expiry on the listed host."

    def applies_to(self, target: Target) -> bool:
        return bool(target.host)

    def run(self, target: Target, config: RunConfig) -> CheckResult:
        port = target.tls_port
        context = ssl.create_default_context()
        try:
            with socket.create_connection(
                (target.host, port), timeout=config.timeout_seconds
            ) as sock:
                with context.wrap_socket(sock, server_hostname=target.host) as tls_sock:
                    cert = tls_sock.getpeercert()
        except ssl.SSLCertVerificationError as exc:
            return CheckResult(
                target=target.name,
                check=self.name,
                status=STATUS_FAIL,
                summary=f"TLS certificate verification failed for {target.host}:{port}",
                details={"host": target.host, "port": port, "error": str(exc)},
            )
        except ssl.SSLError as exc:
            return CheckResult(
                target=target.name,
                check=self.name,
                status=STATUS_FAIL,
                summary=f"TLS handshake failed for {target.host}:{port}",
                details={"host": target.host, "port": port, "error": str(exc)},
            )
        except socket.timeout:
            return CheckResult(
                target=target.name,
                check=self.name,
                status=STATUS_FAIL,
                summary=f"TLS connection timed out for {target.host}:{port}",
                details={"host": target.host, "port": port},
            )
        except OSError as exc:
            return CheckResult(
                target=target.name,
                check=self.name,
                status=STATUS_FAIL,
                summary=f"could not connect for TLS on {target.host}:{port}",
                details={"host": target.host, "port": port, "error": str(exc)},
            )

        if not cert:
            return CheckResult(
                target=target.name,
                check=self.name,
                status=STATUS_ERROR,
                summary=f"no peer certificate returned for {target.host}:{port}",
                details={"host": target.host, "port": port},
            )

        not_after = cert.get("notAfter")
        if not not_after:
            return CheckResult(
                target=target.name,
                check=self.name,
                status=STATUS_ERROR,
                summary=f"certificate for {target.host}:{port} has no expiry",
                details={"host": target.host, "port": port, "certificate": _safe_cert(cert)},
            )

        expires_at = datetime.fromtimestamp(
            ssl.cert_time_to_seconds(not_after), tz=timezone.utc
        )
        now = datetime.now(timezone.utc)
        days_remaining = (expires_at - now).total_seconds() / 86400
        details = {
            "host": target.host,
            "port": port,
            "not_after": expires_at.isoformat(),
            "days_remaining": round(days_remaining, 2),
            "warn_days": config.warn_days,
            "subject": _name_tuple(cert.get("subject")),
            "issuer": _name_tuple(cert.get("issuer")),
        }

        if days_remaining < 0:
            return CheckResult(
                target=target.name,
                check=self.name,
                status=STATUS_FAIL,
                summary=f"certificate for {target.host}:{port} expired on {expires_at.date()}",
                details=details,
            )
        if days_remaining <= config.warn_days:
            return CheckResult(
                target=target.name,
                check=self.name,
                status=STATUS_FAIL,
                summary=(
                    f"certificate for {target.host}:{port} expires in "
                    f"{days_remaining:.1f} days"
                ),
                details=details,
            )
        return CheckResult(
            target=target.name,
            check=self.name,
            status=STATUS_PASS,
            summary=(
                f"certificate for {target.host}:{port} expires in "
                f"{days_remaining:.1f} days"
            ),
            details=details,
        )


def _name_tuple(value: object) -> str | None:
    if not value:
        return None
    parts: list[str] = []
    for rdn in value:  # type: ignore[union-attr]
        for key, item in rdn:
            parts.append(f"{key}={item}")
    return ", ".join(parts) if parts else None


def _safe_cert(cert: dict) -> dict:
    return {
        "subject": _name_tuple(cert.get("subject")),
        "issuer": _name_tuple(cert.get("issuer")),
        "notAfter": cert.get("notAfter"),
    }
