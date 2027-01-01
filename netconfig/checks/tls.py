"""Inspect the TLS certificate on a listed host and parse its identity fields."""

from __future__ import annotations

import socket
import ssl

from netconfig.checks.base import Check
from netconfig.models import STATUS_ERROR, STATUS_FAIL, STATUS_PASS, CheckResult, RunConfig, Target
from netconfig.parsers.tls import parse_tls_facts


class TlsCheck(Check):
    name = "tls"
    description = "Parse TLS certificate subject, issuer, SANs, and expiry."

    def applies_to(self, target: Target) -> bool:
        return bool(target.host)

    def run(self, target: Target, config: RunConfig) -> CheckResult:
        port = target.tls_port
        verified = False
        verify_error: str | None = None
        der = None
        peer = None
        protocol = None
        cipher = None

        try:
            der, peer, protocol, cipher = _handshake(
                target.host, port, config.timeout_seconds, verify=True
            )
            verified = True
        except ssl.SSLCertVerificationError as exc:
            verify_error = str(exc)
            try:
                der, peer, protocol, cipher = _handshake(
                    target.host, port, config.timeout_seconds, verify=False
                )
            except (ssl.SSLError, OSError, socket.timeout) as inner:
                return _connect_failure(target, port, inner, verify_error)
        except ssl.SSLError as exc:
            return _connect_failure(target, port, exc)
        except socket.timeout:
            return CheckResult(
                target=target.name,
                check=self.name,
                status=STATUS_FAIL,
                summary=f"TLS connection timed out for {target.host}:{port}",
                details={"host": target.host, "port": port},
            )
        except OSError as exc:
            return _connect_failure(target, port, exc)

        if not der and not peer:
            return CheckResult(
                target=target.name,
                check=self.name,
                status=STATUS_ERROR,
                summary=f"no peer certificate returned for {target.host}:{port}",
                details={"host": target.host, "port": port, "verified": verified},
            )

        details = parse_tls_facts(
            host=target.host,
            port=port,
            der=der,
            peer_cert=peer if isinstance(peer, dict) else None,
            verified=verified,
            warn_days=config.warn_days,
            protocol=protocol,
            cipher=cipher,
            error=verify_error,
        )
        details["not_after"] = details.get("not_after") or details.get("certificate", {}).get(
            "not_after"
        )

        if not details.get("not_after"):
            return CheckResult(
                target=target.name,
                check=self.name,
                status=STATUS_ERROR,
                summary=f"certificate for {target.host}:{port} has no expiry",
                details=details,
            )

        days_remaining = float(details.get("days_remaining") or 0)
        expires_on = str(details["not_after"])[:10]
        subject = details.get("subject") or "unknown subject"

        if not verified:
            return CheckResult(
                target=target.name,
                check=self.name,
                status=STATUS_FAIL,
                summary=(
                    f"TLS certificate verification failed for {target.host}:{port} "
                    f"({subject})"
                ),
                details=details,
            )
        if not details.get("hostname_matches"):
            return CheckResult(
                target=target.name,
                check=self.name,
                status=STATUS_FAIL,
                summary=f"certificate for {target.host}:{port} does not match the listed host",
                details=details,
            )
        if details.get("expired"):
            return CheckResult(
                target=target.name,
                check=self.name,
                status=STATUS_FAIL,
                summary=f"certificate for {target.host}:{port} expired on {expires_on}",
                details=details,
            )
        if details.get("expiring_soon"):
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
                f"{days_remaining:.1f} days; subject {subject}"
            ),
            details=details,
        )


def _handshake(
    host: str, port: int, timeout: float, *, verify: bool
) -> tuple[bytes | None, dict | None, str | None, tuple | None]:
    if verify:
        context = ssl.create_default_context()
    else:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls_sock:
            der = tls_sock.getpeercert(binary_form=True)
            peer = tls_sock.getpeercert()
            return der, peer, tls_sock.version(), tls_sock.cipher()


def _connect_failure(
    target: Target, port: int, exc: BaseException, verify_error: str | None = None
) -> CheckResult:
    details = {"host": target.host, "port": port, "error": str(exc)}
    if verify_error:
        details["verification_error"] = verify_error
    if isinstance(exc, ssl.SSLCertVerificationError):
        summary = f"TLS certificate verification failed for {target.host}:{port}"
    elif isinstance(exc, ssl.SSLError):
        summary = f"TLS handshake failed for {target.host}:{port}"
    else:
        summary = f"could not connect for TLS on {target.host}:{port}"
    return CheckResult(
        target=target.name,
        check="tls",
        status=STATUS_FAIL,
        summary=summary,
        details=details,
    )
