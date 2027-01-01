from __future__ import annotations

import json
import ssl
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from netconfig.checks.http import HttpCheck
from netconfig.checks.tls import TlsCheck
from netconfig.endpoints import build_endpoint_record, implied_services
from netconfig.models import CheckResult, Endpoint, RunConfig
from netconfig.report import format_human
from netconfig.runner import run_checks

FIXTURES = Path(__file__).resolve().parent / "fixtures"


class EndpointRecordTests(unittest.TestCase):
    def test_implied_services_follow_listed_checks_and_ports(self) -> None:
        endpoint = Endpoint(
            name="web",
            host="example.com",
            url="https://example.com/",
            ports=(80, 443),
            tls_port=443,
            checks=("dns", "tcp", "http", "tls"),
        )
        services = implied_services(endpoint, ())
        names = {(item["check"], item.get("port"), item["name"]) for item in services}
        self.assertIn(("dns", None, "dns"), names)
        self.assertIn(("tcp", 80, "http"), names)
        self.assertIn(("tcp", 443, "https"), names)
        self.assertIn(("http", 443, "https"), names)
        self.assertIn(("tls", 443, "tls"), names)

    def test_record_collects_found_failed_and_facts(self) -> None:
        endpoint = Endpoint(name="web", host="example.com", url="https://example.com/")
        results = [
            CheckResult(
                target="web",
                check="dns",
                status="pass",
                summary="resolved example.com",
                details={"addresses": ["192.0.2.10"], "by_type": {"A": ["192.0.2.10"]}},
            ),
            CheckResult(
                target="web",
                check="http",
                status="fail",
                summary="HTTP 503 from https://example.com/",
                details={"status_code": 503, "final_url": "https://example.com/"},
            ),
        ]
        record = build_endpoint_record(endpoint, results, ("dns", "http"))
        payload = record.to_dict()
        self.assertEqual(payload["name"], "web")
        self.assertEqual(payload["status"], "fail")
        self.assertEqual(payload["found"], ["dns: resolved example.com"])
        self.assertEqual(payload["failed"], ["http: HTTP 503 from https://example.com/"])
        self.assertEqual(payload["facts"]["http"]["status_code"], 503)
        json.dumps(payload)


class LocalEndpointRunTests(unittest.TestCase):
    def test_http_redirect_chain_against_local_server(self) -> None:
        class Handler(BaseHTTPRequestHandler):
            server_version = "netconfig-fixture"
            sys_version = ""

            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/":
                    self.send_response(302)
                    self.send_header("Location", "/final")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Set-Cookie", "sid=do-not-store; HttpOnly")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, format: str, *args: object) -> None:  # noqa: A003
                return

        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        port = server.server_address[1]
        try:
            endpoint = Endpoint(
                name="redirector",
                host="127.0.0.1",
                url=f"http://127.0.0.1:{port}/",
            )
            config = RunConfig(
                timeout_seconds=2.0,
                checks=("http",),
                endpoints=(endpoint,),
                source_path="inline",
            )
            result = HttpCheck().timed_run(endpoint, config)
            self.assertEqual(result.status, "pass")
            self.assertEqual(result.details["status_code"], 200)
            self.assertTrue(result.details["final_url"].endswith("/final"))
            self.assertEqual(result.details["redirect_count"], 1)
            self.assertEqual(result.details["redirect_chain"][0]["status"], 302)
            self.assertEqual(result.details["headers"]["server"], "netconfig-fixture")
            self.assertEqual(result.details["cookies"][0]["name"], "sid")
            self.assertTrue(result.details["cookies"][0]["httponly"])
            self.assertNotIn("do-not-store", json.dumps(result.details))

            report = run_checks(config)
            human = format_human(report)
            self.assertIn("Endpoint: redirector", human)
            self.assertIn("redirects:", human)
            self.assertIn("content-type: text/plain", human)
        finally:
            server.shutdown()
            server.server_close()

    def test_tls_fixture_server_parses_certificate_without_public_internet(self) -> None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(FIXTURES / "localhost.crt", FIXTURES / "localhost.key")

        import socket

        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        sock.listen(5)
        port = sock.getsockname()[1]
        stop = threading.Event()

        def serve() -> None:
            sock.settimeout(0.2)
            while not stop.is_set():
                try:
                    client, _ = sock.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                try:
                    with context.wrap_socket(client, server_side=True) as tls_client:
                        tls_client.recv(1)
                except OSError:
                    pass

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            endpoint = Endpoint(name="local-tls", host="127.0.0.1", tls_port=port)
            config = RunConfig(
                timeout_seconds=2.0,
                checks=("tls",),
                endpoints=(endpoint,),
                warn_days=14,
                source_path="inline",
            )
            result = TlsCheck().timed_run(endpoint, config)
            # The fixture certificate is self-signed, so verification fails,
            # but the parser still records subject, issuer, SANs, and expiry.
            self.assertEqual(result.status, "fail")
            self.assertIn("DNS:localhost", result.details["sans"])
            self.assertIn("IP:127.0.0.1", result.details["sans"])
            self.assertIn("localhost", result.details["subject"])
            self.assertTrue(result.details["not_after"])
            self.assertFalse(result.details["verified"])
            self.assertTrue(result.details["hostname_matches"])
        finally:
            stop.set()
            sock.close()
            thread.join(timeout=2)

    def test_per_endpoint_checks_are_honored(self) -> None:
        endpoint = Endpoint(name="dns-only", host="localhost", checks=("dns",))
        other = Endpoint(
            name="skipped-http",
            host="localhost",
            checks=("tcp",),
        )
        config = RunConfig(
            timeout_seconds=2.0,
            checks=("dns", "tcp", "http", "tls"),
            endpoints=(endpoint, other),
            source_path="inline",
        )
        report = run_checks(config)
        names = [(item.target, item.check) for item in report.results]
        self.assertEqual(names, [("dns-only", "dns"), ("skipped-http", "tcp")])
        self.assertEqual(report.endpoints[0].checks, ("dns",))
        self.assertEqual(report.endpoints[1].status, "skip")


if __name__ == "__main__":
    unittest.main()
