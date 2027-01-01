from __future__ import annotations

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from netconfig.checks.dns import DnsCheck
from netconfig.checks.http import HttpCheck
from netconfig.checks.tcp import TcpCheck
from netconfig.models import CheckResult, Endpoint, RunConfig
from netconfig.report import format_human
from netconfig.runner import run_checks


REQUIRED_KEYS = {"target", "check", "status", "summary", "details", "duration_ms"}


def _config_for(endpoint: Endpoint, checks: tuple[str, ...]) -> RunConfig:
    return RunConfig(
        timeout_seconds=2.0,
        checks=checks,
        endpoints=(endpoint,),
        warn_days=14,
        source_path="inline",
    )


class CheckResultShapeTests(unittest.TestCase):
    def test_dns_result_shape_for_localhost(self) -> None:
        endpoint = Endpoint(name="local", host="localhost")
        result = DnsCheck().timed_run(endpoint, _config_for(endpoint, ("dns",)))
        payload = result.to_dict()
        self.assertEqual(set(payload), REQUIRED_KEYS)
        self.assertEqual(payload["target"], "local")
        self.assertEqual(payload["check"], "dns")
        self.assertEqual(payload["status"], "pass")
        self.assertIsInstance(payload["summary"], str)
        self.assertIsInstance(payload["details"], dict)
        self.assertIn("addresses", payload["details"])
        self.assertIn("records", payload["details"])
        self.assertGreaterEqual(payload["duration_ms"], 0)
        json.dumps(payload)

    def test_tcp_and_http_against_local_server(self) -> None:
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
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
                name="local-http",
                host="127.0.0.1",
                url=f"http://127.0.0.1:{port}/",
                ports=(port,),
            )
            config = _config_for(endpoint, ("tcp", "http"))
            tcp_result = TcpCheck().timed_run(endpoint, config)
            http_result = HttpCheck().timed_run(endpoint, config)
            for result in (tcp_result, http_result):
                self.assertEqual(set(result.to_dict()), REQUIRED_KEYS)
                self.assertEqual(result.status, "pass")
            self.assertEqual(tcp_result.details["attempts"][0]["outcome"], "open")
            self.assertIsNotNone(tcp_result.details["attempts"][0]["connect_ms"])
            self.assertEqual(http_result.details["status_code"], 200)
            self.assertEqual(http_result.details["headers"].get("content-type"), "text/plain")

            report = run_checks(config)
            human = format_human(report)
            self.assertIn("local-http", human)
            self.assertEqual(report.summary["pass"], 2)
            self.assertEqual(len(report.to_dict()["results"]), 2)
            self.assertEqual(len(report.to_dict()["endpoints"]), 1)
            self.assertIn("facts", report.to_dict()["endpoints"][0])
        finally:
            server.shutdown()
            server.server_close()

    def test_result_serializes(self) -> None:
        result = CheckResult(
            target="example",
            check="dns",
            status="pass",
            summary="resolved",
            details={"addresses": ["127.0.0.1"]},
            duration_ms=1.5,
        )
        payload = result.to_dict()
        self.assertEqual(set(payload), REQUIRED_KEYS)


if __name__ == "__main__":
    unittest.main()
