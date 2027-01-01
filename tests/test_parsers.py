from __future__ import annotations

import socket
import ssl
import struct
import unittest
from pathlib import Path

from netconfig.parsers.dns import (
    QTYPE_A,
    QTYPE_CNAME,
    QTYPE_MX,
    QTYPE_TXT,
    build_query,
    parse_dns_message,
    records_for_ip_literal,
)
from netconfig.parsers.http import parse_http_facts, parse_set_cookie_headers, select_headers
from netconfig.parsers.tcp import classify_tcp_error, parse_tcp_attempts, service_name
from netconfig.parsers.tls import parse_tls_facts
from netconfig.parsers.x509 import hostname_matches_certificate, parse_certificate_der

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def _encode_name(name: str) -> bytes:
    out = bytearray()
    for label in name.split("."):
        encoded = label.encode("ascii")
        out.append(len(encoded))
        out.extend(encoded)
    out.append(0)
    return bytes(out)


def _dns_response(answers: list[tuple[int, bytes]], qname: str = "www.example.test") -> bytes:
    question = _encode_name(qname) + struct.pack("!HH", QTYPE_A, 1)
    header = struct.pack("!HHHHHH", 0x4E43, 0x8180, 1, len(answers), 0, 0)
    body = bytearray()
    for rtype, rdata in answers:
        body.extend(b"\xc0\x0c")
        body.extend(struct.pack("!HHIH", rtype, 1, 60, len(rdata)))
        body.extend(rdata)
    return header + question + bytes(body)


class DnsParserTests(unittest.TestCase):
    def test_parses_cname_and_a_answers(self) -> None:
        cname = _encode_name("example.test")
        payload = _dns_response(
            [
                (QTYPE_CNAME, cname),
                (QTYPE_A, bytes([192, 0, 2, 10])),
            ]
        )
        parsed = parse_dns_message(payload)
        self.assertEqual(parsed["rcode_name"], "NOERROR")
        types = [record["type"] for record in parsed["answers"]]
        self.assertEqual(types, ["CNAME", "A"])
        self.assertEqual(parsed["answers"][0]["value"], "example.test")
        self.assertEqual(parsed["answers"][1]["value"], "192.0.2.10")
        self.assertEqual(parsed["answers"][1]["ttl"], 60)

    def test_parses_mx_and_txt(self) -> None:
        mx = struct.pack("!H", 10) + _encode_name("mail.example.test")
        txt = bytes([5]) + b"v=spf"
        payload = _dns_response([(QTYPE_MX, mx), (QTYPE_TXT, txt)])
        parsed = parse_dns_message(payload)
        self.assertEqual(parsed["answers"][0]["value"], {"preference": 10, "exchange": "mail.example.test"})
        self.assertEqual(parsed["answers"][1]["value"], ["v=spf"])

    def test_query_encodes_listed_host_only(self) -> None:
        packet = build_query("example.com", QTYPE_A, query_id=7)
        self.assertEqual(packet[0:2], b"\x00\x07")
        self.assertIn(b"\x07example\x03com\x00", packet)

    def test_ip_literal_becomes_an_address_record(self) -> None:
        records = records_for_ip_literal("192.0.2.8")
        self.assertEqual(records[0]["type"], "A")
        self.assertEqual(records[0]["value"], "192.0.2.8")


class TcpParserTests(unittest.TestCase):
    def test_classifies_refused_and_timeout(self) -> None:
        refused = ConnectionRefusedError(111, "Connection refused")
        self.assertEqual(classify_tcp_error(refused), "refused")
        self.assertEqual(classify_tcp_error(TimeoutError("timed out")), "timeout")
        self.assertEqual(classify_tcp_error(socket.timeout("timed out")), "timeout")

    def test_parse_attempts_keeps_timing_and_legacy_keys(self) -> None:
        facts = parse_tcp_attempts(
            "127.0.0.1",
            [
                {"port": 443, "outcome": "open", "connect_ms": 4.2},
                {"port": 81, "outcome": "refused", "connect_ms": 1.1, "error": "refused"},
            ],
        )
        self.assertEqual(facts["open"], [443])
        self.assertEqual(facts["closed"]["81"], "refused")
        self.assertEqual(facts["attempts"][0]["service"], "https")
        self.assertEqual(facts["attempts"][0]["connect_ms"], 4.2)
        self.assertEqual(service_name(22), "ssh")


class HttpParserTests(unittest.TestCase):
    def test_selects_consultant_headers(self) -> None:
        selected = select_headers(
            {
                "Content-Type": "text/html",
                "Server": "fixture",
                "X-Ignored": "nope",
                "Strict-Transport-Security": "max-age=31536000",
            }
        )
        self.assertEqual(selected["content-type"], "text/html")
        self.assertEqual(selected["server"], "fixture")
        self.assertIn("strict-transport-security", selected)
        self.assertNotIn("x-ignored", selected)

    def test_cookie_flags_without_values(self) -> None:
        cookies = parse_set_cookie_headers(
            ["session=secret-value; Secure; HttpOnly; SameSite=Lax"]
        )
        self.assertEqual(cookies[0]["name"], "session")
        self.assertTrue(cookies[0]["secure"])
        self.assertTrue(cookies[0]["httponly"])
        self.assertEqual(cookies[0]["samesite"], "Lax")
        self.assertNotIn("secret-value", str(cookies))

    def test_http_facts_include_redirect_chain(self) -> None:
        facts = parse_http_facts(
            requested_url="https://example.com/",
            status_code=200,
            final_url="https://www.example.com/",
            redirect_chain=[
                {
                    "url": "https://example.com/",
                    "status": 301,
                    "location": "https://www.example.com/",
                }
            ],
            headers={"Content-Type": "text/html", "Server": "fixture"},
            listed_host="example.com",
        )
        self.assertEqual(facts["status_code"], 200)
        self.assertEqual(facts["final_url"], "https://www.example.com/")
        self.assertEqual(facts["redirect_count"], 1)
        self.assertTrue(facts["left_listed_host"])
        self.assertEqual(facts["headers"]["content-type"], "text/html")


class TlsParserTests(unittest.TestCase):
    def test_parses_fixture_certificate(self) -> None:
        pem = (FIXTURES / "localhost.crt").read_text(encoding="utf-8")
        der = ssl.PEM_cert_to_DER_cert(pem)
        parsed = parse_certificate_der(der)
        self.assertEqual(parsed["subject_fields"]["CN"], "localhost")
        self.assertIn("Netconfig Test Fixture", parsed["issuer"])
        self.assertEqual(
            parsed["sans"],
            ["DNS:localhost", "DNS:netconfig.test", "IP:127.0.0.1"],
        )
        self.assertTrue(parsed["not_after"].startswith("2036-12-29"))
        self.assertTrue(hostname_matches_certificate("localhost", parsed))
        self.assertTrue(hostname_matches_certificate("127.0.0.1", parsed))
        self.assertFalse(hostname_matches_certificate("example.com", parsed))

    def test_tls_facts_include_expiry_and_sans(self) -> None:
        pem = (FIXTURES / "localhost.crt").read_text(encoding="utf-8")
        der = ssl.PEM_cert_to_DER_cert(pem)
        facts = parse_tls_facts(
            host="localhost",
            port=443,
            der=der,
            peer_cert=None,
            verified=False,
            warn_days=14,
            protocol="TLSv1.3",
            cipher=("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256),
        )
        self.assertEqual(facts["sans"][0], "DNS:localhost")
        self.assertFalse(facts["verified"])
        self.assertTrue(facts["hostname_matches"])
        self.assertGreater(facts["days_remaining"], 14)
        self.assertEqual(facts["cipher"], "TLS_AES_256_GCM_SHA384")


if __name__ == "__main__":
    unittest.main()
