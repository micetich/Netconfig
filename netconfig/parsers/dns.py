"""DNS message parsing and record collection for a listed host."""

from __future__ import annotations

import ipaddress
import socket
import struct
from pathlib import Path
from typing import Any


class DnsParseError(ValueError):
    """Raised when a DNS message cannot be parsed."""


QTYPE_A = 1
QTYPE_NS = 2
QTYPE_CNAME = 5
QTYPE_SOA = 6
QTYPE_MX = 15
QTYPE_TXT = 16
QTYPE_AAAA = 28

QTYPE_NAMES = {
    QTYPE_A: "A",
    QTYPE_NS: "NS",
    QTYPE_CNAME: "CNAME",
    QTYPE_SOA: "SOA",
    QTYPE_MX: "MX",
    QTYPE_TXT: "TXT",
    QTYPE_AAAA: "AAAA",
}

CONSULTANT_QTYPES = (
    QTYPE_A,
    QTYPE_AAAA,
    QTYPE_CNAME,
    QTYPE_MX,
    QTYPE_NS,
    QTYPE_TXT,
)

RCODE_NAMES = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}


def records_from_getaddrinfo(host: str, infos: list) -> list[dict[str, Any]]:
    """Turn getaddrinfo results into A/AAAA records, preserving order."""
    records: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for info in infos:
        address = info[4][0]
        rtype = "AAAA" if ":" in address else "A"
        key = (rtype, address)
        if key in seen:
            continue
        seen.add(key)
        records.append({"name": host, "type": rtype, "ttl": None, "value": address})
    return records


def records_for_ip_literal(host: str) -> list[dict[str, Any]]:
    address = ipaddress.ip_address(host)
    rtype = "AAAA" if address.version == 6 else "A"
    return [{"name": host, "type": rtype, "ttl": None, "value": str(address)}]


def addresses_from_records(records: list[dict[str, Any]]) -> list[str]:
    addresses: list[str] = []
    for record in records:
        if record.get("type") in {"A", "AAAA"}:
            value = str(record.get("value"))
            if value not in addresses:
                addresses.append(value)
    return addresses


def group_records(records: list[dict[str, Any]]) -> dict[str, list[Any]]:
    grouped: dict[str, list[Any]] = {}
    for record in records:
        grouped.setdefault(record["type"], []).append(record["value"])
    return grouped


def system_nameservers(path: str | Path = "/etc/resolv.conf") -> list[str]:
    servers: list[str] = []
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError:
        return servers
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith(";"):
            continue
        parts = stripped.split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            servers.append(parts[1])
    return servers


def build_query(name: str, qtype: int, query_id: int = 0) -> bytes:
    header = struct.pack("!HHHHHH", query_id & 0xFFFF, 0x0100, 1, 0, 0, 0)
    return header + _encode_name(name) + struct.pack("!HH", qtype, 1)


def parse_dns_message(payload: bytes) -> dict[str, Any]:
    if len(payload) < 12:
        raise DnsParseError("DNS message is shorter than a header")
    query_id, flags, qdcount, ancount, nscount, arcount = struct.unpack(
        "!HHHHHH", payload[:12]
    )
    offset = 12
    questions: list[dict[str, Any]] = []
    for _ in range(qdcount):
        qname, offset = _decode_name(payload, offset)
        if offset + 4 > len(payload):
            raise DnsParseError("truncated DNS question")
        qtype, qclass = struct.unpack("!HH", payload[offset : offset + 4])
        offset += 4
        questions.append(
            {
                "name": qname,
                "type": QTYPE_NAMES.get(qtype, str(qtype)),
                "class": qclass,
            }
        )

    answers, offset = _decode_records(payload, offset, ancount)
    authority, offset = _decode_records(payload, offset, nscount)
    additional, _ = _decode_records(payload, offset, arcount)
    rcode = flags & 0x000F
    return {
        "id": query_id,
        "rcode": rcode,
        "rcode_name": RCODE_NAMES.get(rcode, str(rcode)),
        "truncated": bool(flags & 0x0200),
        "questions": questions,
        "answers": answers,
        "authority": authority,
        "additional": additional,
    }


def collect_dns_records(
    host: str, timeout_seconds: float, nameservers: list[str] | None = None
) -> dict[str, Any]:
    """Query consultant record types for one listed host.

    Falls back to getaddrinfo when the system resolver cannot be queried.
    """
    try:
        ipaddress.ip_address(host)
        records = records_for_ip_literal(host)
        return {
            "host": host,
            "source": "ip-literal",
            "rcode_name": "NOERROR",
            "records": records,
            "by_type": group_records(records),
            "addresses": addresses_from_records(records),
            "queries": [],
        }
    except ValueError:
        pass

    servers = nameservers if nameservers is not None else system_nameservers()
    queries: list[dict[str, Any]] = []
    records: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    last_error: str | None = None
    used_server: str | None = None
    rcodes: list[str] = []

    if servers:
        for qtype in CONSULTANT_QTYPES:
            qname = QTYPE_NAMES[qtype]
            answered = False
            for server in servers:
                try:
                    payload = _udp_query(host, qtype, server, timeout_seconds)
                    parsed = parse_dns_message(payload)
                except (OSError, DnsParseError) as exc:
                    last_error = str(exc)
                    continue
                used_server = server
                answered = True
                rcodes.append(parsed["rcode_name"])
                queries.append(
                    {
                        "type": qname,
                        "server": server,
                        "rcode": parsed["rcode_name"],
                        "answer_count": len(parsed["answers"]),
                    }
                )
                for record in parsed["answers"]:
                    key = (record["name"], record["type"], str(record["value"]))
                    if key in seen:
                        continue
                    seen.add(key)
                    records.append(record)
                break
            if not answered:
                queries.append(
                    {
                        "type": qname,
                        "server": None,
                        "rcode": "ERROR",
                        "error": last_error,
                    }
                )

    source = "dns-query" if records or rcodes else "getaddrinfo"
    if not addresses_from_records(records):
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            fallback = records_from_getaddrinfo(host, infos)
        except socket.gaierror as exc:
            if not records:
                raise
            last_error = str(exc)
            fallback = []
        for record in fallback:
            key = (record["name"], record["type"], str(record["value"]))
            if key not in seen:
                seen.add(key)
                records.append(record)
        if fallback and source != "dns-query":
            source = "getaddrinfo"

    rcode_name = "NOERROR"
    if rcodes and all(code == "NXDOMAIN" for code in rcodes) and not records:
        rcode_name = "NXDOMAIN"
    elif not records and last_error:
        rcode_name = "ERROR"

    return {
        "host": host,
        "source": source,
        "nameserver": used_server,
        "rcode_name": rcode_name,
        "records": records,
        "by_type": group_records(records),
        "addresses": addresses_from_records(records),
        "queries": queries,
        "error": last_error if not records else None,
    }


def _udp_query(name: str, qtype: int, server: str, timeout_seconds: float) -> bytes:
    query_id = 0x4E43
    packet = build_query(name, qtype, query_id=query_id)
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout_seconds)
        sock.sendto(packet, (server, 53))
        payload, _ = sock.recvfrom(4096)
    parsed_id = struct.unpack("!H", payload[:2])[0] if len(payload) >= 2 else None
    if parsed_id != query_id:
        raise DnsParseError("DNS response id did not match the query")
    if len(payload) >= 4 and payload[2] & 0x02:
        return _tcp_query(name, qtype, server, timeout_seconds, query_id)
    return payload


def _tcp_query(
    name: str, qtype: int, server: str, timeout_seconds: float, query_id: int
) -> bytes:
    packet = build_query(name, qtype, query_id=query_id)
    framed = struct.pack("!H", len(packet)) + packet
    with socket.create_connection((server, 53), timeout=timeout_seconds) as sock:
        sock.sendall(framed)
        header = _recv_exact(sock, 2)
        length = struct.unpack("!H", header)[0]
        return _recv_exact(sock, length)


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        piece = sock.recv(size - len(chunks))
        if not piece:
            raise DnsParseError("truncated DNS TCP response")
        chunks.extend(piece)
    return bytes(chunks)


def _encode_name(name: str) -> bytes:
    if name.endswith("."):
        name = name[:-1]
    if not name:
        return b"\x00"
    out = bytearray()
    for label in name.split("."):
        encoded = label.encode("idna")
        if not encoded or len(encoded) > 63:
            raise DnsParseError(f"invalid DNS label in {name!r}")
        out.append(len(encoded))
        out.extend(encoded)
    out.append(0)
    return bytes(out)


def _decode_name(payload: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    cursor = offset
    end = offset
    seen: set[int] = set()
    while True:
        if cursor >= len(payload):
            raise DnsParseError("truncated DNS name")
        length = payload[cursor]
        if length == 0:
            cursor += 1
            if not jumped:
                end = cursor
            break
        if length & 0xC0 == 0xC0:
            if cursor + 1 >= len(payload):
                raise DnsParseError("truncated DNS compression pointer")
            pointer = ((length & 0x3F) << 8) | payload[cursor + 1]
            if pointer in seen:
                raise DnsParseError("DNS compression pointer loop")
            seen.add(pointer)
            if not jumped:
                end = cursor + 2
                jumped = True
            cursor = pointer
            continue
        if length & 0xC0:
            raise DnsParseError("unsupported DNS label type")
        cursor += 1
        if cursor + length > len(payload):
            raise DnsParseError("truncated DNS label")
        labels.append(payload[cursor : cursor + length].decode("ascii", errors="replace"))
        cursor += length
        if not jumped:
            end = cursor
    return ".".join(labels), end


def _decode_records(
    payload: bytes, offset: int, count: int
) -> tuple[list[dict[str, Any]], int]:
    records: list[dict[str, Any]] = []
    for _ in range(count):
        name, offset = _decode_name(payload, offset)
        if offset + 10 > len(payload):
            raise DnsParseError("truncated DNS record header")
        rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", payload[offset : offset + 10])
        offset += 10
        if offset + rdlength > len(payload):
            raise DnsParseError("truncated DNS record data")
        rdata = payload[offset : offset + rdlength]
        offset += rdlength
        records.append(
            {
                "name": name,
                "type": QTYPE_NAMES.get(rtype, str(rtype)),
                "class": rclass,
                "ttl": ttl,
                "value": _decode_rdata(payload, rtype, rdata, offset - rdlength),
            }
        )
    return records, offset


def _decode_rdata(payload: bytes, rtype: int, rdata: bytes, rdata_offset: int) -> Any:
    if rtype == QTYPE_A:
        if len(rdata) != 4:
            raise DnsParseError("A record length is not 4")
        return socket.inet_ntoa(rdata)
    if rtype == QTYPE_AAAA:
        if len(rdata) != 16:
            raise DnsParseError("AAAA record length is not 16")
        return socket.inet_ntop(socket.AF_INET6, rdata)
    if rtype in {QTYPE_CNAME, QTYPE_NS}:
        name, _ = _decode_name(payload, rdata_offset)
        return name
    if rtype == QTYPE_MX:
        if len(rdata) < 3:
            raise DnsParseError("truncated MX record")
        preference = struct.unpack("!H", rdata[:2])[0]
        exchange, _ = _decode_name(payload, rdata_offset + 2)
        return {"preference": preference, "exchange": exchange}
    if rtype == QTYPE_TXT:
        strings: list[str] = []
        cursor = 0
        while cursor < len(rdata):
            length = rdata[cursor]
            cursor += 1
            if cursor + length > len(rdata):
                raise DnsParseError("truncated TXT record")
            strings.append(rdata[cursor : cursor + length].decode("utf-8", errors="replace"))
            cursor += length
        return strings
    return rdata.hex()
