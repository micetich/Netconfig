"""Minimal X.509 parser for subject, issuer, validity, and SANs.

Uses only the standard library so the CLI stays dependency-free. The parser
extracts the fields a consultant needs; it is not a general certificate toolkit.
"""

from __future__ import annotations

from datetime import datetime, timezone
from ipaddress import ip_address
from typing import Any


class CertificateParseError(ValueError):
    """Raised when a DER certificate cannot be parsed."""


_OID_NAMES = {
    "2.5.4.3": "CN",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "1.2.840.113549.1.9.1": "emailAddress",
}

_SAN_OID = "2.5.29.17"


def parse_certificate_der(der: bytes) -> dict[str, Any]:
    """Parse a DER-encoded X.509 certificate into consultant-facing fields."""
    if not der:
        raise CertificateParseError("empty certificate")

    tag, cert_value, end = _read_tlv(der, 0)
    if tag != 0x30 or end != len(der):
        raise CertificateParseError("certificate is not a DER SEQUENCE")

    children = _children(cert_value)
    if len(children) < 1 or children[0][0] != 0x30:
        raise CertificateParseError("missing tbsCertificate")

    tbs_children = _children(children[0][1])
    index = 0
    if tbs_children and tbs_children[0][0] == 0xA0:
        index = 1
    if len(tbs_children) < index + 5:
        raise CertificateParseError("truncated tbsCertificate")

    serial_tag, serial_bytes = tbs_children[index]
    if serial_tag != 0x02:
        raise CertificateParseError("missing serial number")
    issuer = _parse_name(tbs_children[index + 2][1], tbs_children[index + 2][0])
    validity = _parse_validity(tbs_children[index + 3])
    subject = _parse_name(tbs_children[index + 4][1], tbs_children[index + 4][0])

    sans: list[str] = []
    for tag, value in tbs_children[index + 5 :]:
        if tag == 0xA3:
            sans = _parse_sans(value)
            break

    return {
        "subject": subject["text"],
        "subject_fields": subject["fields"],
        "issuer": issuer["text"],
        "issuer_fields": issuer["fields"],
        "not_before": validity["not_before"],
        "not_after": validity["not_after"],
        "sans": sans,
        "serial_number": serial_bytes.hex(),
    }


def hostname_matches_certificate(host: str, parsed: dict[str, Any]) -> bool:
    """Return True when host matches a SAN or, if no SAN DNS/IP is present, the CN."""
    host = host.strip().rstrip(".").lower()
    names = parsed.get("sans") or []
    dns_or_ip = [item for item in names if item.startswith("DNS:") or item.startswith("IP:")]
    candidates = dns_or_ip or (
        [f"CN:{parsed['subject_fields']['CN']}"]
        if parsed.get("subject_fields", {}).get("CN")
        else []
    )
    try:
        host_ip = str(ip_address(host))
    except ValueError:
        host_ip = None

    for item in candidates:
        kind, _, value = item.partition(":")
        value = value.strip().rstrip(".").lower()
        if kind == "IP" and host_ip and value == host_ip:
            return True
        if kind in {"DNS", "CN"} and host_ip is None and _dns_name_matches(host, value):
            return True
    return False


def _dns_name_matches(host: str, pattern: str) -> bool:
    if pattern == host:
        return True
    if pattern.startswith("*."):
        suffix = pattern[1:]
        return host.endswith(suffix) and host.count(".") == pattern.count(".")
    return False


def _parse_name(value: bytes, tag: int) -> dict[str, Any]:
    if tag != 0x30:
        raise CertificateParseError("distinguished name is not a SEQUENCE")
    fields: dict[str, str] = {}
    parts: list[str] = []
    for rdn_tag, rdn_value in _children(value):
        if rdn_tag != 0x31:
            raise CertificateParseError("relative distinguished name is not a SET")
        for atv_tag, atv_value in _children(rdn_value):
            if atv_tag != 0x30:
                raise CertificateParseError("attribute is not a SEQUENCE")
            pair = _children(atv_value)
            if len(pair) != 2 or pair[0][0] != 0x06:
                raise CertificateParseError("malformed attribute type/value")
            oid = _decode_oid(pair[0][1])
            label = _OID_NAMES.get(oid, oid)
            text = _decode_directory_string(pair[1][0], pair[1][1])
            fields[label] = text
            parts.append(f"{label}={text}")
    return {"text": ", ".join(parts), "fields": fields}


def _parse_validity(item: tuple[int, bytes]) -> dict[str, str]:
    tag, value = item
    if tag != 0x30:
        raise CertificateParseError("validity is not a SEQUENCE")
    times = _children(value)
    if len(times) != 2:
        raise CertificateParseError("validity must contain two times")
    return {
        "not_before": _parse_time(times[0]).isoformat(),
        "not_after": _parse_time(times[1]).isoformat(),
    }


def _parse_time(item: tuple[int, bytes]) -> datetime:
    tag, value = item
    text = value.decode("ascii")
    if tag == 0x17:
        if len(text) < 11:
            raise CertificateParseError("truncated UTCTime")
        year = int(text[0:2])
        year += 2000 if year < 50 else 1900
        stamp = f"{year:04d}{text[2:]}"
    elif tag == 0x18:
        stamp = text
    else:
        raise CertificateParseError("unsupported time type")
    stamp = stamp.rstrip("Z")
    if len(stamp) == 12:
        stamp += "00"
    try:
        parsed = datetime.strptime(stamp[:14], "%Y%m%d%H%M%S")
    except ValueError as exc:
        raise CertificateParseError(f"invalid certificate time: {text}") from exc
    return parsed.replace(tzinfo=timezone.utc)


def _parse_sans(explicit_value: bytes) -> list[str]:
    inner = _children(explicit_value)
    if not inner or inner[0][0] != 0x30:
        raise CertificateParseError("extensions block is not a SEQUENCE")
    sans: list[str] = []
    for ext_tag, ext_value in _children(inner[0][1]):
        if ext_tag != 0x30:
            continue
        fields = _children(ext_value)
        if not fields or fields[0][0] != 0x06:
            continue
        if _decode_oid(fields[0][1]) != _SAN_OID:
            continue
        octet = fields[-1]
        if octet[0] != 0x04:
            raise CertificateParseError("SAN extension is missing its value")
        sans.extend(_parse_general_names(octet[1]))
    return sans


def _parse_general_names(octet_value: bytes) -> list[str]:
    tag, value, end = _read_tlv(octet_value, 0)
    if tag != 0x30 or end != len(octet_value):
        raise CertificateParseError("SAN value is not a SEQUENCE")
    names: list[str] = []
    offset = 0
    while offset < len(value):
        name_tag, name_value, offset = _read_tlv(value, offset)
        kind = name_tag & 0x1F
        if kind == 2:
            names.append(f"DNS:{name_value.decode('ascii')}")
        elif kind == 7:
            names.append(f"IP:{ip_address(name_value)}")
        elif kind == 1:
            names.append(f"email:{name_value.decode('ascii')}")
        elif kind == 6:
            names.append(f"URI:{name_value.decode('ascii')}")
    return names


def _decode_directory_string(tag: int, value: bytes) -> str:
    if tag == 0x1E:
        return value.decode("utf-16-be")
    if tag in {0x0C, 0x13, 0x14, 0x16, 0x1A}:
        return value.decode("utf-8", errors="replace")
    return value.decode("utf-8", errors="replace")


def _decode_oid(data: bytes) -> str:
    if not data:
        raise CertificateParseError("empty OID")
    first = data[0]
    parts = [str(first // 40), str(first % 40)]
    acc = 0
    for byte in data[1:]:
        acc = (acc << 7) | (byte & 0x7F)
        if byte & 0x80:
            continue
        parts.append(str(acc))
        acc = 0
    if data[-1] & 0x80:
        raise CertificateParseError("truncated OID")
    return ".".join(parts)


def _children(data: bytes) -> list[tuple[int, bytes]]:
    items: list[tuple[int, bytes]] = []
    offset = 0
    while offset < len(data):
        tag, value, offset = _read_tlv(data, offset)
        items.append((tag, value))
    return items


def _read_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    if offset >= len(data):
        raise CertificateParseError("truncated DER value")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise CertificateParseError("truncated DER length")
    first = data[offset]
    offset += 1
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4 or offset + count > len(data):
            raise CertificateParseError("unsupported DER length")
        length = int.from_bytes(data[offset : offset + count], "big")
        offset += count
    end = offset + length
    if end > len(data):
        raise CertificateParseError("truncated DER contents")
    return tag, data[offset:end], end
