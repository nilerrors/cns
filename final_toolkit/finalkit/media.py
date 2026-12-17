"""Digest authentication and offline RTSP/RTP/H.264 helpers."""

from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass


def digest_response(
    username: str,
    realm: str,
    password: str,
    method: str,
    uri: str,
    nonce: str,
    algorithm: str = "MD5",
    qop: str | None = None,
    nonce_count: str = "00000001",
    client_nonce: str = "",
) -> str:
    """Calculate RFC 2617 Digest authentication for HTTP or RTSP."""
    if algorithm.upper() != "MD5":
        raise ValueError("the course helper implements MD5 only")
    md5 = lambda value: hashlib.md5(value.encode("utf-8")).hexdigest()
    ha1 = md5(f"{username}:{realm}:{password}")
    ha2 = md5(f"{method}:{uri}")
    if qop is None:
        return md5(f"{ha1}:{nonce}:{ha2}")
    if qop != "auth" or not client_nonce:
        raise ValueError("qop=auth requires a client nonce")
    return md5(f"{ha1}:{nonce}:{nonce_count}:{client_nonce}:{qop}:{ha2}")


def crack_digest_response(
    candidates: list[bytes | str],
    username: str,
    realm: str,
    method: str,
    uri: str,
    nonce: str,
    expected_response: str,
    limit: int = 1,
) -> list[str]:
    """Try explicit password candidates against a Digest challenge offline."""
    hits = []
    for candidate in candidates:
        password = candidate.decode("utf-8") if isinstance(candidate, bytes) else candidate
        password = password.rstrip("\r\n")
        if digest_response(username, realm, password, method, uri, nonce).lower() == expected_response.lower():
            hits.append(password)
            if len(hits) >= limit:
                break
    return hits


@dataclass(frozen=True)
class InterleavedPacket:
    """One `$`-framed RTSP interleaved packet."""

    channel: int
    payload: bytes


def parse_interleaved(data: bytes, strict: bool = False) -> list[InterleavedPacket]:
    """Parse RTSP interleaved frames, with explicit trailing-data validation."""
    packets = []
    offset = 0
    while offset + 4 <= len(data):
        if data[offset] != 0x24:
            if strict:
                raise ValueError(f"expected interleaved marker at offset {offset}")
            next_marker = data.find(b"$", offset + 1)
            if next_marker < 0:
                break
            offset = next_marker
            continue
        channel = data[offset + 1]
        length = int.from_bytes(data[offset + 2 : offset + 4], "big")
        if offset + 4 + length > len(data):
            if strict:
                raise ValueError("truncated interleaved frame")
            break
        packets.append(InterleavedPacket(channel, data[offset + 4 : offset + 4 + length]))
        offset += 4 + length
    if strict and offset != len(data):
        raise ValueError("trailing bytes after interleaved frames")
    return packets


def rtp_payload(packet: bytes) -> bytes:
    """Strip RTP CSRCs, extensions, and padding from one RTP packet."""
    if len(packet) < 12 or packet[0] >> 6 != 2:
        raise ValueError("not an RTP version 2 packet")
    csrc_count = packet[0] & 0x0F
    offset = 12 + 4 * csrc_count
    if offset > len(packet):
        raise ValueError("truncated RTP CSRC list")
    if packet[0] & 0x10:
        if offset + 4 > len(packet):
            raise ValueError("truncated RTP extension")
        extension_length = 4 * int.from_bytes(packet[offset + 2 : offset + 4], "big")
        offset += 4 + extension_length
        if offset > len(packet):
            raise ValueError("truncated RTP extension data")
    end = len(packet)
    if packet[0] & 0x20:
        padding = packet[-1]
        if padding == 0 or padding > end - offset:
            raise ValueError("invalid RTP padding")
        end -= padding
    return packet[offset:end]


def depacketize_h264(rtp_packets: list[bytes]) -> list[bytes]:
    """Recover H.264 NAL units from single, STAP-A, and FU-A RTP payloads."""
    units = []
    fragmented = None
    for packet in rtp_packets:
        payload = rtp_payload(packet)
        if not payload:
            continue
        nal_header = payload[0]
        nal_type = nal_header & 0x1F
        if 1 <= nal_type <= 23:
            units.append(payload)
        elif nal_type == 24:
            offset = 1
            while offset + 2 <= len(payload):
                length = int.from_bytes(payload[offset : offset + 2], "big")
                offset += 2
                if offset + length > len(payload):
                    raise ValueError("truncated STAP-A NAL unit")
                units.append(payload[offset : offset + length])
                offset += length
            if offset != len(payload):
                raise ValueError("trailing STAP-A byte")
        elif nal_type == 28:
            if len(payload) < 2:
                raise ValueError("short FU-A packet")
            fu_header = payload[1]
            start, end = bool(fu_header & 0x80), bool(fu_header & 0x40)
            if start:
                reconstructed = (nal_header & 0xE0) | (fu_header & 0x1F)
                fragmented = bytearray([reconstructed]) + bytearray(payload[2:])
            elif fragmented is not None:
                fragmented.extend(payload[2:])
            if end and fragmented is not None:
                units.append(bytes(fragmented))
                fragmented = None
    return units


def annex_b_stream(nal_units: list[bytes]) -> bytes:
    """Serialize NAL units with Annex-B start codes."""
    return b"".join(b"\x00\x00\x00\x01" + unit for unit in nal_units)


def extract_sprop_parameter_sets(rtsp_response: bytes | str) -> tuple[bytes, bytes]:
    """Decode base64 SPS and PPS values from an RTSP SDP response."""
    text = rtsp_response.decode("latin-1") if isinstance(rtsp_response, bytes) else rtsp_response
    match = re.search(r"sprop-parameter-sets=([A-Za-z0-9+/=]+),([A-Za-z0-9+/=]+)", text)
    if not match:
        raise ValueError("sprop-parameter-sets not found")
    return base64.b64decode(match.group(1)), base64.b64decode(match.group(2))
