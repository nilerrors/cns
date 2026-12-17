"""Small offline pcap, IP, and TCP reassembly helpers."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

LINKTYPE_NULL = 0
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW_IP = 101
LINKTYPE_LINUX_SLL = 113
LINKTYPE_IEEE802_11 = 105
LINKTYPE_RADIOTAP = 127


@dataclass(frozen=True)
class CapturedFrame:
    """One link-layer frame and its capture timestamp in seconds."""

    timestamp: float
    data: bytes


@dataclass
class Capture:
    """A fully loaded capture. Course captures are small enough to load once."""

    linktype: int
    frames: list[CapturedFrame]

    @classmethod
    def load(cls, path: str | Path) -> "Capture":
        """Read classic pcap directly, or pcapng through Scapy if installed."""
        path = Path(path)
        try:
            return _read_pcap(path)
        except ValueError as pcap_error:
            try:
                from scapy.utils import PcapReader
            except ImportError:
                raise pcap_error
            try:
                with PcapReader(str(path)) as reader:
                    frames = [CapturedFrame(float(packet.time), bytes(packet)) for packet in reader]
                    if hasattr(reader, "linktype"):
                        linktype = int(reader.linktype)
                    elif getattr(reader, "interfaces", None):
                        linktype = int(reader.interfaces[0][0])
                    else:
                        raise ValueError("capture does not declare a link type")
                    return cls(linktype, frames)
            except Exception as error:
                raise ValueError(f"cannot parse capture {path}: {error}") from pcap_error

    def tcp_streams(self, strict: bool = False) -> dict[tuple[str, int, str, int], bytes]:
        """Return directional TCP streams keyed by source, port, destination, port."""
        grouped: dict[tuple[str, int, str, int], list[TCPSegment]] = {}
        for frame in self.frames:
            segment = parse_tcp_frame(frame.data, self.linktype)
            if segment is not None and segment.payload:
                grouped.setdefault(segment.key, []).append(segment)
        return {
            key: reassemble_tcp(segments, strict=strict).data
            for key, segments in grouped.items()
        }


def _read_pcap(path: Path) -> Capture:
    data = path.read_bytes()
    if len(data) < 24:
        raise ValueError("not a pcap: truncated global header")
    magic = data[:4]
    formats = {
        b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
        b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
        b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
        b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
    }
    if magic not in formats:
        raise ValueError("not a classic pcap")
    endian, resolution = formats[magic]
    _magic, _major, _minor, _zone, _sigfigs, snaplen, linktype = struct.unpack(
        endian + "IHHIIII", data[:24]
    )
    frames = []
    offset = 24
    while offset < len(data):
        if offset + 16 > len(data):
            raise ValueError("truncated pcap packet header")
        seconds, fraction, captured, original = struct.unpack(
            endian + "IIII", data[offset : offset + 16]
        )
        offset += 16
        if captured > snaplen or captured > original or offset + captured > len(data):
            raise ValueError("invalid or truncated pcap packet")
        frames.append(CapturedFrame(seconds + fraction / resolution, data[offset : offset + captured]))
        offset += captured
    return Capture(linktype, frames)


@dataclass(frozen=True)
class TCPSegment:
    """The fields needed to reassemble one TCP segment."""

    source: str
    source_port: int
    destination: str
    destination_port: int
    sequence: int
    payload: bytes

    @property
    def key(self) -> tuple[str, int, str, int]:
        return self.source, self.source_port, self.destination, self.destination_port


def _ipv4_tcp(data: bytes, timestamp: int = 0) -> TCPSegment | None:
    if len(data) < 20 or data[0] >> 4 != 4:
        return None
    header_length = (data[0] & 0x0F) * 4
    if header_length < 20 or len(data) < header_length:
        return None
    total_length = int.from_bytes(data[2:4], "big")
    if total_length < header_length or total_length > len(data):
        return None
    fragment = int.from_bytes(data[6:8], "big")
    if fragment & 0x3FFF or data[9] != 6:
        return None
    tcp = data[header_length:total_length]
    if len(tcp) < 20:
        return None
    tcp_header_length = (tcp[12] >> 4) * 4
    if tcp_header_length < 20 or tcp_header_length > len(tcp):
        return None
    source = ".".join(str(byte) for byte in data[12:16])
    destination = ".".join(str(byte) for byte in data[16:20])
    return TCPSegment(
        source,
        int.from_bytes(tcp[0:2], "big"),
        destination,
        int.from_bytes(tcp[2:4], "big"),
        int.from_bytes(tcp[4:8], "big"),
        tcp[tcp_header_length:],
    )


def _ipv6_tcp(data: bytes) -> TCPSegment | None:
    if len(data) < 40 or data[0] >> 4 != 6 or data[6] != 6:
        return None
    payload_length = int.from_bytes(data[4:6], "big")
    if 40 + payload_length > len(data):
        return None
    tcp = data[40 : 40 + payload_length]
    if len(tcp) < 20:
        return None
    tcp_header_length = (tcp[12] >> 4) * 4
    if tcp_header_length < 20 or tcp_header_length > len(tcp):
        return None
    import ipaddress

    return TCPSegment(
        str(ipaddress.IPv6Address(data[8:24])),
        int.from_bytes(tcp[0:2], "big"),
        str(ipaddress.IPv6Address(data[24:40])),
        int.from_bytes(tcp[2:4], "big"),
        int.from_bytes(tcp[4:8], "big"),
        tcp[tcp_header_length:],
    )


def parse_tcp_frame(frame: bytes, linktype: int = LINKTYPE_ETHERNET) -> TCPSegment | None:
    """Extract an unfragmented TCP segment from common link-layer formats."""
    if linktype == LINKTYPE_ETHERNET:
        if len(frame) < 14:
            return None
        protocol = int.from_bytes(frame[12:14], "big")
        offset = 14
        while protocol in (0x8100, 0x88A8, 0x9100):
            if offset + 4 > len(frame):
                return None
            protocol = int.from_bytes(frame[offset + 2 : offset + 4], "big")
            offset += 4
        payload = frame[offset:]
        if protocol == 0x0800:
            return _ipv4_tcp(payload)
        if protocol == 0x86DD:
            return _ipv6_tcp(payload)
        return None
    if linktype == LINKTYPE_RAW_IP:
        return _ipv4_tcp(frame) if frame and frame[0] >> 4 == 4 else _ipv6_tcp(frame)
    if linktype == LINKTYPE_LINUX_SLL:
        if len(frame) < 16:
            return None
        protocol = int.from_bytes(frame[14:16], "big")
        return _ipv4_tcp(frame[16:]) if protocol == 0x0800 else _ipv6_tcp(frame[16:])
    if linktype == LINKTYPE_NULL:
        return _ipv4_tcp(frame[4:]) if len(frame) >= 4 else None
    return None


@dataclass
class ReassembledTCP:
    """A byte stream plus any gaps or conflicting retransmissions encountered."""

    data: bytes
    first_sequence: int | None = None
    gaps: list[tuple[int, int]] = field(default_factory=list)
    conflicts: list[int] = field(default_factory=list)


def reassemble_tcp(
    segments: list[TCPSegment],
    strict: bool = False,
    max_gap: int = 65536,
    max_size: int = 64 * 1024 * 1024,
) -> ReassembledTCP:
    """Reassemble one direction, trimming retransmissions and detecting gaps.

    With ``strict=False``, small gaps are zero filled and reported. Hard gap and
    output limits reject unrelated connections or corrupt sequence numbers
    instead of allocating attacker-controlled amounts of memory.
    """
    payloads = sorted((segment for segment in segments if segment.payload), key=lambda item: item.sequence)
    if not payloads:
        return ReassembledTCP(b"")
    base = payloads[0].sequence
    output = bytearray()
    end = base
    gaps: list[tuple[int, int]] = []
    conflicts: list[int] = []
    for segment in payloads:
        sequence = segment.sequence
        payload = segment.payload
        if sequence < end:
            overlap = end - sequence
            for index in range(min(overlap, len(payload))):
                if output[sequence - base + index] != payload[index]:
                    conflicts.append(sequence + index)
                    if strict:
                        raise ValueError(f"conflicting TCP retransmission at {sequence + index}")
            if overlap >= len(payload):
                continue
            payload = payload[overlap:]
            sequence += overlap
        if sequence > end:
            if strict:
                raise ValueError(f"TCP gap {end}..{sequence}")
            gap = sequence - end
            if gap > max_gap or len(output) + gap + len(payload) > max_size:
                raise ValueError(f"TCP gap or stream exceeds safety limit at {end}..{sequence}")
            gaps.append((end, sequence))
            output.extend(b"\x00" * gap)
            end = sequence
        if len(output) + len(payload) > max_size:
            raise ValueError("TCP stream exceeds safety limit")
        output.extend(payload)
        end += len(payload)
    return ReassembledTCP(bytes(output), base, gaps, conflicts)


def iter_tls_records(data: bytes, strict: bool = False) -> Iterator[tuple[int, bytes, bytes]]:
    """Yield ``(content_type, version, payload)`` for complete TLS records."""
    offset = 0
    while offset + 5 <= len(data):
        content_type = data[offset]
        version = data[offset + 1 : offset + 3]
        length = int.from_bytes(data[offset + 3 : offset + 5], "big")
        if offset + 5 + length > len(data):
            if strict:
                raise ValueError("truncated TLS record")
            return
        yield content_type, version, data[offset + 5 : offset + 5 + length]
        offset += 5 + length
    if strict and offset != len(data):
        raise ValueError("trailing bytes after TLS records")


def iter_handshake_messages(data: bytes, strict: bool = False) -> Iterator[tuple[int, bytes]]:
    """Yield ``(handshake_type, body)`` from concatenated handshake payloads."""
    offset = 0
    while offset + 4 <= len(data):
        message_type = data[offset]
        length = int.from_bytes(data[offset + 1 : offset + 4], "big")
        if offset + 4 + length > len(data):
            if strict:
                raise ValueError("truncated TLS handshake message")
            return
        yield message_type, data[offset + 4 : offset + 4 + length]
        offset += 4 + length
    if strict and offset != len(data):
        raise ValueError("trailing bytes after TLS handshake messages")
