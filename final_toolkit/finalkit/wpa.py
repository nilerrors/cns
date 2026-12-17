"""WPA2-PSK handshake cracking and CCMP payload recovery for lab captures."""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from .capture import (
    LINKTYPE_IEEE802_11,
    LINKTYPE_RADIOTAP,
    Capture,
    TCPSegment,
    reassemble_tcp,
)
from .common import find_flags, printable_ratio

PBKDF2_ROUNDS = 4096
SNAP_EAPOL = bytes.fromhex("aaaa03000000888e")
SNAP_IPV4 = bytes.fromhex("aaaa030000000800")


@dataclass(frozen=True)
class WPAHandshake:
    """Values needed to verify a WPA2 passphrase against message 2."""

    ssid: bytes
    access_point: bytes
    client: bytes
    anonce: bytes
    snonce: bytes
    eapol_m2: bytes
    mic: bytes


@dataclass(frozen=True)
class WPAKeys:
    """The pairwise key hierarchy for a verified passphrase."""

    passphrase: bytes
    pmk: bytes
    ptk: bytes
    kck: bytes
    kek: bytes
    temporal_key: bytes


@dataclass(frozen=True)
class WPASolution:
    """A cracked passphrase and the best decrypted server-to-client stream."""

    handshake: WPAHandshake
    keys: WPAKeys
    plaintext: bytes
    packet_number_little_endian: bool

    @property
    def flags(self) -> list[str]:
        return find_flags(self.plaintext)


def dot11_payload(frame: bytes, linktype: int) -> bytes:
    """Strip radiotap when present and return an 802.11 frame."""
    if linktype == LINKTYPE_RADIOTAP:
        if len(frame) < 4:
            raise ValueError("short radiotap header")
        length = int.from_bytes(frame[2:4], "little")
        if length > len(frame):
            raise ValueError("invalid radiotap length")
        return frame[length:]
    if linktype == LINKTYPE_IEEE802_11:
        return frame
    raise ValueError(f"not an 802.11 capture (linktype {linktype})")


def dot11_header_length(frame: bytes) -> int:
    """Calculate the 802.11 data/management header length."""
    if len(frame) < 24:
        raise ValueError("short 802.11 frame")
    control = int.from_bytes(frame[:2], "little")
    frame_type = (control >> 2) & 3
    subtype = (control >> 4) & 0x0F
    length = 24
    if frame_type == 2:
        to_ds = bool(control & 0x0100)
        from_ds = bool(control & 0x0200)
        if to_ds and from_ds:
            length += 6
        if subtype & 0x08:
            length += 2
        if control & 0x8000 and subtype & 0x08:
            length += 4
    return length


def _tagged_ssid(beacon: bytes) -> bytes | None:
    offset = 36
    while offset + 2 <= len(beacon):
        tag, length = beacon[offset], beacon[offset + 1]
        offset += 2
        if offset + length > len(beacon):
            return None
        if tag == 0:
            return beacon[offset : offset + length]
        offset += length
    return None


def extract_handshake(capture: Capture) -> WPAHandshake:
    """Extract the SSID, nonces, addresses, and first message-2 MIC."""
    ssid = access_point = client = anonce = snonce = message2 = mic = None
    for captured in capture.frames:
        try:
            frame = dot11_payload(captured.data, capture.linktype)
            control = int.from_bytes(frame[:2], "little")
            frame_type, subtype = (control >> 2) & 3, (control >> 4) & 0x0F
            if frame_type == 0 and subtype == 8 and ssid is None:
                ssid = _tagged_ssid(frame)
            if frame_type != 2:
                continue
            header = dot11_header_length(frame)
            if frame[header : header + 8] != SNAP_EAPOL:
                continue
            start = header + 8
            if start + 4 > len(frame):
                continue
            eapol_length = 4 + int.from_bytes(frame[start + 2 : start + 4], "big")
            eapol = frame[start : start + eapol_length]
            if len(eapol) < 97 or len(eapol) != eapol_length:
                continue
            body = eapol[4:]
            key_info = int.from_bytes(body[1:3], "big")
            key_ack, key_mic = bool(key_info & 0x0080), bool(key_info & 0x0100)
            nonce = body[13:45]
            if key_ack and not key_mic:
                anonce = nonce
                to_ds = bool(control & 0x0100)
                if to_ds:
                    access_point, client = frame[4:10], frame[16:22]
                else:
                    access_point, client = frame[10:16], frame[4:10]
            elif key_mic and not key_ack and any(nonce) and message2 is None:
                snonce = nonce
                message2 = eapol
                mic = body[77:93]
        except (ValueError, IndexError):
            continue
    values = (ssid, access_point, client, anonce, snonce, message2, mic)
    if any(value is None for value in values):
        names = "ssid, AP, client, ANonce, SNonce, M2, MIC"
        raise ValueError(f"incomplete WPA four-way handshake; need {names}")
    assert all(value is not None for value in values)
    return WPAHandshake(ssid, access_point, client, anonce, snonce, message2, mic)


def derive_pmk(passphrase: bytes, ssid: bytes) -> bytes:
    """Derive the 256-bit WPA2 PMK using PBKDF2-HMAC-SHA1."""
    if not 8 <= len(passphrase) <= 63:
        raise ValueError("WPA2 passphrases contain 8 to 63 bytes")
    return hashlib.pbkdf2_hmac("sha1", passphrase, ssid, PBKDF2_ROUNDS, 32)


def wpa_prf(key: bytes, label: bytes, data: bytes, length: int = 64) -> bytes:
    """The WPA key-expansion PRF based on iterated HMAC-SHA1."""
    output = bytearray()
    counter = 0
    while len(output) < length:
        output.extend(hmac.new(key, label + b"\x00" + data + bytes([counter]), hashlib.sha1).digest())
        counter += 1
    return bytes(output[:length])


def derive_ptk(passphrase: bytes, handshake: WPAHandshake) -> WPAKeys:
    """Derive KCK, KEK, and the CCMP temporal key for a candidate."""
    pmk = derive_pmk(passphrase, handshake.ssid)
    addresses = min(handshake.access_point, handshake.client) + max(handshake.access_point, handshake.client)
    nonces = min(handshake.anonce, handshake.snonce) + max(handshake.anonce, handshake.snonce)
    ptk = wpa_prf(pmk, b"Pairwise key expansion", addresses + nonces, 64)
    return WPAKeys(passphrase, pmk, ptk, ptk[:16], ptk[16:32], ptk[32:48])


def verify_passphrase(keys: WPAKeys, handshake: WPAHandshake) -> bool:
    """Verify the message-2 HMAC-SHA1 MIC with the MIC field zeroed."""
    message = bytearray(handshake.eapol_m2)
    message[4 + 77 : 4 + 93] = b"\x00" * 16
    calculated = hmac.new(keys.kck, message, hashlib.sha1).digest()[:16]
    return hmac.compare_digest(calculated, handshake.mic)


def crack_passphrase(
    handshake: WPAHandshake,
    candidates: Iterable[bytes | str],
    limit: int | None = None,
) -> WPAKeys | None:
    """Try at most ``limit`` explicit candidates and return verified keys."""
    for index, candidate in enumerate(candidates):
        if limit is not None and index >= limit:
            break
        passphrase = candidate.encode() if isinstance(candidate, str) else candidate.rstrip(b"\r\n")
        if not 8 <= len(passphrase) <= 63:
            continue
        keys = derive_ptk(passphrase, handshake)
        if verify_passphrase(keys, handshake):
            return keys
    return None


def candidates_from_file(path: str | Path) -> Iterable[bytes]:
    """Stream a wordlist without loading it into memory."""
    with Path(path).open("rb") as source:
        yield from source


def decrypt_ccmp(temporal_key: bytes, frame: bytes, packet_number_little_endian: bool = False) -> bytes:
    """Decrypt one protected CCMP data frame and remove its 8-byte MIC.

    The MIC is left for higher-level validation. Trying both PN byte orders is
    useful for the intentionally nonstandard course capture.
    """
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    header = dot11_header_length(frame)
    control = int.from_bytes(frame[:2], "little")
    if not control & 0x4000:
        raise ValueError("frame is not protected")
    if len(frame) < header + 16:
        raise ValueError("short CCMP frame")
    ccmp = frame[header : header + 8]
    encrypted = frame[header + 8 :]
    packet_number = bytes([ccmp[0], ccmp[1], ccmp[4], ccmp[5], ccmp[6], ccmp[7]])
    if not packet_number_little_endian:
        packet_number = packet_number[::-1]
    nonce = bytes([1, 0]) + frame[10:16] + packet_number + b"\x00\x01"
    decryptor = Cipher(algorithms.AES(temporal_key), modes.CTR(nonce)).decryptor()
    return decryptor.update(encrypted[:-8]) + decryptor.finalize()


def _tcp_from_decrypted(frame: bytes, plaintext: bytes) -> TCPSegment | None:
    if not plaintext.startswith(SNAP_IPV4):
        return None
    from .capture import _ipv4_tcp

    return _ipv4_tcp(plaintext[8:])


def recover_streams(
    capture: Capture,
    temporal_key: bytes,
    packet_number_little_endian: bool = False,
) -> dict[tuple[str, int, str, int], bytes]:
    """Decrypt and reassemble each from-DS IPv4/TCP connection separately."""
    grouped: dict[tuple[str, int, str, int], list[TCPSegment]] = {}
    for captured in capture.frames:
        try:
            frame = dot11_payload(captured.data, capture.linktype)
            control = int.from_bytes(frame[:2], "little")
            if (control >> 2) & 3 != 2 or not control & 0x4000 or not control & 0x0200:
                continue
            plaintext = decrypt_ccmp(temporal_key, frame, packet_number_little_endian)
            segment = _tcp_from_decrypted(frame, plaintext)
            if segment is not None and segment.payload:
                grouped.setdefault(segment.key, []).append(segment)
        except (ValueError, IndexError):
            continue
    streams = {}
    for key, segments in grouped.items():
        try:
            streams[key] = reassemble_tcp(segments).data
        except ValueError:
            streams[key] = b""
    return streams


def recover_http(
    capture: Capture,
    temporal_key: bytes,
    packet_number_little_endian: bool = False,
) -> bytes:
    """Return the most plausible HTTP stream, never mixing TCP connections."""
    streams = recover_streams(capture, temporal_key, packet_number_little_endian)
    if not streams:
        return b""
    return max(
        streams.values(),
        key=lambda data: (
            1000 * bool(find_flags(data)) + 100 * data.count(b"HTTP/") + printable_ratio(data),
            len(data),
        ),
    )


def solve_capture(
    path: str | Path,
    candidates: Iterable[bytes | str],
    candidate_limit: int | None = None,
) -> WPASolution:
    """Crack a capture and choose the PN order yielding the best text."""
    capture = Capture.load(path)
    handshake = extract_handshake(capture)
    keys = crack_passphrase(handshake, candidates, candidate_limit)
    if keys is None:
        raise ValueError("no supplied passphrase matched the message-2 MIC")
    attempts = []
    for little in (True, False):
        plaintext = recover_http(capture, keys.temporal_key, little)
        score = 1000 * bool(find_flags(plaintext)) + 100 * plaintext.count(b"HTTP/") + printable_ratio(plaintext)
        attempts.append((score, len(plaintext), little, plaintext))
    _score, _length, little, plaintext = max(attempts)
    return WPASolution(handshake, keys, plaintext, little)
