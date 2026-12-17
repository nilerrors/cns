"""Offline SSH capture solver for weak, bounded Diffie-Hellman exponents."""

from __future__ import annotations

import hashlib
import hmac
import math
from dataclasses import dataclass
from pathlib import Path

from .capture import Capture
from .common import find_flags

GROUP14_MODP = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16,
)


@dataclass(frozen=True)
class SSHDirection:
    """Cleartext setup messages followed by the encrypted binary packet tail."""

    banner: bytes
    messages: list[bytes]
    encrypted: bytes

    @property
    def first_encrypted_sequence(self) -> int:
        return len(self.messages)


@dataclass(frozen=True)
class SSHSolution:
    """Recovered weak exponent, channel output, and authentication status."""

    server_exponent: int
    shared_secret: int
    exchange_hash: bytes
    session_id: bytes
    output: bytes
    packets: int
    authenticated: bool

    @property
    def flags(self) -> list[str]:
        return find_flags(self.output)


def ssh_string(data: bytes) -> bytes:
    """Encode an SSH string or byte vector."""
    return len(data).to_bytes(4, "big") + data


def ssh_mpint(value: int) -> bytes:
    """Encode a nonnegative SSH mpint."""
    if value < 0:
        raise ValueError("negative mpints are not needed by this solver")
    if value == 0:
        return b"\x00\x00\x00\x00"
    data = value.to_bytes((value.bit_length() + 7) // 8, "big")
    if data[0] & 0x80:
        data = b"\x00" + data
    return ssh_string(data)


def read_ssh_string(data: bytes, offset: int = 0) -> tuple[bytes, int]:
    """Read one bounded SSH string."""
    if offset + 4 > len(data):
        raise ValueError("short SSH string length")
    length = int.from_bytes(data[offset : offset + 4], "big")
    offset += 4
    if offset + length > len(data):
        raise ValueError("truncated SSH string")
    return data[offset : offset + length], offset + length


def read_ssh_mpint(data: bytes, offset: int = 0) -> tuple[int, int]:
    """Read a nonnegative SSH mpint."""
    encoded, offset = read_ssh_string(data, offset)
    if encoded and encoded[0] & 0x80:
        raise ValueError("negative SSH mpint is unsupported")
    return int.from_bytes(encoded, "big"), offset


def split_direction(data: bytes) -> SSHDirection:
    """Split one direction at `NEWKEYS`, not at a random encrypted length."""
    if not data.startswith(b"SSH-") or b"\r\n" not in data:
        raise ValueError("missing SSH identification string")
    line_end = data.index(b"\r\n")
    banner = data[:line_end]
    rest = data[line_end + 2 :]
    messages = []
    offset = 0
    while offset + 5 <= len(rest):
        packet_length = int.from_bytes(rest[offset : offset + 4], "big")
        if not 6 <= packet_length <= 35000 or offset + 4 + packet_length > len(rest):
            raise ValueError("cleartext SSH stream ended before NEWKEYS")
        padding_length = rest[offset + 4]
        if padding_length < 4 or padding_length + 1 >= packet_length:
            raise ValueError("invalid cleartext SSH padding")
        payload = rest[offset + 5 : offset + 4 + packet_length - padding_length]
        if not payload:
            raise ValueError("empty SSH payload")
        messages.append(payload)
        offset += 4 + packet_length
        if payload[0] == 21:
            return SSHDirection(banner, messages, rest[offset:])
    raise ValueError("SSH NEWKEYS message not found")


def parse_kexinit(payload: bytes) -> list[list[str]]:
    """Parse the ten SSH name-lists in a KEXINIT payload."""
    if len(payload) < 17 or payload[0] != 20:
        raise ValueError("not an SSH KEXINIT payload")
    offset = 17
    lists = []
    for _ in range(10):
        encoded, offset = read_ssh_string(payload, offset)
        lists.append(encoded.decode("ascii").split(",") if encoded else [])
    return lists


def negotiate(client: list[str], server: list[str]) -> str:
    """Select the client's first algorithm also supported by the server."""
    selected = next((name for name in client if name in server), None)
    if selected is None:
        raise ValueError("no mutually supported SSH algorithm")
    return selected


def bounded_bsgs(generator: int, target: int, modulus: int, exponent_bound: int) -> int:
    """Solve `generator**x = target mod modulus` for `0 <= x < exponent_bound`."""
    if exponent_bound <= 1:
        raise ValueError("exponent bound must exceed one")
    width = math.isqrt(exponent_bound - 1) + 1
    table = {}
    value = 1
    for exponent in range(width):
        table.setdefault(value, exponent)
        value = value * generator % modulus
    factor = pow(pow(generator, width, modulus), -1, modulus)
    gamma = target % modulus
    for giant in range(width + 1):
        baby = table.get(gamma)
        if baby is not None:
            exponent = giant * width + baby
            if exponent < exponent_bound and pow(generator, exponent, modulus) == target % modulus:
                return exponent
        gamma = gamma * factor % modulus
    raise ValueError(f"discrete logarithm not found below 2**{exponent_bound.bit_length() - 1}")


def derive_key(shared: int, exchange_hash: bytes, session_id: bytes, letter: bytes, length: int) -> bytes:
    """RFC 4253 SHA-256 key derivation and expansion."""
    if len(letter) != 1:
        raise ValueError("SSH key derivation letter must be one byte")
    encoded_shared = ssh_mpint(shared)
    output = hashlib.sha256(encoded_shared + exchange_hash + letter + session_id).digest()
    while len(output) < length:
        output += hashlib.sha256(encoded_shared + exchange_hash + output).digest()
    return output[:length]


def decrypt_server_channel(
    direction: SSHDirection,
    shared: int,
    exchange_hash: bytes,
    session_id: bytes,
) -> tuple[bytes, int, bool]:
    """Decrypt AES-128-CTR server packets and verify HMAC-SHA2-256."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    iv = derive_key(shared, exchange_hash, session_id, b"B", 16)
    key = derive_key(shared, exchange_hash, session_id, b"D", 16)
    mac_key = derive_key(shared, exchange_hash, session_id, b"F", 32)
    decryptor = Cipher(algorithms.AES(key), modes.CTR(iv)).decryptor()
    stream = direction.encrypted
    offset = 0
    sequence = direction.first_encrypted_sequence
    output = bytearray()
    packets = 0
    authenticated = True
    while offset + 4 + 32 <= len(stream):
        first = decryptor.update(stream[offset : offset + 4])
        packet_length = int.from_bytes(first, "big")
        if not 6 <= packet_length <= 35000 or offset + 4 + packet_length + 32 > len(stream):
            raise ValueError("invalid encrypted SSH packet length")
        packet = first + decryptor.update(stream[offset + 4 : offset + 4 + packet_length])
        supplied_mac = stream[offset + 4 + packet_length : offset + 4 + packet_length + 32]
        expected_mac = hmac.new(mac_key, sequence.to_bytes(4, "big") + packet, hashlib.sha256).digest()
        authenticated = authenticated and hmac.compare_digest(supplied_mac, expected_mac)
        padding_length = packet[4]
        if padding_length < 4 or padding_length + 1 >= packet_length:
            raise ValueError("invalid encrypted SSH padding")
        payload = packet[5 : 4 + packet_length - padding_length]
        if payload and payload[0] in (94, 95):
            data_offset = 5 if payload[0] == 94 else 9
            channel_data, _ = read_ssh_string(payload, data_offset)
            output.extend(channel_data)
        packets += 1
        sequence += 1
        offset += 4 + packet_length + 32
    if offset != len(stream):
        raise ValueError("trailing bytes in encrypted SSH stream")
    return bytes(output), packets, authenticated


def solve_capture(path: str | Path, exponent_bits: int = 32) -> SSHSolution:
    """Recover a group14-sha256 capture with a small server DH exponent."""
    capture = Capture.load(path)
    directions = []
    for key, stream in capture.tcp_streams().items():
        if stream.startswith(b"SSH-"):
            directions.append((key, split_direction(stream)))
    server_entry = next((entry for entry in directions if entry[0][1] == 22), None)
    client_entry = next((entry for entry in directions if entry[0][3] == 22), None)
    if server_entry is None or client_entry is None:
        raise ValueError("could not identify both SSH directions")
    server, client = server_entry[1], client_entry[1]
    client_init = next(message for message in client.messages if message[0] == 20)
    server_init = next(message for message in server.messages if message[0] == 20)
    client_lists, server_lists = parse_kexinit(client_init), parse_kexinit(server_init)
    key_exchange = negotiate(client_lists[0], server_lists[0])
    if key_exchange != "diffie-hellman-group14-sha256":
        raise ValueError(f"unsupported SSH key exchange: {key_exchange}")
    if negotiate(client_lists[3], server_lists[3]) != "aes128-ctr":
        raise ValueError("server-to-client cipher is not aes128-ctr")
    if negotiate(client_lists[5], server_lists[5]) != "hmac-sha2-256":
        raise ValueError("server-to-client MAC is not hmac-sha2-256")

    init = next(message for message in client.messages if message[0] == 30)
    reply = next(message for message in server.messages if message[0] == 31)
    client_public, _ = read_ssh_mpint(init, 1)
    host_key, offset = read_ssh_string(reply, 1)
    server_public, _ = read_ssh_mpint(reply, offset)
    exponent = bounded_bsgs(2, server_public, GROUP14_MODP, 1 << exponent_bits)
    shared = pow(client_public, exponent, GROUP14_MODP)
    exchange_hash = hashlib.sha256(
        ssh_string(client.banner)
        + ssh_string(server.banner)
        + ssh_string(client_init)
        + ssh_string(server_init)
        + ssh_string(host_key)
        + ssh_mpint(client_public)
        + ssh_mpint(server_public)
        + ssh_mpint(shared)
    ).digest()
    output, packets, authenticated = decrypt_server_channel(
        server, shared, exchange_hash, exchange_hash
    )
    if not authenticated:
        raise ValueError("one or more decrypted SSH packet MACs did not verify")
    return SSHSolution(exponent, shared, exchange_hash, exchange_hash, output, packets, authenticated)
