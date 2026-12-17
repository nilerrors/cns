"""TLS record, key-schedule, and weak RSA-key-exchange capture helpers."""

from __future__ import annotations

import hmac
import math
import struct
from dataclasses import dataclass
from pathlib import Path

from .capture import Capture, iter_handshake_messages, iter_tls_records
from .common import find_flags

CT_CHANGE_CIPHER_SPEC = 20
CT_ALERT = 21
CT_HANDSHAKE = 22
CT_APPLICATION_DATA = 23
CT_HEARTBEAT = 24


@dataclass(frozen=True)
class CipherSuite:
    """The key-schedule parameters for one supported RSA cipher suite."""

    code: int
    name: str
    cipher: str
    key_length: int
    mac_name: str | None
    mac_length: int
    fixed_iv_length: int
    prf_hash: str = "sha256"

    @property
    def aead(self) -> bool:
        return self.cipher == "AESGCM"


CIPHER_SUITES = {
    0x002F: CipherSuite(0x002F, "TLS_RSA_WITH_AES_128_CBC_SHA", "AES", 16, "sha1", 20, 16),
    0x0035: CipherSuite(0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA", "AES", 32, "sha1", 20, 16),
    0x003C: CipherSuite(0x003C, "TLS_RSA_WITH_AES_128_CBC_SHA256", "AES", 16, "sha256", 32, 16),
    0x003D: CipherSuite(0x003D, "TLS_RSA_WITH_AES_256_CBC_SHA256", "AES", 32, "sha256", 32, 16),
    0x009C: CipherSuite(0x009C, "TLS_RSA_WITH_AES_128_GCM_SHA256", "AESGCM", 16, None, 0, 4),
    0x009D: CipherSuite(0x009D, "TLS_RSA_WITH_AES_256_GCM_SHA384", "AESGCM", 32, None, 0, 4, "sha384"),
}


@dataclass(frozen=True)
class TLSKeys:
    """Directional traffic keys in TLS key-block order."""

    suite: CipherSuite
    client_mac: bytes
    server_mac: bytes
    client_key: bytes
    server_key: bytes
    client_iv: bytes
    server_iv: bytes


@dataclass(frozen=True)
class DecryptedRecord:
    """One authenticated plaintext TLS record."""

    content_type: int
    sequence: int
    plaintext: bytes
    authenticated: bool


@dataclass(frozen=True)
class DecryptedStream:
    """All post-CCS records and concatenated application data."""

    records: list[DecryptedRecord]
    application_data: bytes

    @property
    def fully_authenticated(self) -> bool:
        return all(record.authenticated for record in self.records)


@dataclass(frozen=True)
class TLSSolution:
    """Recovered secrets and both decrypted directions of a captured session."""

    suite: CipherSuite
    premaster_secret: bytes
    master_secret: bytes
    keys: TLSKeys
    client: DecryptedStream
    server: DecryptedStream
    modulus: int
    private_exponent: int

    @property
    def flags(self) -> list[str]:
        return find_flags(self.client.application_data + self.server.application_data)


def p_hash(hash_name: str, secret: bytes, seed: bytes, length: int) -> bytes:
    """TLS P_hash expansion."""
    output = bytearray()
    a = seed
    while len(output) < length:
        a = hmac.new(secret, a, hash_name).digest()
        output.extend(hmac.new(secret, a + seed, hash_name).digest())
    return bytes(output[:length])


def tls_prf(
    version: bytes,
    secret: bytes,
    label: bytes,
    seed: bytes,
    length: int,
    hash_name: str = "sha256",
) -> bytes:
    """TLS 1.0/1.1 MD5-SHA1 PRF or TLS 1.2 SHA-2 PRF."""
    if len(version) != 2:
        raise ValueError("TLS version must contain two bytes")
    if version[0] == 3 and version[1] <= 2:
        half = (len(secret) + 1) // 2
        left = p_hash("md5", secret[:half], label + seed, length)
        right = p_hash("sha1", secret[-half:], label + seed, length)
        return bytes(a ^ b for a, b in zip(left, right))
    return p_hash(hash_name, secret, label + seed, length)


def derive_master_secret(
    premaster: bytes,
    client_random: bytes,
    server_random: bytes,
    version: bytes,
    hash_name: str = "sha256",
) -> bytes:
    """Derive the 48-byte TLS master secret."""
    if len(premaster) != 48 or len(client_random) != 32 or len(server_random) != 32:
        raise ValueError("invalid TLS secret or random length")
    return tls_prf(
        version,
        premaster,
        b"master secret",
        client_random + server_random,
        48,
        hash_name,
    )


def derive_key_block(
    master: bytes,
    client_random: bytes,
    server_random: bytes,
    suite: CipherSuite,
    version: bytes,
) -> TLSKeys:
    """Derive and split MAC keys, write keys, and fixed IVs."""
    material = tls_prf(
        version,
        master,
        b"key expansion",
        server_random + client_random,
        2 * (suite.mac_length + suite.key_length + suite.fixed_iv_length),
        suite.prf_hash,
    )
    offset = 0

    def take(length: int) -> bytes:
        nonlocal offset
        result = material[offset : offset + length]
        offset += length
        return result

    return TLSKeys(
        suite,
        take(suite.mac_length),
        take(suite.mac_length),
        take(suite.key_length),
        take(suite.key_length),
        take(suite.fixed_iv_length),
        take(suite.fixed_iv_length),
    )


def tls_cbc_unpad(data: bytes) -> bytes:
    """Remove TLS CBC padding, whose bytes encode padding length minus one."""
    if not data:
        raise ValueError("empty TLS CBC plaintext")
    length = data[-1] + 1
    if length > len(data) or data[-length:] != bytes([length - 1]) * length:
        raise ValueError("invalid TLS CBC padding")
    return data[:-length]


def _record_mac(mac_key: bytes, hash_name: str, sequence: int, content_type: int, version: bytes, plaintext: bytes) -> bytes:
    data = struct.pack(">Q", sequence) + bytes([content_type]) + version + struct.pack(">H", len(plaintext)) + plaintext
    return hmac.new(mac_key, data, hash_name).digest()


def decrypt_stream(
    stream: bytes,
    keys: TLSKeys,
    server_to_client: bool,
    version: bytes,
    max_records: int = 10000,
) -> DecryptedStream:
    """Decrypt records after ChangeCipherSpec and authenticate every record."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    suite = keys.suite
    key = keys.server_key if server_to_client else keys.client_key
    mac_key = keys.server_mac if server_to_client else keys.client_mac
    implicit_iv = keys.server_iv if server_to_client else keys.client_iv
    after_ccs = False
    sequence = 0
    records: list[DecryptedRecord] = []
    application = bytearray()
    for content_type, record_version, payload in iter_tls_records(stream):
        if content_type == CT_CHANGE_CIPHER_SPEC and not after_ccs:
            after_ccs = True
            continue
        if not after_ccs:
            continue
        if len(records) >= max_records:
            raise ValueError("encrypted TLS record limit exceeded")
        authenticated = False
        if suite.aead:
            if len(payload) < 24:
                raise ValueError("short TLS GCM record")
            explicit, encrypted = payload[:8], payload[8:]
            aad = struct.pack(">Q", sequence) + bytes([content_type]) + record_version + struct.pack(
                ">H", len(encrypted) - 16
            )
            fixed_iv = keys.server_iv if server_to_client else keys.client_iv
            plaintext = AESGCM(key).decrypt(fixed_iv + explicit, encrypted, aad)
            authenticated = True
        else:
            explicit_iv = version[0] == 3 and version[1] >= 2
            if explicit_iv:
                iv, encrypted = payload[:16], payload[16:]
            else:
                iv, encrypted = implicit_iv, payload
            if len(encrypted) == 0 or len(encrypted) % 16:
                raise ValueError("invalid AES-CBC TLS record length")
            decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
            padded = decryptor.update(encrypted) + decryptor.finalize()
            body = tls_cbc_unpad(padded)
            if len(body) < suite.mac_length:
                raise ValueError("TLS record shorter than its MAC")
            plaintext = body[: -suite.mac_length] if suite.mac_length else body
            supplied_mac = body[-suite.mac_length:] if suite.mac_length else b""
            expected_mac = _record_mac(
                mac_key, suite.mac_name or "sha256", sequence, content_type, record_version, plaintext
            )
            authenticated = hmac.compare_digest(supplied_mac, expected_mac)
            if not explicit_iv:
                implicit_iv = encrypted[-16:]
        records.append(DecryptedRecord(content_type, sequence, plaintext, authenticated))
        if content_type == CT_APPLICATION_DATA:
            application.extend(plaintext)
        sequence += 1
    return DecryptedStream(records, bytes(application))


def fermat_factor(modulus: int, max_steps: int = 1 << 26) -> tuple[int, int]:
    """Factor a modulus whose prime factors are close, with a hard step limit."""
    if modulus < 4 or modulus % 2 == 0:
        raise ValueError("expected an odd RSA modulus")
    a = math.isqrt(modulus)
    if a * a < modulus:
        a += 1
    for _ in range(max_steps):
        difference = a * a - modulus
        b = math.isqrt(difference)
        if b * b == difference:
            p, q = a - b, a + b
            if p > 1 and p * q == modulus:
                return p, q
        a += 1
    raise ValueError("Fermat factoring did not succeed within the step limit")


def pkcs1_v15_unpad(encoded: bytes) -> bytes:
    """Validate and remove RSAES-PKCS1-v1_5 encryption padding."""
    if len(encoded) < 11 or encoded[:2] != b"\x00\x02":
        raise ValueError("invalid PKCS#1 v1.5 encryption block")
    try:
        separator = encoded.index(0, 2)
    except ValueError as error:
        raise ValueError("missing PKCS#1 v1.5 separator") from error
    if separator < 10:
        raise ValueError("short PKCS#1 v1.5 padding string")
    return encoded[separator + 1 :]


def parse_server_hello(body: bytes) -> tuple[bytes, bytes, int]:
    """Return version, random, and cipher suite from a ServerHello body."""
    if len(body) < 38:
        raise ValueError("short ServerHello")
    session_length = body[34]
    offset = 35 + session_length
    if offset + 3 > len(body):
        raise ValueError("invalid ServerHello session ID")
    return body[:2], body[2:34], int.from_bytes(body[offset : offset + 2], "big")


def first_certificate(body: bytes) -> bytes:
    """Extract the first DER certificate from a TLS Certificate message."""
    if len(body) < 6:
        raise ValueError("short TLS Certificate message")
    length = int.from_bytes(body[3:6], "big")
    if 6 + length > len(body):
        raise ValueError("truncated DER certificate")
    return body[6 : 6 + length]


def _messages(stream: bytes) -> list[tuple[int, bytes]]:
    payloads = b"".join(
        payload for content_type, _version, payload in iter_tls_records(stream) if content_type == CT_HANDSHAKE
    )
    return list(iter_handshake_messages(payloads))


def solve_rsa_capture(
    path: str | Path,
    private_exponent: int | None = None,
    factor_steps: int = 1 << 26,
    require_authentication: bool = True,
) -> TLSSolution:
    """Recover an RSA-key-exchange TLS capture with a weak or supplied private key."""
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import rsa

    capture = Capture.load(path)
    candidates = []
    for stream in capture.tcp_streams().values():
        messages = _messages(stream)
        if messages:
            candidates.append((messages[0][0], stream, messages))
    client_entry = next((entry for entry in candidates if entry[0] == 1), None)
    server_entry = next((entry for entry in candidates if entry[0] == 2), None)
    if client_entry is None or server_entry is None:
        raise ValueError("could not identify both TLS handshake directions")
    client_stream, client_messages = client_entry[1], client_entry[2]
    server_stream, server_messages = server_entry[1], server_entry[2]

    client_hello = next(body for kind, body in client_messages if kind == 1)
    server_hello = next(body for kind, body in server_messages if kind == 2)
    certificate_body = next(body for kind, body in server_messages if kind == 11)
    key_exchange = next(body for kind, body in client_messages if kind == 16)
    version, server_random, suite_code = parse_server_hello(server_hello)
    if suite_code not in CIPHER_SUITES:
        raise ValueError(f"unsupported TLS cipher suite 0x{suite_code:04x}")
    suite = CIPHER_SUITES[suite_code]
    client_random = client_hello[2:34]
    certificate = x509.load_der_x509_certificate(first_certificate(certificate_body))
    public_key = certificate.public_key()
    if not isinstance(public_key, rsa.RSAPublicKey):
        raise ValueError("TLS certificate does not contain an RSA key")
    numbers = public_key.public_numbers()
    modulus, exponent = numbers.n, numbers.e
    if private_exponent is None:
        p, q = fermat_factor(modulus, factor_steps)
        private_exponent = pow(exponent, -1, math.lcm(p - 1, q - 1))

    if len(key_exchange) >= 2 and int.from_bytes(key_exchange[:2], "big") == len(key_exchange) - 2:
        encrypted_premaster = key_exchange[2:]
    else:
        encrypted_premaster = key_exchange
    modulus_bytes = (modulus.bit_length() + 7) // 8
    if len(encrypted_premaster) != modulus_bytes:
        raise ValueError("encrypted premaster length differs from RSA modulus")
    encoded = pow(int.from_bytes(encrypted_premaster, "big"), private_exponent, modulus).to_bytes(
        modulus_bytes, "big"
    )
    premaster = pkcs1_v15_unpad(encoded)
    if len(premaster) != 48:
        raise ValueError("decrypted premaster secret is not 48 bytes")
    master = derive_master_secret(premaster, client_random, server_random, version, suite.prf_hash)
    keys = derive_key_block(master, client_random, server_random, suite, version)
    client = decrypt_stream(client_stream, keys, False, version)
    server = decrypt_stream(server_stream, keys, True, version)
    if require_authentication and not (client.fully_authenticated and server.fully_authenticated):
        raise ValueError("TLS plaintext failed record authentication")
    return TLSSolution(
        suite, premaster, master, keys, client, server, modulus, private_exponent
    )
