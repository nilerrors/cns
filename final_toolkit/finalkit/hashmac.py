"""Hash, HMAC, password-candidate, and length-extension helpers."""

from __future__ import annotations

import hashlib
import hmac
import math
from collections.abc import Callable, Iterable
from dataclasses import dataclass


@dataclass(frozen=True)
class PasswordHit:
    """A password candidate matching the requested digest."""

    candidate: bytes
    digest: bytes


@dataclass(frozen=True)
class HashCollision:
    """Two distinct messages with the same truncated digest."""

    first: bytes
    second: bytes
    truncated_digest: bytes


def digest_bytes(data: bytes, algorithm: str = "sha256") -> bytes:
    """Hash bytes with a hashlib algorithm."""
    try:
        return hashlib.new(algorithm, data).digest()
    except ValueError as error:
        raise ValueError(f"unsupported hash algorithm: {algorithm}") from error


def identify_hex_digest(value: str) -> list[str]:
    """List common hash names consistent with a hexadecimal digest length."""
    cleaned = value.strip().lower()
    try:
        bytes.fromhex(cleaned)
    except ValueError as error:
        raise ValueError("digest is not hexadecimal") from error
    names = {
        16: ["md5", "md4", "ntlm"],
        20: ["sha1", "ripemd160"],
        28: ["sha224", "sha3_224"],
        32: ["sha256", "sha3_256", "blake2s"],
        48: ["sha384", "sha3_384"],
        64: ["sha512", "sha3_512", "blake2b"],
    }
    return names.get(len(cleaned) // 2, [])


def crack_hash(
    target: bytes | str,
    candidates: Iterable[bytes | str],
    algorithm: str = "md5",
    salt: bytes = b"",
    salt_position: str = "prefix",
    limit: int = 1,
) -> list[PasswordHit]:
    """Try explicitly supplied password candidates against a raw or hex digest.

    ``salt_position`` can be ``prefix``, ``suffix``, or ``none``. This is a
    dictionary helper, not a password generator; use a course wordlist or a
    bounded candidate iterable.
    """
    if limit <= 0:
        raise ValueError("match limit must be positive")
    expected = bytes.fromhex(target) if isinstance(target, str) else target
    if salt_position not in {"prefix", "suffix", "none"}:
        raise ValueError("salt_position must be prefix, suffix, or none")
    hits = []
    for item in candidates:
        raw = item.encode() if isinstance(item, str) else item
        candidate = raw.rstrip(b"\r\n")
        if salt_position == "prefix":
            material = salt + candidate
        elif salt_position == "suffix":
            material = candidate + salt
        else:
            material = candidate
        digest = digest_bytes(material, algorithm)
        if hmac.compare_digest(digest, expected):
            hits.append(PasswordHit(candidate, digest))
            if len(hits) >= limit:
                break
    return hits


def hmac_digest(key: bytes, message: bytes, algorithm: str = "sha256") -> bytes:
    """Calculate HMAC using a hashlib algorithm."""
    return hmac.new(key, message, algorithm).digest()


def verify_hmac(key: bytes, message: bytes, tag: bytes | str, algorithm: str = "sha256") -> bool:
    """Verify HMAC in constant time, accepting raw or hexadecimal tags."""
    expected = bytes.fromhex(tag) if isinstance(tag, str) else tag
    return hmac.compare_digest(hmac_digest(key, message, algorithm), expected)


def merkle_damgard_padding(message_length: int, length_size: int = 8, byteorder: str = "big") -> bytes:
    """Return MD-style padding for a message of the given byte length.

    This covers MD5, SHA-1, and SHA-2's usual 64-bit or 128-bit length fields.
    The bit length is encoded big endian for SHA and little endian for MD5.
    """
    if message_length < 0 or length_size <= 0 or byteorder not in {"big", "little"}:
        raise ValueError("invalid padding parameters")
    block_size = 64 if length_size == 8 else 128
    zero_count = (block_size - length_size - 1 - message_length) % block_size
    bit_length = message_length * 8
    if bit_length >= 1 << (8 * length_size):
        raise ValueError("message length does not fit the length field")
    return b"\x80" + b"\x00" * zero_count + bit_length.to_bytes(length_size, byteorder)


def glue_padding(message_length: int, algorithm: str = "sha1") -> bytes:
    """Return the correct length-extension glue padding for a common hash."""
    normalized = algorithm.lower().replace("-", "")
    if normalized == "md5":
        return merkle_damgard_padding(message_length, 8, "little")
    if normalized in {"sha1", "sha224", "sha256"}:
        return merkle_damgard_padding(message_length, 8, "big")
    if normalized in {"sha384", "sha512"}:
        return merkle_damgard_padding(message_length, 16, "big")
    raise ValueError(f"length extension is not defined here for {algorithm}")


def length_extension(
    original_digest: bytes | str,
    original_message: bytes,
    suffix: bytes,
    secret_length: int,
    algorithm: str = "sha1",
) -> tuple[str, bytes]:
    """Extend ``H(secret || message)`` without knowing the secret.

    Returns ``(new_digest_hex, original_message || glue || suffix)``. Requires
    the installed ``hashpumpy`` module. It does not apply to HMAC, SHA-3, or
    BLAKE2, and secret length must include only the unknown prefix.
    """
    if secret_length < 0:
        raise ValueError("secret length must be nonnegative")
    try:
        import hashpumpy
    except ImportError as error:
        raise RuntimeError("length extension requires the hashpumpy package") from error
    digest_hex = original_digest.hex() if isinstance(original_digest, bytes) else original_digest.lower()
    bytes.fromhex(digest_hex)
    new_digest, forged_message = hashpumpy.hashpump(
        digest_hex, original_message, suffix, secret_length
    )
    forged_message = forged_message.encode("latin-1") if isinstance(forged_message, str) else forged_message
    expected_glue = glue_padding(secret_length + len(original_message), algorithm)
    if not forged_message.startswith(original_message + expected_glue + suffix):
        raise RuntimeError("hashpumpy returned an unexpected message layout")
    return new_digest, forged_message


def brute_secret_length_extension(
    verify: Callable[[str, bytes], bool],
    original_digest: bytes | str,
    original_message: bytes,
    suffix: bytes,
    secret_lengths: Iterable[int],
    algorithm: str = "sha1",
) -> tuple[int, str, bytes]:
    """Try a bounded set of unknown secret lengths against a lab verifier."""
    for length in secret_lengths:
        digest, message = length_extension(
            original_digest, original_message, suffix, length, algorithm
        )
        if verify(digest, message):
            return length, digest, message
    raise ValueError("no supplied secret length produced an accepted forgery")


def birthday_bound(output_bits: int, probability: float = 0.5) -> int:
    """Approximate samples needed for a collision at a given probability."""
    if output_bits <= 0 or not 0 < probability < 1:
        raise ValueError("invalid birthday-bound parameters")
    return math.ceil(math.sqrt(2 * (2**output_bits) * -math.log(1 - probability)))


def preimage_work(output_bits: int) -> int:
    """Return the generic preimage work factor, 2**output_bits."""
    if output_bits < 0:
        raise ValueError("output size must be nonnegative")
    return 2**output_bits


def find_truncated_collision(
    messages: Iterable[bytes | str],
    digest_size: int = 4,
    algorithm: str = "sha256",
    max_attempts: int = 1_000_000,
) -> HashCollision:
    """Find a birthday collision among bounded caller-supplied messages."""
    if digest_size <= 0 or max_attempts <= 0:
        raise ValueError("digest size and attempt limit must be positive")
    seen: dict[bytes, bytes] = {}
    for index, item in enumerate(messages):
        if index >= max_attempts:
            break
        message = item.encode() if isinstance(item, str) else item
        truncated = digest_bytes(message, algorithm)[:digest_size]
        previous = seen.get(truncated)
        if previous is not None and previous != message:
            return HashCollision(previous, message, truncated)
        seen[truncated] = message
    raise ValueError(f"no collision found within {max_attempts} messages")
