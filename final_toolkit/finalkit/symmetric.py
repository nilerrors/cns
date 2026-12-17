"""Symmetric-encryption primitives and course-style misuse attacks."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass

from .common import blocks, xor_bytes

PaddingOracle = Callable[[bytes], bool]


def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    """Apply PKCS#7 padding, including a full block for aligned input."""
    if not 1 <= block_size <= 255:
        raise ValueError("PKCS#7 block size must be between 1 and 255")
    amount = block_size - len(data) % block_size
    return data + bytes([amount]) * amount


def pkcs7_unpad(data: bytes, block_size: int = 16) -> bytes:
    """Validate and remove PKCS#7 padding; reject every malformed encoding."""
    if not data or len(data) % block_size:
        raise ValueError("padded data is empty or not block aligned")
    amount = data[-1]
    if not 1 <= amount <= block_size or amount > len(data):
        raise ValueError("invalid PKCS#7 padding length")
    if data[-amount:] != bytes([amount]) * amount:
        raise ValueError("invalid PKCS#7 padding bytes")
    return data[:-amount]


def ecb_repeated_blocks(ciphertext: bytes, block_size: int = 16) -> dict[bytes, list[int]]:
    """Return each repeated ciphertext block and its zero-based positions."""
    positions: dict[bytes, list[int]] = {}
    for index, block in enumerate(blocks(ciphertext, block_size, require_full=True)):
        positions.setdefault(block, []).append(index)
    return {block: found for block, found in positions.items() if len(found) > 1}


def detect_ecb(ciphertext: bytes, block_size: int = 16) -> bool:
    """Detect deterministic repeated blocks; one short block is not evidence."""
    return bool(ecb_repeated_blocks(ciphertext, block_size))


def recover_keystream(ciphertext: bytes, known_plaintext: bytes) -> bytes:
    """Recover the keystream segment for a known plaintext/ciphertext pair."""
    return xor_bytes(ciphertext, known_plaintext)


def apply_keystream(ciphertext: bytes, keystream: bytes, offset: int = 0) -> bytes:
    """Apply a recovered stream segment at a chosen ciphertext offset."""
    if offset < 0 or offset + len(keystream) > len(ciphertext):
        raise ValueError("keystream segment lies outside the ciphertext")
    output = bytearray(ciphertext)
    output[offset : offset + len(keystream)] = xor_bytes(
        ciphertext[offset : offset + len(keystream)], keystream
    )
    return bytes(output)


def stream_malleate(ciphertext: bytes, offset: int, known: bytes, replacement: bytes) -> bytes:
    """Replace known plaintext in CBC-like stream modes, CTR, OFB, or full CFB.

    For CFB this changes only the targeted block; error propagation depends on
    the CFB segment size. No integrity check can be bypassed by this helper.
    """
    if len(known) != len(replacement):
        raise ValueError("known and replacement plaintext must have equal length")
    delta = xor_bytes(known, replacement)
    return apply_keystream(ciphertext, delta, offset)


def cbc_malleate(
    iv: bytes,
    ciphertext: bytes,
    block_index: int,
    known: bytes,
    replacement: bytes,
    block_size: int = 16,
) -> tuple[bytes, bytes]:
    """Change a known CBC plaintext block by editing the IV or previous block.

    ``block_index`` is zero based. Editing block zero modifies the IV. Editing a
    later block corrupts the preceding plaintext block unless its changed bytes
    are separately repaired. Returns the new ``(iv, ciphertext)``.
    """
    if len(iv) != block_size or len(ciphertext) % block_size:
        raise ValueError("invalid IV or CBC ciphertext length")
    if len(known) != len(replacement) or len(known) > block_size:
        raise ValueError("known and replacement must be equal-length block segments")
    count = len(ciphertext) // block_size
    if not 0 <= block_index < count:
        raise IndexError("plaintext block index outside ciphertext")
    delta = xor_bytes(known, replacement)
    new_iv = bytearray(iv)
    new_ciphertext = bytearray(ciphertext)
    base = block_index * block_size
    if block_index == 0:
        for offset, value in enumerate(delta):
            new_iv[offset] ^= value
    else:
        previous = base - block_size
        for offset, value in enumerate(delta):
            new_ciphertext[previous + offset] ^= value
    return bytes(new_iv), bytes(new_ciphertext)


def cfb_ofb_malleate(ciphertext: bytes, offset: int, known: bytes, replacement: bytes) -> bytes:
    """Alias documenting malleability of stream-like block cipher modes."""
    return stream_malleate(ciphertext, offset, known, replacement)


@dataclass(frozen=True)
class AESKeyHit:
    """A key candidate that reproduced a known plaintext/ciphertext pair."""

    key: bytes
    plaintext: bytes


def brute_force_aes_ecb(
    candidates: Iterable[bytes | str],
    ciphertext: bytes,
    known_plaintext: bytes | None = None,
    known_ciphertext: bytes | None = None,
    limit: int = 1,
) -> list[AESKeyHit]:
    """Try a bounded candidate iterable against an AES-ECB known pair.

    Supply either ``known_plaintext`` (decrypt and compare) or a second
    ``known_ciphertext`` produced from the plaintext. The function stops after
    ``limit`` matches and never expands a candidate list beyond what is given.
    """
    from Crypto.Cipher import AES

    if len(ciphertext) % 16:
        raise ValueError("AES ciphertext must be block aligned")
    if known_plaintext is None:
        raise ValueError("known_plaintext is required")
    if limit <= 0:
        raise ValueError("limit must be positive")
    if known_ciphertext is not None and len(known_plaintext) != len(known_ciphertext):
        raise ValueError("known pair lengths differ")
    hits = []
    for candidate in candidates:
        key = candidate.encode() if isinstance(candidate, str) else candidate
        if len(key) not in (16, 24, 32):
            continue
        cipher = AES.new(key, AES.MODE_ECB)
        if known_ciphertext is not None:
            if cipher.encrypt(known_plaintext) != known_ciphertext:
                continue
            plaintext = cipher.decrypt(ciphertext)
        else:
            plaintext = cipher.decrypt(ciphertext)
            if not plaintext.startswith(known_plaintext):
                continue
        hits.append(AESKeyHit(key, plaintext))
        if len(hits) >= limit:
            break
    return hits


def brute_force_des_ecb(
    candidates: Iterable[bytes | str],
    ciphertext: bytes,
    known_plaintext: bytes,
    limit: int = 1,
) -> list[AESKeyHit]:
    """Try explicit eight-byte DES keys against a known plaintext prefix."""
    from Crypto.Cipher import DES

    if len(ciphertext) % 8 or limit <= 0:
        raise ValueError("invalid DES ciphertext or match limit")
    hits = []
    for candidate in candidates:
        key = candidate.encode() if isinstance(candidate, str) else candidate
        if len(key) != 8:
            continue
        plaintext = DES.new(key, DES.MODE_ECB).decrypt(ciphertext)
        if plaintext.startswith(known_plaintext):
            hits.append(AESKeyHit(key, plaintext))
            if len(hits) >= limit:
                break
    return hits


def detect_ecb_oracle(oracle: Callable[[bytes], bytes], block_size: int = 16) -> bool:
    """Detect ECB when chosen plaintext reaches the cipher without a random prefix."""
    return detect_ecb(oracle(b"A" * (4 * block_size)), block_size)


def discover_ecb_suffix_length(oracle: Callable[[bytes], bytes], block_size: int = 16) -> int:
    """Discover `len(secret)` for `ECB(attacker_input || secret || PKCS#7)`."""
    baseline = len(oracle(b""))
    for amount in range(1, block_size + 1):
        if len(oracle(b"A" * amount)) > baseline:
            return baseline - amount
    raise ValueError("ciphertext length did not increase; input may not reach ECB")


def ecb_byte_at_a_time(
    oracle: Callable[[bytes], bytes],
    secret_length: int | None = None,
    block_size: int = 16,
    alphabet: bytes = bytes(range(256)),
) -> bytes:
    """Recover an appended secret from a deterministic ECB encryption oracle."""
    if not alphabet:
        raise ValueError("alphabet must not be empty")
    length = discover_ecb_suffix_length(oracle, block_size) if secret_length is None else secret_length
    if length < 0:
        raise ValueError("secret length must be nonnegative")
    recovered = bytearray()
    for index in range(length):
        padding_length = block_size - 1 - index % block_size
        padding = b"A" * padding_length
        block_index = index // block_size
        start, end = block_index * block_size, (block_index + 1) * block_size
        wanted = oracle(padding)[start:end]
        table = {}
        for candidate in alphabet:
            probe = padding + bytes(recovered) + bytes([candidate])
            table[oracle(probe)[start:end]] = candidate
        if wanted not in table:
            raise ValueError(f"no ECB candidate matched at secret offset {index}")
        recovered.append(table[wanted])
    return bytes(recovered)


def double_aes_meet_in_the_middle(
    first_keys: Iterable[bytes],
    second_keys: Iterable[bytes],
    known_plaintext: bytes,
    known_ciphertext: bytes,
    max_table_entries: int = 1_000_000,
    max_hits: int = 1,
) -> list[tuple[bytes, bytes]]:
    """Recover K1, K2 from `C = AES_K2(AES_K1(P))` using a bounded MITM table."""
    from Crypto.Cipher import AES

    if len(known_plaintext) != len(known_ciphertext) or not known_plaintext or len(known_plaintext) % 16:
        raise ValueError("known pair must be nonempty, equal-length, and block aligned")
    if max_table_entries <= 0 or max_hits <= 0:
        raise ValueError("MITM limits must be positive")
    first_block, cipher_block = known_plaintext[:16], known_ciphertext[:16]
    table: dict[bytes, list[bytes]] = {}
    entries = 0
    for key in first_keys:
        if len(key) not in (16, 24, 32):
            continue
        if entries >= max_table_entries:
            raise ValueError("first-key table exceeds the configured limit")
        intermediate = AES.new(key, AES.MODE_ECB).encrypt(first_block)
        table.setdefault(intermediate, []).append(key)
        entries += 1
    hits = []
    for second in second_keys:
        if len(second) not in (16, 24, 32):
            continue
        intermediate = AES.new(second, AES.MODE_ECB).decrypt(cipher_block)
        for first in table.get(intermediate, []):
            if AES.new(second, AES.MODE_ECB).encrypt(AES.new(first, AES.MODE_ECB).encrypt(known_plaintext)) == known_ciphertext:
                hits.append((first, second))
                if len(hits) >= max_hits:
                    return hits
    return hits


def _check_oracle_hit(
    oracle: PaddingOracle,
    modified: bytearray,
    block: bytes,
    index: int,
    block_size: int,
) -> bool:
    """Reject the common false positive caused by unchanged original padding."""
    if not oracle(bytes(modified) + block):
        return False
    if index != block_size - 1 or block_size == 1:
        return True
    confirmation = modified.copy()
    confirmation[index - 1] ^= 1
    return oracle(bytes(confirmation) + block)


def recover_cbc_intermediate(
    oracle: PaddingOracle,
    block: bytes,
    block_size: int = 16,
) -> bytes:
    """Recover ``D_k(block)`` using a two-block CBC padding-validity oracle.

    The callback receives exactly ``crafted_previous || block`` and returns True
    only for valid padding. It must be deterministic for identical queries.
    """
    if len(block) != block_size:
        raise ValueError("target block has the wrong size")
    intermediate = bytearray(block_size)
    for padding in range(1, block_size + 1):
        index = block_size - padding
        modified = bytearray(block_size)
        for position in range(index + 1, block_size):
            modified[position] = intermediate[position] ^ padding
        for guess in range(256):
            modified[index] = guess
            if _check_oracle_hit(oracle, modified, block, index, block_size):
                intermediate[index] = guess ^ padding
                break
        else:
            raise RuntimeError(f"no padding-oracle candidate for byte {index}")
    return bytes(intermediate)


def padding_oracle_decrypt_block(
    oracle: PaddingOracle,
    previous: bytes,
    block: bytes,
    block_size: int = 16,
) -> bytes:
    """Decrypt one CBC block using its real preceding block or IV."""
    if len(previous) != block_size:
        raise ValueError("previous block has the wrong size")
    intermediate = recover_cbc_intermediate(oracle, block, block_size)
    return xor_bytes(intermediate, previous)


def padding_oracle_decrypt(
    oracle: PaddingOracle,
    ciphertext: bytes,
    iv: bytes,
    block_size: int = 16,
    unpad: bool = False,
) -> bytes:
    """Decrypt CBC ciphertext through a padding oracle without the key."""
    if len(iv) != block_size or not ciphertext or len(ciphertext) % block_size:
        raise ValueError("invalid IV or CBC ciphertext")
    plaintext = bytearray()
    previous = iv
    for block in blocks(ciphertext, block_size, require_full=True):
        plaintext.extend(padding_oracle_decrypt_block(oracle, previous, block, block_size))
        previous = block
    result = bytes(plaintext)
    return pkcs7_unpad(result, block_size) if unpad else result


def padding_oracle_encrypt(
    oracle: PaddingOracle,
    plaintext: bytes,
    block_size: int = 16,
    pad: bool = True,
    final_block: bytes | None = None,
) -> tuple[bytes, bytes]:
    """Forge ``(iv, ciphertext)`` for chosen plaintext through a padding oracle.

    This constructs CBC blocks backwards. ``final_block`` can be fixed for
    reproducible exercises; otherwise a single deterministic nonzero block is
    used so the function remains dependency free.
    """
    data = pkcs7_pad(plaintext, block_size) if pad else plaintext
    if not data or len(data) % block_size:
        raise ValueError("plaintext must be nonempty and block aligned")
    current = final_block or bytes([0xA5]) * block_size
    if len(current) != block_size:
        raise ValueError("final block has the wrong size")
    chain = current
    desired_blocks = list(blocks(data, block_size, require_full=True))
    for desired in reversed(desired_blocks):
        intermediate = recover_cbc_intermediate(oracle, current, block_size)
        previous = xor_bytes(intermediate, desired)
        chain = previous + chain
        current = previous
    return chain[:block_size], chain[block_size:]
