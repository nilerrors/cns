"""Encoding, scoring, and parsing helpers shared by the final toolkit."""

from __future__ import annotations

import base64
import binascii
import math
import re
from pathlib import Path
from typing import Iterable

FLAG_RE = re.compile(rb"[A-Za-z][A-Za-z0-9_-]{1,31}\{[^}\r\n]{1,512}\}")
PRINTABLE = frozenset(range(32, 127)) | {9, 10, 13}


def as_bytes(value: bytes | bytearray | memoryview | str, encoding: str = "utf-8") -> bytes:
    """Convert text or a bytes-like object to bytes without guessing encodings."""
    if isinstance(value, str):
        return value.encode(encoding)
    return bytes(value)


def parse_int(value: int | str) -> int:
    """Parse an integer written in decimal, 0x hexadecimal, or 0b binary."""
    if isinstance(value, int):
        return value
    cleaned = value.strip().replace("_", "").replace(" ", "")
    if cleaned.lower().startswith("0x"):
        return int(cleaned, 16)
    if cleaned.lower().startswith("0b"):
        return int(cleaned, 2)
    return int(cleaned, 10)


def long_to_bytes(value: int, length: int | None = None) -> bytes:
    """Convert a nonnegative big-endian integer to bytes."""
    if value < 0:
        raise ValueError("cannot convert a negative integer")
    needed = max(1, (value.bit_length() + 7) // 8)
    size = needed if length is None else length
    if size < needed:
        raise ValueError(f"integer needs {needed} bytes, not {size}")
    return value.to_bytes(size, "big")


def bytes_to_long(value: bytes | bytearray | memoryview) -> int:
    """Convert big-endian bytes to an integer."""
    return int.from_bytes(value, "big")


def clean_hex(value: str) -> str:
    """Remove common presentation syntax from a hexadecimal byte string."""
    cleaned = value.strip()
    if cleaned.lower().startswith("0x"):
        cleaned = cleaned[2:]
    cleaned = re.sub(r"[\s:_-]", "", cleaned)
    if len(cleaned) % 2 or not re.fullmatch(r"[0-9a-fA-F]*", cleaned):
        raise ValueError("not an even-length hexadecimal byte string")
    return cleaned


def parse_bytes(value: bytes | bytearray | memoryview | str, fmt: str = "auto") -> bytes:
    """Parse raw, hex, base64, or integer text.

    Auto mode accepts an optional ``hex:``, ``b64:``, or ``raw:`` prefix. It
    otherwise recognizes unambiguous hex and padded base64, then falls back to
    UTF-8. Use an explicit format for ambiguous strings such as ``deadbeef``.
    """
    if not isinstance(value, str):
        return bytes(value)
    if fmt == "raw":
        return value.encode()
    if fmt == "hex":
        return bytes.fromhex(clean_hex(value))
    if fmt in {"b64", "base64"}:
        compact = "".join(value.split())
        return base64.b64decode(compact, validate=True)
    if fmt in {"int", "integer"}:
        return long_to_bytes(parse_int(value))
    if fmt != "auto":
        raise ValueError(f"unknown byte format: {fmt}")

    stripped = value.strip()
    prefix, separator, rest = stripped.partition(":")
    if separator:
        if prefix.lower() == "hex":
            return parse_bytes(rest, "hex")
        if prefix.lower() in {"b64", "base64"}:
            return parse_bytes(rest, "b64")
        if prefix.lower() == "raw":
            return rest.encode()
    try:
        if stripped and len(re.sub(r"[\s:_-]", "", stripped.removeprefix("0x"))) % 2 == 0:
            return bytes.fromhex(clean_hex(stripped))
    except ValueError:
        pass
    compact = "".join(stripped.split())
    if compact and len(compact) % 4 == 0 and re.fullmatch(r"[A-Za-z0-9+/]*={0,2}", compact):
        try:
            decoded = base64.b64decode(compact, validate=True)
            if base64.b64encode(decoded).decode().rstrip("=") == compact.rstrip("="):
                return decoded
        except (ValueError, binascii.Error):
            pass
    return value.encode()


def load_bytes(path: str | Path, fmt: str = "raw") -> bytes:
    """Load bytes from a file, optionally decoding hex or base64 text."""
    data = Path(path).read_bytes()
    if fmt == "raw":
        return data
    return parse_bytes(data.decode().strip(), fmt)


def save_bytes(path: str | Path, data: bytes, fmt: str = "raw") -> None:
    """Write bytes as raw data, hexadecimal text, or base64 text."""
    if fmt == "raw":
        output = data
    elif fmt == "hex":
        output = data.hex().encode() + b"\n"
    elif fmt in {"b64", "base64"}:
        output = base64.b64encode(data) + b"\n"
    else:
        raise ValueError(f"unknown output format: {fmt}")
    Path(path).write_bytes(output)


def xor_bytes(left: bytes, right: bytes) -> bytes:
    """XOR equal-length byte strings."""
    if len(left) != len(right):
        raise ValueError(f"length mismatch: {len(left)} != {len(right)}")
    return bytes(a ^ b for a, b in zip(left, right))


def xor_repeating(data: bytes, key: bytes) -> bytes:
    """XOR data with a nonempty repeating key."""
    if not key:
        raise ValueError("key must not be empty")
    return bytes(value ^ key[index % len(key)] for index, value in enumerate(data))


def blocks(data: bytes, size: int = 16, require_full: bool = False) -> Iterable[bytes]:
    """Yield consecutive blocks."""
    if size <= 0:
        raise ValueError("block size must be positive")
    if require_full and len(data) % size:
        raise ValueError("data length is not a multiple of the block size")
    for offset in range(0, len(data), size):
        block = data[offset : offset + size]
        if not require_full or len(block) == size:
            yield block


def printable_ratio(data: bytes) -> float:
    """Return the fraction of bytes normally safe to display as text."""
    if not data:
        return 0.0
    return sum(byte in PRINTABLE for byte in data) / len(data)


def find_flags(data: bytes | str) -> list[str]:
    """Return unique flag-shaped strings in their original order."""
    raw = as_bytes(data, "latin-1") if isinstance(data, str) else data
    seen: set[bytes] = set()
    output: list[str] = []
    for match in FLAG_RE.finditer(raw):
        token = match.group()
        if token not in seen:
            seen.add(token)
            output.append(token.decode("latin-1"))
    return output


def shannon_entropy(data: bytes) -> float:
    """Calculate Shannon entropy in bits per byte."""
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in counts if count)
