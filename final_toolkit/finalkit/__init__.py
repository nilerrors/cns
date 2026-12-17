"""Prepared, offline-first helpers for the CNS final hacking session.

The package contains teaching and CTF primitives. Network-capable drivers are
intended only for the course challenges or an explicitly authorized local lab.
"""

from .common import (
    bytes_to_long,
    find_flags,
    long_to_bytes,
    parse_bytes,
    parse_int,
    xor_bytes,
)

__all__ = [
    "bytes_to_long",
    "find_flags",
    "long_to_bytes",
    "parse_bytes",
    "parse_int",
    "xor_bytes",
]

__version__ = "1.0.0"
