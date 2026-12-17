"""Bounded socket, boolean-oracle, and timing-oracle helpers."""

from __future__ import annotations

import socket
import statistics
import time
from collections.abc import Callable
from dataclasses import dataclass


class LineConnection:
    """A timeout-enforced TCP connection with bounded receive operations."""

    def __init__(self, host: str, port: int, timeout: float = 5.0, max_buffer: int = 1 << 20):
        if timeout <= 0 or max_buffer <= 0:
            raise ValueError("timeout and buffer limit must be positive")
        self.socket = socket.create_connection((host, port), timeout=timeout)
        self.socket.settimeout(timeout)
        self.buffer = b""
        self.max_buffer = max_buffer

    def close(self) -> None:
        self.socket.close()

    def __enter__(self) -> "LineConnection":
        return self

    def __exit__(self, *_args) -> None:
        self.close()

    def send(self, data: bytes) -> None:
        self.socket.sendall(data)

    def send_line(self, data: bytes | str, ending: bytes = b"\n") -> None:
        raw = data.encode() if isinstance(data, str) else data
        self.send(raw + ending)

    def receive_until(self, marker: bytes) -> bytes:
        """Read through a marker without unbounded buffering."""
        while marker not in self.buffer:
            if len(self.buffer) >= self.max_buffer:
                raise ValueError("receive buffer limit exceeded")
            chunk = self.socket.recv(min(65536, self.max_buffer - len(self.buffer)))
            if not chunk:
                raise ConnectionError("peer closed before marker")
            self.buffer += chunk
        end = self.buffer.index(marker) + len(marker)
        output, self.buffer = self.buffer[:end], self.buffer[end:]
        return output

    def receive_line(self, ending: bytes = b"\n") -> bytes:
        return self.receive_until(ending)

    def receive_exact(self, length: int) -> bytes:
        """Receive exactly a nonnegative number of bytes."""
        if length < 0 or length > self.max_buffer:
            raise ValueError("invalid receive length")
        while len(self.buffer) < length:
            chunk = self.socket.recv(min(65536, self.max_buffer - len(self.buffer)))
            if not chunk:
                raise ConnectionError("peer closed during receive")
            self.buffer += chunk
        output, self.buffer = self.buffer[:length], self.buffer[length:]
        return output


@dataclass(frozen=True)
class TimingGuess:
    """One selected prefix and its robust timing measurements."""

    prefix: bytes
    median_seconds: float
    samples: tuple[float, ...]


def recover_timing_prefix(
    measure: Callable[[bytes], float],
    length: int,
    alphabet: bytes = b"0123456789abcdef",
    samples: int = 3,
    template: Callable[[bytes], bytes] | None = None,
    progress: Callable[[TimingGuess], None] | None = None,
) -> bytes:
    """Recover a prefix using median response time and bounded candidates.

    ``measure`` receives a complete candidate and returns elapsed seconds. The
    optional ``template`` pads or otherwise wraps the known prefix. An optional
    progress callback makes long lab runs observable without hiding failures.
    """
    if length < 0 or samples <= 0 or not alphabet:
        raise ValueError("invalid timing-oracle parameters")
    make_candidate = template or (lambda prefix: prefix)
    prefix = b""
    for _position in range(length):
        guesses = []
        for value in alphabet:
            candidate = make_candidate(prefix + bytes([value]))
            measurements = tuple(measure(candidate) for _ in range(samples))
            if any(not 0 <= value < float("inf") for value in measurements):
                raise ValueError("timing oracle returned an invalid duration")
            guesses.append((statistics.median(measurements), value, measurements))
        best_time, best_value, best_samples = max(guesses)
        prefix += bytes([best_value])
        if progress:
            progress(TimingGuess(prefix, best_time, best_samples))
    return prefix


def timed_call(function: Callable[[], object]) -> float:
    """Return a callable's elapsed wall time, propagating its exceptions."""
    start = time.perf_counter()
    function()
    return time.perf_counter() - start


def recover_boolean_bytes(
    query: Callable[[int, int], bool],
    length: int,
    alphabet: bytes = bytes(range(32, 127)),
) -> bytes:
    """Recover bytes when a lab oracle confirms each candidate at each offset.

    ``query(offset, candidate_byte)`` must answer whether that exact byte is
    correct. This deliberately simple contract avoids embedding target-specific
    SQL or HTTP syntax into a general-purpose oracle primitive.
    """
    if length < 0 or not alphabet:
        raise ValueError("invalid boolean-oracle parameters")
    output = bytearray()
    for offset in range(length):
        for candidate in alphabet:
            if query(offset, candidate):
                output.append(candidate)
                break
        else:
            raise ValueError(f"no candidate accepted at offset {offset}")
    return bytes(output)
