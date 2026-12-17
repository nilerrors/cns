"""Reversible course primitives: custom hashes, rotors, and a weak LCG."""

from __future__ import annotations

import string


def rol8(value: int, amount: int) -> int:
    """Rotate one byte left."""
    amount &= 7
    return ((value << amount) | (value >> ((8 - amount) & 7))) & 0xFF


def ror8(value: int, amount: int) -> int:
    """Rotate one byte right."""
    return rol8(value, -amount)


def better_hash(message: bytes) -> bytes:
    """The reversible `better_hash` exercise transformation."""
    state = bytearray(message)
    for round_number in range(8):
        for index in range(len(state)):
            state[index] ^= (round_number * 41 + index * 17) & 0xFF
            state[index] = rol8(state[index], (round_number + index) & 7)
        for index in range(1, len(state)):
            state[index] ^= state[index - 1]
        state = state[1:] + state[:1]
    return bytes(state)


def invert_better_hash(digest: bytes) -> bytes:
    """Invert every round of `better_hash` to recover the original bytes."""
    state = bytearray(digest)
    for round_number in range(7, -1, -1):
        state = state[-1:] + state[:-1]
        for index in range(len(state) - 1, 0, -1):
            state[index] ^= state[index - 1]
        for index in range(len(state) - 1, -1, -1):
            state[index] = ror8(state[index], (round_number + index) & 7)
            state[index] ^= (round_number * 41 + index * 17) & 0xFF
    return bytes(state)


def betterer_hash(message: bytes) -> bytes:
    """The reversible `bettererhash` exercise transformation."""
    state = bytearray(message)
    for round_number in range(8):
        for index in range(len(state)):
            value = state[index] ^ ((round_number * 23 + index * 17) & 0xFF)
            value = rol8(value, (round_number ^ index) & 7)
            state[index] = (value + (round_number + 1) * (index + 3)) & 0xFF
        for index in range(1, len(state)):
            state[index] ^= rol8(state[index - 1], index & 7)
    return bytes(state)


def invert_betterer_hash(digest: bytes) -> bytes:
    """Invert `bettererhash`, reversing diffusion before each byte transform."""
    state = bytearray(digest)
    for round_number in range(7, -1, -1):
        for index in range(len(state) - 1, 0, -1):
            state[index] ^= rol8(state[index - 1], index & 7)
        for index in range(len(state) - 1, -1, -1):
            state[index] = (state[index] - (round_number + 1) * (index + 3)) & 0xFF
            state[index] = ror8(state[index], (round_number ^ index) & 7)
            state[index] ^= (round_number * 23 + index * 17) & 0xFF
    return bytes(state)


class RotorMachine:
    """The course's three-rotor machine with pre-step and odometer carry."""

    def __init__(self, rotors: list[str], alphabet: str = string.ascii_uppercase):
        if not rotors or any(sorted(rotor) != sorted(alphabet) for rotor in rotors):
            raise ValueError("each rotor must be a permutation of the alphabet")
        self.rotors = rotors
        self.alphabet = alphabet
        self.positions = [0] * len(rotors)

    def reset(self, positions: list[int] | None = None) -> None:
        """Set all rotor offsets, normally to zero."""
        if positions is not None and len(positions) != len(self.rotors):
            raise ValueError("one position is required per rotor")
        self.positions = [0] * len(self.rotors) if positions is None else [value % len(self.alphabet) for value in positions]

    def _step(self) -> None:
        for index in range(len(self.rotors)):
            self.positions[index] = (self.positions[index] + 1) % len(self.alphabet)
            if self.positions[index]:
                break

    def crypt(self, text: str, decrypt: bool = False) -> str:
        """Encrypt or decrypt uppercase letters while preserving other text."""
        output = []
        for char in text:
            if char not in self.alphabet:
                output.append(char)
                continue
            self._step()
            value = char
            sequence = reversed(range(len(self.rotors))) if decrypt else range(len(self.rotors))
            for index in sequence:
                rotor = self.rotors[index]
                position = self.positions[index]
                if decrypt:
                    rotor_index = (rotor.index(value) - position) % len(self.alphabet)
                    value = self.alphabet[rotor_index]
                else:
                    alphabet_index = (self.alphabet.index(value) + position) % len(self.alphabet)
                    value = rotor[alphabet_index]
            output.append(value)
        return "".join(output)


def lcg_next(state: int, multiplier: int = 1103515245, increment: int = 12345, modulus: int = 2**31) -> int:
    """Advance a linear congruential generator once."""
    return (multiplier * state + increment) % modulus


def lcg_previous(state: int, multiplier: int = 1103515245, increment: int = 12345, modulus: int = 2**31) -> int:
    """Reverse one full-period LCG step."""
    return pow(multiplier, -1, modulus) * (state - increment) % modulus


def lcg_keystream(seed: int, length: int, multiplier: int = 1103515245, increment: int = 12345, modulus: int = 2**31) -> bytes:
    """Generate the exercise's high-middle byte after each LCG transition."""
    state = seed
    output = bytearray()
    for _ in range(length):
        state = lcg_next(state, multiplier, increment, modulus)
        output.append((state >> 16) & 0xFF)
    return bytes(output)


def recover_lcg_seed_from_bytes(
    observed: bytes,
    multiplier: int = 1103515245,
    increment: int = 12345,
    state_bits: int = 31,
    max_candidates: int = 1 << 24,
) -> int:
    """Recover the exercise seed from at least two consecutive output bytes.

    The unknown high and low bits are exhaustively enumerated with a hard cap.
    High state bits above the observed output window can remain indistinguishable;
    the returned representative still generates the identical decryption stream.
    """
    if len(observed) < 2:
        raise ValueError("at least two observed bytes are required")
    if state_bits <= 24 or state_bits > 32:
        raise ValueError("this recovery layout expects 24 < state_bits <= 32")
    modulus = 1 << state_bits
    high_bits = state_bits - 24
    total = (1 << high_bits) * (1 << 16)
    if total > max_candidates:
        raise ValueError(f"recovery needs {total} candidates, above the configured cap")
    tested = 0
    for high in range(1 << high_bits):
        for low in range(1 << 16):
            tested += 1
            state = (high << 24) | (observed[0] << 16) | low
            initial_state = state
            valid = True
            for expected in observed:
                if (state >> 16) & 0xFF != expected:
                    valid = False
                    break
                state = lcg_next(state, multiplier, increment, modulus)
            if valid:
                seed = lcg_previous(initial_state, multiplier, increment, modulus)
                if lcg_keystream(seed, len(observed), multiplier, increment, modulus) == observed:
                    return seed
    raise ValueError(f"no seed found after {tested} candidates")
