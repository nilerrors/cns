"""Classical cipher and repeated-key XOR analysis helpers."""

from __future__ import annotations

import math
import string
from dataclasses import dataclass

from .common import printable_ratio, xor_bytes, xor_repeating

ENGLISH_FREQUENCIES = {
    "a": 0.08167,
    "b": 0.01492,
    "c": 0.02782,
    "d": 0.04253,
    "e": 0.12702,
    "f": 0.02228,
    "g": 0.02015,
    "h": 0.06094,
    "i": 0.06966,
    "j": 0.00153,
    "k": 0.00772,
    "l": 0.04025,
    "m": 0.02406,
    "n": 0.06749,
    "o": 0.07507,
    "p": 0.01929,
    "q": 0.00095,
    "r": 0.05987,
    "s": 0.06327,
    "t": 0.09056,
    "u": 0.02758,
    "v": 0.00978,
    "w": 0.02360,
    "x": 0.00150,
    "y": 0.01974,
    "z": 0.00074,
}
COMMON_WORDS = (
    " the ",
    " and ",
    " that ",
    " this ",
    " flag",
    "cns{",
    "crypto{",
    " to ",
    " of ",
    " is ",
)


@dataclass(frozen=True)
class ScoredText:
    """A ranked decryption candidate. Higher scores are more plausible."""

    score: float
    plaintext: bytes
    key: bytes | int


def english_score(data: bytes) -> float:
    """Score English-like text; useful for ranking, not for proving correctness.

    Byte log frequencies work on short transposed columns as well as full text,
    unlike word-only scoring or a strict chi-square test on tiny samples.
    """
    if not data:
        return -math.inf
    probabilities = dict(ENGLISH_FREQUENCIES)
    probabilities.update({
        " ": 0.18,
        "\n": 0.008,
        "\r": 0.002,
        "\t": 0.002,
        ".": 0.008,
        ",": 0.008,
        "'": 0.004,
        '"': 0.003,
        "-": 0.003,
        "_": 0.002,
        ":": 0.002,
        ";": 0.002,
        "?": 0.002,
        "!": 0.002,
        "{": 0.001,
        "}": 0.001,
        "(": 0.002,
        ")": 0.002,
        "/": 0.002,
        "=": 0.002,
    })
    for digit in string.digits:
        probabilities[digit] = 0.003
    text = data.decode("latin-1")
    lowered = text.lower()
    log_score = sum(math.log(probabilities.get(char, 0.0002)) for char in lowered) / len(data)
    word_bonus = sum(lowered.count(word) * 0.7 for word in COMMON_WORDS)
    return log_score + 2.0 * printable_ratio(data) + word_bonus


def _rank(candidates: list[ScoredText], limit: int | None) -> list[ScoredText]:
    candidates.sort(key=lambda item: item.score, reverse=True)
    return candidates if limit is None else candidates[:limit]


def caesar(data: str, shift: int) -> str:
    """Shift ASCII letters while preserving case and all other characters."""
    output = []
    for char in data:
        if "a" <= char <= "z":
            output.append(chr((ord(char) - ord("a") + shift) % 26 + ord("a")))
        elif "A" <= char <= "Z":
            output.append(chr((ord(char) - ord("A") + shift) % 26 + ord("A")))
        else:
            output.append(char)
    return "".join(output)


def crack_caesar(data: str | bytes, limit: int = 5) -> list[ScoredText]:
    """Rank all 26 Caesar shifts."""
    raw = data.encode("latin-1") if isinstance(data, str) else data
    return _rank(
        [ScoredText(english_score(caesar(raw.decode("latin-1"), shift).encode("latin-1")),
                    caesar(raw.decode("latin-1"), shift).encode("latin-1"), shift)
         for shift in range(26)],
        limit,
    )


def atbash(data: str) -> str:
    """Apply the Atbash substitution to ASCII letters."""
    output = []
    for char in data:
        if "a" <= char <= "z":
            output.append(chr(ord("z") - (ord(char) - ord("a"))))
        elif "A" <= char <= "Z":
            output.append(chr(ord("Z") - (ord(char) - ord("A"))))
        else:
            output.append(char)
    return "".join(output)


def single_byte_xor(data: bytes, key: int) -> bytes:
    """XOR every byte with one key byte."""
    if not 0 <= key <= 255:
        raise ValueError("single-byte XOR key must be in range(256)")
    return bytes(byte ^ key for byte in data)


def crack_single_byte_xor(data: bytes, limit: int = 5) -> list[ScoredText]:
    """Rank all 256 single-byte XOR keys using text heuristics."""
    candidates = []
    for key in range(256):
        plaintext = single_byte_xor(data, key)
        candidates.append(ScoredText(english_score(plaintext), plaintext, key))
    return _rank(candidates, limit)


def hamming_distance(left: bytes, right: bytes) -> int:
    """Count differing bits between equal-length strings."""
    return sum((byte ^ other).bit_count() for byte, other in zip(*_equal_pair(left, right)))


def _equal_pair(left: bytes, right: bytes) -> tuple[bytes, bytes]:
    if len(left) != len(right):
        raise ValueError("length mismatch")
    return left, right


def guess_xor_key_sizes(
    data: bytes,
    minimum: int = 2,
    maximum: int = 40,
    samples: int = 8,
    limit: int = 5,
) -> list[tuple[float, int]]:
    """Rank repeating-XOR key sizes by normalized pairwise Hamming distance."""
    if minimum <= 0 or maximum < minimum:
        raise ValueError("invalid key-size range")
    ranked = []
    for size in range(minimum, maximum + 1):
        chunks = [data[offset : offset + size] for offset in range(0, len(data), size)]
        chunks = [chunk for chunk in chunks if len(chunk) == size][:samples]
        if len(chunks) < 2:
            break
        distances = []
        for index, left in enumerate(chunks):
            for right in chunks[index + 1 :]:
                distances.append(hamming_distance(left, right) / size)
        ranked.append((sum(distances) / len(distances), size))
    ranked.sort()
    return ranked[:limit]


def crack_repeating_xor(
    data: bytes,
    minimum: int = 2,
    maximum: int = 40,
    key_sizes: list[int] | None = None,
    candidates_per_size: int = 5,
    limit: int = 5,
) -> list[ScoredText]:
    """Recover repeating-XOR keys by solving transposed single-byte columns."""
    sizes = key_sizes or [size for _, size in guess_xor_key_sizes(
        data, minimum, maximum, limit=candidates_per_size
    )]
    candidates = []
    for size in sizes:
        if size <= 0 or size > len(data):
            continue
        key = bytes(
            crack_single_byte_xor(data[offset::size], limit=1)[0].key
            for offset in range(size)
        )
        plaintext = xor_repeating(data, key)
        candidates.append(ScoredText(english_score(plaintext), plaintext, key))
    return _rank(candidates, limit)


def index_of_coincidence(data: bytes | str) -> float:
    """Calculate the probability that two random letters are equal."""
    raw = data.encode() if isinstance(data, str) else data
    letters = [byte | 32 for byte in raw if 65 <= byte <= 90 or 97 <= byte <= 122]
    total = len(letters)
    if total < 2:
        return 0.0
    counts = {letter: letters.count(letter) for letter in set(letters)}
    return sum(count * (count - 1) for count in counts.values()) / (total * (total - 1))


def vigenere(data: str, key: str, decrypt: bool = False) -> str:
    """Encrypt or decrypt ASCII letters with a Vigenere key."""
    cleaned_key = [ord(char.lower()) - ord("a") for char in key if char.isascii() and char.isalpha()]
    if not cleaned_key:
        raise ValueError("Vigenere key needs at least one ASCII letter")
    output = []
    position = 0
    for char in data:
        if char.isascii() and char.isalpha():
            shift = cleaned_key[position % len(cleaned_key)]
            output.append(caesar(char, -shift if decrypt else shift))
            position += 1
        else:
            output.append(char)
    return "".join(output)


def _chi_square_letters(data: bytes) -> float:
    letters = [chr(byte | 32) for byte in data if 65 <= byte <= 90 or 97 <= byte <= 122]
    if not letters:
        return math.inf
    total = len(letters)
    return sum(
        (letters.count(char) - total * frequency) ** 2 / (total * frequency)
        for char, frequency in ENGLISH_FREQUENCIES.items()
    )


def crack_vigenere(data: str | bytes, minimum: int = 1, maximum: int = 20, limit: int = 5) -> list[ScoredText]:
    """Rank Vigenere keys using coincidence and per-column frequency analysis."""
    text = data.decode("latin-1") if isinstance(data, bytes) else data
    letters = bytes(ord(char) for char in text if char.isascii() and char.isalpha())
    key_sizes = range(minimum, maximum + 1)
    coincidence_ranked = sorted(
        key_sizes,
        key=lambda size: abs(
            sum(index_of_coincidence(letters[offset::size]) for offset in range(size)) / size
            - 0.066
        ),
    )
    candidates = []
    for size in coincidence_ranked[: min(10, len(coincidence_ranked))]:
        shifts = []
        for offset in range(size):
            column = letters[offset::size]
            shifts.append(min(range(26), key=lambda shift: _chi_square_letters(caesar(
                column.decode("latin-1"), -shift
            ).encode("latin-1"))))
        key = "".join(chr(ord("a") + shift) for shift in shifts)
        plaintext = vigenere(text, key, decrypt=True).encode("latin-1")
        candidates.append(ScoredText(english_score(plaintext), plaintext, key.encode()))
    return _rank(candidates, limit)


def crib_drag(left: bytes, right: bytes, crib: bytes | str) -> list[tuple[int, bytes]]:
    """Try a known word at every position in two same-keystream ciphertexts.

    Each hit is ``(offset, candidate_fragment_of_other_message)``. Hits are only
    filtered for printable text, so a human should inspect all results.
    """
    known = crib.encode() if isinstance(crib, str) else crib
    if not known:
        raise ValueError("crib must not be empty")
    combined = xor_bytes(left, right)
    hits = []
    for offset in range(max(0, len(combined) - len(known) + 1)):
        fragment = xor_bytes(combined[offset : offset + len(known)], known)
        if printable_ratio(fragment) == 1.0:
            hits.append((offset, fragment))
    return hits
