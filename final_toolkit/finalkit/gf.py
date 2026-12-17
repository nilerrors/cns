"""Finite-field arithmetic from the course homework and AES slides."""

from __future__ import annotations


def poly_degree(value: int) -> int:
    """Return the degree of a GF(2) polynomial, or -1 for zero."""
    return value.bit_length() - 1


def poly_mul(left: int, right: int) -> int:
    """Multiply two polynomials whose coefficients are in GF(2)."""
    result = 0
    while right:
        if right & 1:
            result ^= left
        left <<= 1
        right >>= 1
    return result


def poly_divmod(dividend: int, divisor: int) -> tuple[int, int]:
    """Divide GF(2) polynomials and return quotient and remainder."""
    if divisor == 0:
        raise ValueError("polynomial division by zero")
    quotient = 0
    remainder = dividend
    while remainder and poly_degree(remainder) >= poly_degree(divisor):
        shift = poly_degree(remainder) - poly_degree(divisor)
        quotient ^= 1 << shift
        remainder ^= divisor << shift
    return quotient, remainder


def poly_mod(value: int, modulus: int) -> int:
    """Reduce a GF(2) polynomial modulo another polynomial."""
    return poly_divmod(value, modulus)[1]


def poly_gcd(left: int, right: int) -> int:
    """Greatest common divisor of two GF(2) polynomials."""
    while right:
        left, right = right, poly_mod(left, right)
    return left


def poly_egcd(left: int, right: int) -> tuple[int, int, int]:
    """Return `g, a, b` with `a*left + b*right = g` over GF(2)."""
    old_r, remainder = left, right
    old_a, a = 1, 0
    old_b, b = 0, 1
    while remainder:
        quotient, next_remainder = poly_divmod(old_r, remainder)
        old_r, remainder = remainder, next_remainder
        old_a, a = a, old_a ^ poly_mul(quotient, a)
        old_b, b = b, old_b ^ poly_mul(quotient, b)
    return old_r, old_a, old_b


def poly_inverse(value: int, modulus: int) -> int:
    """Invert a nonzero polynomial modulo an irreducible polynomial."""
    divisor, inverse, _ = poly_egcd(value, modulus)
    if divisor != 1:
        raise ValueError("polynomial is not invertible modulo this modulus")
    return poly_mod(inverse, modulus)


def poly_pow(value: int, exponent: int, modulus: int) -> int:
    """Modular exponentiation over GF(2) polynomials."""
    if exponent < 0:
        return poly_pow(poly_inverse(value, modulus), -exponent, modulus)
    result = 1
    value = poly_mod(value, modulus)
    while exponent:
        if exponent & 1:
            result = poly_mod(poly_mul(result, value), modulus)
        value = poly_mod(poly_mul(value, value), modulus)
        exponent >>= 1
    return result


def gf256_mul(left: int, right: int, modulus: int = 0x11B) -> int:
    """Multiply two AES finite-field bytes modulo x^8+x^4+x^3+x+1."""
    if not 0 <= left <= 0xFF or not 0 <= right <= 0xFF:
        raise ValueError("GF(2^8) elements must be bytes")
    return poly_mod(poly_mul(left, right), modulus)


def gf256_inverse(value: int, modulus: int = 0x11B) -> int:
    """Invert a nonzero AES finite-field byte."""
    if not 0 < value <= 0xFF:
        raise ValueError("GF(2^8) inverse needs a nonzero byte")
    return poly_inverse(value, modulus)


def xtime(value: int) -> int:
    """AES multiplication by x, also written as multiplication by 0x02."""
    if not 0 <= value <= 0xFF:
        raise ValueError("xtime input must be a byte")
    return ((value << 1) ^ (0x1B if value & 0x80 else 0)) & 0xFF


def aes_mix_column(column: bytes) -> bytes:
    """Apply the AES MixColumns matrix to one four-byte column."""
    if len(column) != 4:
        raise ValueError("MixColumns operates on four bytes")
    a, b, c, d = column
    return bytes([
        gf256_mul(a, 2) ^ gf256_mul(b, 3) ^ c ^ d,
        a ^ gf256_mul(b, 2) ^ gf256_mul(c, 3) ^ d,
        a ^ b ^ gf256_mul(c, 2) ^ gf256_mul(d, 3),
        gf256_mul(a, 3) ^ b ^ c ^ gf256_mul(d, 2),
    ])
