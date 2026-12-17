"""JWT, base64url, and JSON parser-differential helpers."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class DecodedJWT:
    """The parsed token plus its exact signature input."""

    header: dict[str, Any]
    payload: dict[str, Any]
    signature: bytes
    signing_input: bytes


def b64url_decode(value: str) -> bytes:
    """Strictly decode unpadded or padded base64url text."""
    if not re.fullmatch(r"[A-Za-z0-9_-]*={0,2}", value):
        raise ValueError("invalid base64url characters")
    compact = value.rstrip("=")
    try:
        decoded = base64.urlsafe_b64decode(compact + "=" * (-len(compact) % 4))
    except ValueError as error:
        raise ValueError("invalid base64url") from error
    if b64url_encode(decoded) != compact:
        raise ValueError("non-canonical base64url")
    return decoded


def b64url_encode(data: bytes) -> str:
    """Encode bytes as unpadded base64url."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def compact_json(value: Any) -> bytes:
    """Serialize compact UTF-8 JSON without insignificant whitespace."""
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def jwt_decode(token: str) -> DecodedJWT:
    """Decode a JWT without implying that its signature is valid."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("a JWT has exactly three parts")
    header = json.loads(b64url_decode(parts[0]))
    payload = json.loads(b64url_decode(parts[1]))
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise ValueError("JWT header and payload must be JSON objects")
    return DecodedJWT(
        header,
        payload,
        b64url_decode(parts[2]),
        (parts[0] + "." + parts[1]).encode("ascii"),
    )


def jwt_encode(payload: dict[str, Any], header: dict[str, Any], signature: bytes = b"") -> str:
    """Encode exact compact header and payload segments with a supplied tag."""
    return b64url_encode(compact_json(header)) + "." + b64url_encode(compact_json(payload)) + "." + b64url_encode(signature)


def jwt_alg_none(payload: dict[str, Any], variant: str = "none") -> str:
    """Build an alg=none test token; use only against an authorized lab."""
    if variant.lower() != "none":
        raise ValueError("alg none variant must be a capitalization of 'none'")
    return jwt_encode(payload, {"alg": variant, "typ": "JWT"}, b"")


def jwt_hs256(payload: dict[str, Any], key: bytes, header: dict[str, Any] | None = None) -> str:
    """Sign a token with HMAC-SHA256."""
    actual_header = {"alg": "HS256", "typ": "JWT"} if header is None else header
    if actual_header.get("alg") != "HS256":
        raise ValueError("HS256 header must declare HS256")
    unsigned = jwt_encode(payload, actual_header)
    signature = hmac.new(key, unsigned.rstrip(".").encode("ascii"), hashlib.sha256).digest()
    return unsigned + b64url_encode(signature)


def jwt_hs256_verify(token: str, key: bytes) -> bool:
    """Verify HS256 and reject tokens that declare a different algorithm."""
    decoded = jwt_decode(token)
    if decoded.header.get("alg") != "HS256":
        return False
    expected = hmac.new(key, decoded.signing_input, hashlib.sha256).digest()
    return hmac.compare_digest(decoded.signature, expected)


def jwt_public_key_hs256_confusion(payload: dict[str, Any], public_key_pem: bytes) -> str:
    """Create the RS256-to-HS256 confusion test described in the course."""
    return jwt_hs256(payload, public_key_pem, {"alg": "HS256", "typ": "JWT"})


def duplicate_key_json(pairs: list[tuple[str, Any]]) -> bytes:
    """Serialize duplicate object keys for first-wins/last-wins parser tests."""
    encoded = [compact_json(key) + b":" + compact_json(value) for key, value in pairs]
    return b"{" + b",".join(encoded) + b"}"


def json_key_orders(data: bytes) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return last-wins normal parsing and first-wins parsing of one JSON object."""
    pairs = json.loads(data, object_pairs_hook=lambda items: items)
    if not isinstance(pairs, list) or any(not isinstance(pair, tuple) or len(pair) != 2 for pair in pairs):
        raise ValueError("top-level JSON value is not an object")
    first = {}
    last = {}
    for key, value in pairs:
        first.setdefault(key, value)
        last[key] = value
    return first, last


def decode_three_part_token(token: str) -> tuple[dict[str, Any], bytes, bytes]:
    """Decode the course's `header.blob.tag` bearer-token format."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("expected header.blob.tag")
    header = json.loads(b64url_decode(parts[0]))
    if not isinstance(header, dict):
        raise ValueError("token header must be an object")
    return header, b64url_decode(parts[1]), b64url_decode(parts[2])
