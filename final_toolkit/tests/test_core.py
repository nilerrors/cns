from __future__ import annotations

import hashlib
import hmac

import pytest
from Crypto.Cipher import AES

from finalkit import classical, common, hashmac, symmetric


def test_encoding_and_flags():
    assert common.parse_bytes("68690a", "hex") == b"hi\n"
    assert common.parse_bytes("aGk=", "b64") == b"hi"
    assert common.long_to_bytes(0x1234) == b"\x12\x34"
    assert common.bytes_to_long(b"\x12\x34") == 0x1234
    assert common.find_flags(b"xx cns{one} yy cns{two}") == ["cns{one}", "cns{two}"]
    with pytest.raises(ValueError):
        common.xor_bytes(b"a", b"bb")


def test_classical_caesar_and_single_xor():
    encrypted = classical.caesar("Attack at Dawn! cns{test}", 7)
    best = classical.crack_caesar(encrypted)[0]
    assert best.plaintext == b"Attack at Dawn! cns{test}"
    assert best.key == 19

    plaintext = b"This is a sufficiently long English message with the flag cns{xor}."
    encrypted_xor = classical.single_byte_xor(plaintext, 0x42)
    assert classical.crack_single_byte_xor(encrypted_xor)[0].plaintext == plaintext


def test_repeating_xor_and_crib_drag():
    plaintext = (
        b"the quick brown fox jumps over the lazy dog. "
        b"this is a longer repeating message that contains enough english text."
    )
    key = b"ICE"
    encrypted = classical.xor_repeating(plaintext, key)
    assert any(item.plaintext == plaintext for item in classical.crack_repeating_xor(
        encrypted, key_sizes=[3], limit=3
    ))
    other = b"A second message has enough common text for a simple crib drag test!"
    left = classical.xor_repeating(plaintext, b"stream key")
    right = classical.xor_repeating(other, b"stream key")
    assert classical.crib_drag(left[:len(other)], right, b"second message")


def test_vigenere_roundtrip():
    message = "The Vigenere cipher is a method of encrypting alphabetic text."
    key = "LEMON"
    encrypted = classical.vigenere(message, key)
    assert classical.vigenere(encrypted, key, decrypt=True) == message


def test_padding_and_ecb_detection():
    for size in (0, 1, 15, 16, 17, 31, 32):
        padded = symmetric.pkcs7_pad(b"A" * size)
        assert symmetric.pkcs7_unpad(padded) == b"A" * size
    for invalid in (b"", b"A" * 15 + b"\x00", b"A" * 14 + b"\x03\x02"):
        with pytest.raises(ValueError):
            symmetric.pkcs7_unpad(invalid)
    assert symmetric.detect_ecb(b"A" * 16 + b"B" * 16 + b"A" * 16)
    assert not symmetric.detect_ecb(b"A" * 16 + b"B" * 16)


def test_stream_and_cbc_malleability():
    ciphertext = bytes(range(48))
    changed = symmetric.stream_malleate(ciphertext, 16, b"user", b"root")
    delta = common.xor_bytes(ciphertext, changed)
    assert delta == b"\x00" * 16 + common.xor_bytes(b"user", b"root") + b"\x00" * 28
    iv = bytes(range(16))
    new_iv, same_ciphertext = symmetric.cbc_malleate(iv, ciphertext, 0, b"admin=0", b"admin=1")
    assert len(new_iv) == 16 and same_ciphertext == ciphertext
    assert new_iv[:7] == common.xor_bytes(iv[:7], common.xor_bytes(b"admin=0", b"admin=1"))


def test_aes_candidate_search():
    key = b"0123456789abcdef"
    plaintext = symmetric.pkcs7_pad(b"cns{aes}")
    cipher = AES.new(key, AES.MODE_ECB)
    ciphertext = cipher.encrypt(plaintext)
    hits = symmetric.brute_force_aes_ecb(
        [b"wrong key length", b"0000000000000000", key], ciphertext, known_plaintext=plaintext
    )
    assert hits == [symmetric.AESKeyHit(key, plaintext)]


def _oracle_for(key: bytes) -> symmetric.PaddingOracle:
    def oracle(two_blocks: bytes) -> bool:
        previous, block = two_blocks[:16], two_blocks[16:]
        plaintext = common.xor_bytes(AES.new(key, AES.MODE_ECB).decrypt(block), previous)
        try:
            symmetric.pkcs7_unpad(plaintext)
            return True
        except ValueError:
            return False
    return oracle


def test_padding_oracle_decrypt_and_encrypt():
    key = b"sixteen byte key"
    iv = b"initial vector!!"
    plaintext = b"CBC padding oracle test with two blocks."
    padded = symmetric.pkcs7_pad(plaintext)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    ciphertext = cipher.encrypt(padded)
    oracle = _oracle_for(key)
    recovered = symmetric.padding_oracle_decrypt(oracle, ciphertext, iv, unpad=True)
    assert recovered == plaintext

    forged_iv, forged_ciphertext = symmetric.padding_oracle_encrypt(
        oracle, b"chosen plaintext", final_block=bytes(range(16))
    )
    decrypted = AES.new(key, AES.MODE_CBC, forged_iv).decrypt(forged_ciphertext)
    assert symmetric.pkcs7_unpad(decrypted) == b"chosen plaintext"


def test_hash_and_hmac_helpers(tmp_path):
    candidates = [b"wrong\n", b"correct horse\n"]
    target = hashlib.sha256(b"saltcorrect horse").hexdigest()
    hits = hashmac.crack_hash(target, candidates, "sha256", b"salt")
    assert hits[0].candidate == b"correct horse"
    tag = hmac.new(b"key", b"message", "sha256").hexdigest()
    assert hashmac.verify_hmac(b"key", b"message", tag)
    assert not hashmac.verify_hmac(b"key", b"tampered", tag)
    assert "sha256" in hashmac.identify_hex_digest(target)


def test_length_extension():
    pytest.importorskip("hashpumpy")
    secret = b"secret-key"
    original = b"amount=10&to=alice"
    suffix = b"&to=mallory"
    algorithm = "sha1"
    original_digest = hashlib.sha1(secret + original).hexdigest()
    forged_digest, forged_message = hashmac.length_extension(
        original_digest, original, suffix, len(secret), algorithm
    )
    assert hashlib.sha1(secret + forged_message).hexdigest() == forged_digest
    assert forged_message.endswith(suffix)


def test_merkle_damgard_padding_matches_known_layouts():
    assert hashmac.glue_padding(0, "sha256") == b"\x80" + b"\x00" * 55 + b"\x00" * 8
    assert hashmac.glue_padding(1, "sha256") == (
        b"\x80" + b"\x00" * 54 + (8).to_bytes(8, "big")
    )
    assert hashmac.glue_padding(55, "sha256") == (
        b"\x80" + (55 * 8).to_bytes(8, "big")
    )
    assert len(b"A" * 56 + hashmac.glue_padding(56, "sha256")) == 128
    assert hashmac.glue_padding(0, "md5").endswith(b"\x00" * 8)
    assert hashmac.birthday_bound(32) > 60_000
