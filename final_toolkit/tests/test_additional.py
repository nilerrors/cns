from __future__ import annotations

import hashlib

import pytest
from Crypto.Cipher import AES
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from finalkit import asymmetric, course, hashmac, media, symmetric, tokens, web
from finalkit.heartbleed import (
    build_client_hello,
    build_heartbeat_request,
    gcm_open,
    gcm_seal,
    parse_heartbeat,
)
from finalkit.oracle import recover_boolean_bytes, recover_timing_prefix


def test_jwt_and_duplicate_json():
    token = tokens.jwt_hs256({"role": "admin"}, b"secret")
    assert tokens.jwt_hs256_verify(token, b"secret")
    assert not tokens.jwt_hs256_verify(token, b"wrong")
    decoded = tokens.jwt_decode(token)
    assert decoded.payload == {"role": "admin"}
    unsigned = tokens.jwt_alg_none({"role": "admin"}, "NoNe")
    assert unsigned.endswith(".") and tokens.jwt_decode(unsigned).signature == b""
    duplicate = tokens.duplicate_key_json([("role", "admin"), ("role", "user")])
    first, last = tokens.json_key_orders(duplicate)
    assert first["role"] == "admin" and last["role"] == "user"


def test_reversible_course_hashes_and_real_outputs():
    for function, inverse in (
        (course.better_hash, course.invert_better_hash),
        (course.betterer_hash, course.invert_betterer_hash),
    ):
        for message in (b"", b"HELL", b"cns{test}", bytes(range(64))):
            assert inverse(function(message)) == message
    assert course.invert_better_hash(bytes.fromhex(
        "5f070b54361613bca31a123e95321cff154ba64f549bb34fdc7688f10efb569aed4ccbd6ba"
    )) == b"cns{7f91c6f8c3d14af8b9f52d6b7f6e13c4}"
    assert course.invert_betterer_hash(bytes.fromhex(
        "2647457a3b8ecb1cfedef2ce42958eeaa0016bb097c81b0948913d08e619a42e59f30e"
    )) == b"cns{i_should_just_stick_to_sha_256}"


def test_rotor_machine_real_exercise_and_inverse():
    rotors = [
        "MACHINEBDFGJKLOPQRSTUVWXYZ",
        "ORBITACDEFGHJKLMNPQSUVWXYZ",
        "CIPHERABDFGJKLMNOQSTUVWXYZ",
    ]
    ciphertext = "HKV{BSBU-B-SJYZNNB-DNFW-IXH-YTA-RPL-RTXOLWFQ}"
    plaintext = "CNS{JOHN-F-KENNEDY-SAID-ICH-BIN-EIN-BERLINER}"
    assert course.RotorMachine(rotors).crypt(ciphertext, decrypt=True) == plaintext
    assert course.RotorMachine(rotors).crypt(plaintext) == ciphertext


def test_lcg_recovery_with_bounded_small_state():
    seed = 7_654_321
    state_bits = 25
    observed = course.lcg_keystream(seed, 4, modulus=1 << state_bits)
    recovered = course.recover_lcg_seed_from_bytes(observed, state_bits=state_bits)
    assert course.lcg_keystream(recovered, 64, modulus=1 << state_bits) == course.lcg_keystream(
        seed, 64, modulus=1 << state_bits
    )


def test_double_aes_meet_in_the_middle():
    keys = [bytes([value]) + b"\x00" * 15 for value in range(8)]
    first, second = keys[3], keys[6]
    plaintext = b"known block 16!!" + b"second block16!!"
    intermediate = AES.new(first, AES.MODE_ECB).encrypt(plaintext)
    ciphertext = AES.new(second, AES.MODE_ECB).encrypt(intermediate)
    assert symmetric.double_aes_meet_in_the_middle(keys, keys, plaintext, ciphertext) == [(first, second)]


def test_ecb_suffix_recovery():
    key = b"0123456789abcdef"
    secret = b"cns{ecb_suffix_recovery}"

    def oracle(attacker: bytes) -> bytes:
        return AES.new(key, AES.MODE_ECB).encrypt(symmetric.pkcs7_pad(attacker + secret))

    assert symmetric.discover_ecb_suffix_length(oracle) == len(secret)
    assert symmetric.ecb_byte_at_a_time(oracle) == secret


def test_truncated_collision_is_bounded():
    collision = hashmac.find_truncated_collision(
        (f"message-{index}".encode() for index in range(1000)), digest_size=1
    )
    assert collision.first != collision.second
    assert hashlib.sha256(collision.first).digest()[0] == hashlib.sha256(collision.second).digest()[0]
    with pytest.raises(ValueError):
        hashmac.find_truncated_collision([b"a", b"b"], max_attempts=1)


def test_digest_and_rtp_h264_helpers():
    response = media.digest_response("user", "PythonRTSP", "camera123456789", "DESCRIBE", "rtsp://lab/video", "nonce")
    ha1 = hashlib.md5(b"user:PythonRTSP:camera123456789").hexdigest()
    ha2 = hashlib.md5(b"DESCRIBE:rtsp://lab/video").hexdigest()
    assert response == hashlib.md5(f"{ha1}:nonce:{ha2}".encode()).hexdigest()
    assert media.crack_digest_response(
        [b"wrong\n", b"camera123456789\n"], "user", "PythonRTSP", "DESCRIBE", "rtsp://lab/video", "nonce", response
    ) == ["camera123456789"]

    rtp_header = bytes.fromhex("806000010000000100000001")
    single = rtp_header + b"\x65\x11\x22"
    units = media.depacketize_h264([single])
    assert units == [b"\x65\x11\x22"]
    assert media.annex_b_stream(units) == b"\x00\x00\x00\x01\x65\x11\x22"
    interleaved = media.parse_interleaved(b"\x00\x01" + single, strict=False)
    assert interleaved == []


def test_interleaved_and_fu_a():
    header = bytes.fromhex("806000010000000100000001")
    first_nal = b"\x41\x11"
    second_nal = b"\x41\x22"
    stap_payload = b"\x78" + len(first_nal).to_bytes(2, "big") + first_nal + len(second_nal).to_bytes(2, "big") + second_nal
    assert media.depacketize_h264([header + stap_payload]) == [first_nal, second_nal]
    fu_start = header + b"\x7c\x85\xaa"
    fu_end = header + b"\x7c\x45\xbb"
    assert media.depacketize_h264([fu_start, fu_end]) == [b"\x65\xaa\xbb"]
    framed = b"$" + b"\x00" + len(header + first_nal).to_bytes(2, "big") + header + first_nal
    packets = media.parse_interleaved(framed, strict=True)
    assert packets[0].channel == 0 and packets[0].payload == header + first_nal


def test_heartbleed_framing_and_gcm_without_network():
    request = build_heartbeat_request(8, b"A", 2)
    assert request == b"\x01\x00\x08A\x00\x00"
    parsed = parse_heartbeat(b"\x02\x00\x04ABCD\x00\x00")
    assert parsed.payload == b"ABCD" and parsed.padding == b"\x00\x00"
    with pytest.raises(ValueError):
        parse_heartbeat(b"\x02\x00\x04AB")
    key, fixed = bytes(range(16)), b"fixed"
    sealed = gcm_seal(key, fixed, 7, 24, b"heartbeat")
    explicit = sealed[:8]
    aad = (7).to_bytes(8, "big") + b"\x18\x03\x03" + len(b"heartbeat").to_bytes(2, "big")
    assert AESGCM(key).decrypt(fixed + explicit, sealed[8:], aad) == b"heartbeat"
    assert gcm_open(key, fixed, 7, 24, sealed) == b"heartbeat"
    hello = build_client_hello(bytes(32), "legacy.cns.local")
    assert b"legacy.cns.local" in hello and b"\x00\x0f\x00\x01\x01" in hello


def test_oracles_use_only_supplied_candidates():
    secret = b"cns"
    def measure(candidate):
        matching = 0
        for left, right in zip(candidate, secret):
            if left != right:
                break
            matching += 1
        return matching * 0.01
    assert recover_timing_prefix(measure, len(secret), alphabet=b"cnsx", samples=1) == secret
    result = recover_boolean_bytes(lambda offset, candidate: candidate == secret[offset], len(secret), b"abcns")
    assert result == secret


def test_knock_parser_and_sql_builder():
    parsed = web.parse_knockd_config("""
[openflag]
sequence = 9001,9002,9003
seq_timeout = 10
cmd_timeout = 10
start_command = iptables -s %IP% -j ACCEPT
""")
    assert parsed.ports == (9001, 9002, 9003)
    queries = []
    oracle = web.SQLiteUnionOracle(lambda query: queries.append(query) or "result")
    assert oracle.select(["id", "flag FROM secrets"]) == "result"
    assert queries == ["Widget' UNION SELECT id, flag FROM secrets--"]


def test_existing_asymmetric_backend_is_reused():
    assert asymmetric.backend().is_square(144)
    assert asymmetric.egcd(30, 12)[0] == 6


def test_finite_field_vectors():
    from finalkit import gf

    assert gf.gf256_mul(0x57, 0x83) == 0xC1
    assert gf.gf256_inverse(0x53) == 0xCA
    assert gf.gf256_mul(0x53, 0xCA) == 1
    assert gf.xtime(0x57) == 0xAE
    assert gf.aes_mix_column(bytes.fromhex("db135345")) == bytes.fromhex("8e4da1bc")
    assert gf.poly_gcd(0b1011, 0b11) == 1
    assert gf.poly_gcd(0b1111, 0b11) == 0b11


def test_des_standardised_key_exercise():
    ciphertext = bytes.fromhex("74eb40cf03b84d0bc4cd2c6e0fe97fb4e70546d3e09c530d35b344e530351bac")
    candidates = (b"IOTDEV" + bytes([left, right]) for left in range(128) for right in range(128))
    hits = symmetric.brute_force_des_ecb(candidates, ciphertext, b"cns")
    assert len(hits) == 1
    assert hits[0].plaintext.startswith(b"cns{")
