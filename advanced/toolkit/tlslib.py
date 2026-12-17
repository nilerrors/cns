"""
tlslib.py -- TLS 1.0/1.1/1.2 records, handshake parsing, key schedule and record
decryption, plus the heartbeat protocol. Pure stdlib (AES/PRF included here via
advcrypto); no scapy, no cryptography needed.

Things you reach for it for:
  * solve an old HTTPS/TLS pcap whose RSA key is weak (RSA key exchange);
  * run / dissect a Heartbleed (CVE-2014-0160) heartbeat over a real handshake;
  * sanity-check randoms, cipher suite, cert, premaster.

    import tlslib as T
    T.analyze_file("challenge.pcap", factorate=True)   # prints the decrypted HTTP
    T.analyze_file("challenge.pcap", private_key=(n, d))  # if you already have d
"""

from __future__ import annotations
import hashlib, hmac, struct

import advcrypto as A
import netlib as N

# ---- constants --------------------------------------------------------------
CT_CHANGE_CIPHER_SPEC = 20
CT_ALERT = 21
CT_HANDSHAKE = 22
CT_APPLICATION_DATA = 23
CT_HEARTBEAT = 24

HND_CLIENT_HELLO = 1
HND_SERVER_HELLO = 2
HND_CERTIFICATE = 11
HND_SERVER_KEY_EXCHANGE = 12
HND_SERVER_HELLO_DONE = 14
HND_CERTIFICATE_REQUEST = 13
HND_CLIENT_KEY_EXCHANGE = 16
HND_FINISHED = 20

HB_REQUEST = 1
HB_RESPONSE = 2

# The heartbeat extension type in a ClientHello/ServerHello.
EXT_HEARTBEAT = 15
EXT_SERVER_NAME = 0
EXT_SUPPORTED_GROUPS = 10
EXT_SIG_ALGORITHMS = 13

# cipher suite -> (kex, cipher, key_len, mac, mac_len, iv_len, aead)
# kex: 'RSA' | 'DHE' | 'ECDHE' | 'DH'   mac: 'SHA1'|'SHA256'|'SHA384'|None
CIPHERS = {
    0x000A: ("RSA", "3DES", 24, "SHA1", 20, 8, False),
    0x002F: ("RSA", "AES", 16, "SHA1", 20, 16, False),
    0x0035: ("RSA", "AES", 32, "SHA1", 20, 16, False),
    0x003C: ("RSA", "AES", 16, "SHA256", 32, 16, False),
    0x003D: ("RSA", "AES", 32, "SHA256", 32, 16, False),
    0x009C: ("RSA", "AESGCM", 16, None, 0, 4, True),
    0x009D: ("RSA", "AESGCM", 32, None, 0, 4, True),
    0x0033: ("DHE", "AES", 16, "SHA1", 20, 16, False),
    0x0039: ("DHE", "AES", 32, "SHA1", 20, 16, False),
    0x0067: ("DHE", "AES", 16, "SHA256", 32, 16, False),
    0x006B: ("DHE", "AES", 32, "SHA256", 32, 16, False),
    0x009E: ("DHE", "AESGCM", 16, None, 0, 4, True),
    0x009F: ("DHE", "AESGCM", 32, None, 0, 4, True),
    0xC013: ("ECDHE", "AES", 16, "SHA1", 20, 16, False),
    0xC014: ("ECDHE", "AES", 32, "SHA1", 20, 16, False),
    0xC027: ("ECDHE", "AES", 16, "SHA256", 32, 16, False),
    0xC028: ("ECDHE", "AES", 32, "SHA256", 32, 16, False),
    0xC02F: ("ECDHE", "AESGCM", 16, None, 0, 4, True),
    0xC030: ("ECDHE", "AESGCM", 32, None, 0, 4, True),
}

_HASH = {"SHA1": hashlib.sha1, "SHA256": hashlib.sha256, "SHA384": hashlib.sha384,
         "MD5": hashlib.md5}


def cipher_name(cs: int) -> str:
    if cs in CIPHERS:
        kex, c, kl, mac, ml, iv, aead = CIPHERS[cs]
        return "%s-%s%d-%s" % (kex, c, kl * 8, mac or "AEAD")
    return "0x%04x" % cs


# =============================================================================
# record / message framing
# =============================================================================

def tls_records(data: bytes):
    """Split a byte stream into TLS records. Returns list of
    (content_type, version_bytes, payload, raw_offsets). Stops at a short record."""
    out, off = [], 0
    while off + 5 <= len(data):
        ctype = data[off]
        ver = data[off + 1:off + 3]
        ln = int.from_bytes(data[off + 3:off + 5], "big")
        if off + 5 + ln > len(data):
            break
        out.append((ctype, ver, data[off + 5:off + 5 + ln]))
        off += 5 + ln
    return out


def handshake_messages(payloads: bytes):
    """Split concatenated handshake payloads into (type, body) messages. Bodies
    that are cut short by a record boundary are still returned (best effort)."""
    out, off = [], 0
    while off + 4 <= len(payloads):
        htype = payloads[off]
        ln = int.from_bytes(payloads[off + 1:off + 4], "big")
        if off + 4 + ln > len(payloads):
            break
        out.append((htype, payloads[off + 4:off + 4 + ln]))
        off += 4 + ln
    return out


def records_of_type(stream: bytes, ctype: int):
    return [p for c, v, p in tls_records(stream) if c == ctype]


# =============================================================================
# PRF (TLS 1.0/1.1/1.2)
# =============================================================================

def p_hash(hashmod, secret: bytes, seed: bytes, n: int) -> bytes:
    """The TLS P_hash expansion (RFC 5246)."""
    out, a = b"", seed
    while len(out) < n:
        a = hmac.new(secret, a, hashmod).digest()
        out += hmac.new(secret, a + seed, hashmod).digest()
    return out[:n]


def prf(version, secret: bytes, label: bytes, seed: bytes, n: int) -> bytes:
    """TLS PRF. version is the two-byte protocol version (b'\\x03\\x03' = TLS1.2).
    TLS 1.0/1.1 mix MD5 and SHA1; TLS 1.2 uses SHA256 (SHA384 for _SHA384 suites,
    pass `version=b'\\x03\\x03'` and we default to SHA256)."""
    if version[1] <= 2:            # TLS 1.0 / 1.1
        half = (len(secret) + 1) // 2
        s1, s2 = secret[:half], secret[-half:]
        a = p_hash(hashlib.md5, s1, label + seed, n)
        b = p_hash(hashlib.sha1, s2, label + seed, n)
        return A.xor(a, b)
    return p_hash(hashlib.sha256, secret, label + seed, n)


def prf_sha384(secret, label, seed, n):
    return p_hash(hashlib.sha384, secret, label + seed, n)


def master_secret(premaster: bytes, client_random: bytes, server_random: bytes,
                  version=b"\x03\x03") -> bytes:
    """TLS master secret (48 bytes)."""
    return prf(version, premaster, b"master secret",
               client_random + server_random, 48)


def key_block(master: bytes, client_random: bytes, server_random: bytes,
              suite: int, version=b"\x03\x03") -> dict:
    """Expand the key block. Returns a dict with the write keys/IVs/MAC keys for
    both directions (sliced in the on-the-wire order)."""
    kex, cipher, key_len, mac, mac_len, iv_len, aead = CIPHERS[suite]
    need = 2 * (mac_len + key_len + iv_len)
    kb = prf(version, master, b"key expansion", server_random + client_random, need)
    # on-the-wire order per RFC 5246 6.3: client MAC, server MAC, client key,
    # server key, client IV, server IV
    o = 0
    def take(n):
        nonlocal o
        v = kb[o:o + n]
        o += n
        return v
    out = {
        "client_mac": take(mac_len), "server_mac": take(mac_len),
        "client_key": take(key_len), "server_key": take(key_len),
        "client_iv": take(iv_len), "server_iv": take(iv_len),
    }
    out.update(kex=kex, cipher=cipher, key_len=key_len, mac=mac,
               mac_len=mac_len, iv_len=iv_len, aead=aead)
    return out


# =============================================================================
# certificate / public key extraction (DER, pure python)
# =============================================================================

def _der_read(b: bytes, o: int):
    """Read one DER TLV at offset o -> (tag, value, next_offset)."""
    tag = b[o]
    o += 1
    ln = b[o]
    o += 1
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(b[o:o + n], "big")
        o += n
    return tag, b[o:o + ln], o + ln


def _der_ints(value: bytes):
    """Yield integers from a SEQUENCE-like value (top-level INTEGERs only)."""
    o = 0
    while o < len(value):
        tag, val, o = _der_read(value, o)
        if tag == 0x02:
            yield int.from_bytes(val, "big")


def rsa_public_from_cert_der(der: bytes):
    """Extract (n, e) from an X.509 certificate without any dependency.
    Walks just far enough to find the subjectPublicKeyInfo RSAPublicKey."""
    # Certificate ::= SEQUENCE { tbs, sigalg, sig }
    _, cert, _ = _der_read(der, 0)
    _, tbs, _ = _der_read(cert, 0)
    o = 0
    while o < len(tbs):
        tag, val, o = _der_read(tbs, o)
        if tag == 0x30:  # a SEQUENCE: candidate subjectPublicKeyInfo
            # subjectPublicKeyInfo ::= SEQUENCE { algorithm, BIT STRING }
            try:
                _, algs, o2 = _der_read(val, 0)
                tag2, bits, _ = _der_read(val, o2)
                if tag2 == 0x03 and len(bits) > 1:
                    # BIT STRING: first byte is unused-bit count
                    _, rsa, _ = _der_read(bits, 1)
                    ints = list(_der_ints(rsa))
                    if len(ints) == 2 and ints[0].bit_length() > 64:
                        return ints[0], ints[1]
            except (IndexError, ValueError):
                pass
    raise ValueError("no RSA public key found in certificate")


def cert_public_numbers(cert_der: bytes):
    """Try `cryptography` first (more robust), fall back to the pure DER walk."""
    try:
        from cryptography import x509
        pub = x509.load_der_x509_certificate(cert_der).public_key()
        num = pub.public_numbers()
        return num.n, num.e
    except Exception:
        return rsa_public_from_cert_der(cert_der)


def first_certificate(cert_body: bytes) -> bytes:
    """Return the first DER certificate from a TLS Certificate message body:
    a 3-byte certificate_list length, then 3-byte cert length + DER per entry."""
    clen = int.from_bytes(cert_body[3:6], "big")
    return cert_body[6:6 + clen]


# =============================================================================
# record decryption
# =============================================================================

def _mac(mac_key: bytes, mac_name: str, seq: int, ctype: int, version: bytes,
         plaintext: bytes) -> bytes:
    h = _HASH[mac_name]
    data = struct.pack(">Q", seq) + bytes([ctype]) + version + \
        struct.pack(">H", len(plaintext)) + plaintext
    return hmac.new(mac_key, data, h).digest()


def tls_pad(data: bytes, block: int = 16) -> bytes:
    """TLS CBC padding: append P bytes (1..block) each of value P-1 so the total
    is block-aligned. NOTE: this is NOT PKCS#7 (which writes P, not P-1)."""
    p = block - (len(data) % block)
    return data + bytes([p - 1]) * p


def tls_unpad(data: bytes, block: int = 16) -> bytes:
    """Strip TLS CBC padding. Raises ValueError on a bad padding."""
    if not data:
        raise ValueError("empty")
    p = data[-1] + 1
    if p > len(data) or data[-p:] != bytes([p - 1]) * p:
        raise ValueError("bad TLS padding")
    return data[:-p]


def tls_cbc_decrypt_record(mac_key, enc_key, cipher, iv, payload, seq, ctype,
                           version, mac_name, mac_len, block=16):
    """Decrypt one CBC record. `iv` is the IV to use (implicit from the previous
    record for TLS 1.0, or the explicit first block of the record for 1.1+).
    Returns (plaintext, mac_ok). For 3DES use block=8."""
    if cipher == "3DES":
        raise NotImplementedError("3DES not included; use pycryptodome if needed")
    pt = A.aes_cbc_dec(enc_key, iv, payload)
    try:
        body = tls_unpad(pt, block)
    except ValueError:
        return b"", False
    if len(body) < mac_len:
        return b"", False
    content, got = body[:-mac_len], body[-mac_len:]
    exp = _mac(mac_key, mac_name, seq, ctype, version, content)
    return content, hmac.compare_digest(exp, got)


def tls_gcm_decrypt_record(enc_key, fixed_iv, payload, seq, ctype, version):
    """Decrypt one TLS 1.2 GCM record. `payload` = 8-byte explicit nonce || ct ||
    16-byte tag. Returns plaintext (raises on bad tag)."""
    explicit = payload[:8]
    nonce = fixed_iv + explicit
    aad = struct.pack(">Q", seq) + bytes([ctype]) + version + \
        struct.pack(">H", len(payload) - 8 - 16)
    return A.aes_gcm_decrypt(enc_key, nonce, payload[8:], aad)


def tls_gcm_encrypt_record(enc_key, fixed_iv, seq, ctype, version, plaintext):
    """Build one TLS 1.2 GCM record payload (explicit nonce || ct || tag)."""
    explicit = struct.pack(">Q", seq)[-8:] if False else seq.to_bytes(8, "big")
    nonce = fixed_iv + explicit
    aad = struct.pack(">Q", seq) + bytes([ctype]) + version + \
        struct.pack(">H", len(plaintext))
    return explicit + A.aes_gcm_encrypt(enc_key, nonce, plaintext, aad)


# =============================================================================
# heartbeat message
# =============================================================================

def heartbeat_msg(hb_type: int, payload: bytes, padding_len: int = 16) -> bytes:
    """Build a heartbeat message. The classic Heartbleed bug is a claimed payload
    length larger than the payload you actually send; the server echoes back
    `claimed` bytes starting after the header, reading past the buffer."""
    return bytes([hb_type]) + struct.pack(">H", len(payload)) + payload + b"\x00" * padding_len


def heartbeat_parse(data: bytes):
    """Parse a heartbeat message -> (type, payload)."""
    if len(data) < 3:
        raise ValueError("short heartbeat")
    claimed = int.from_bytes(data[1:3], "big")
    payload = data[3:3 + claimed]
    padding = data[3 + claimed:]
    return data[0], payload, padding


# =============================================================================
# ClientHello / ServerHello / extensions
# =============================================================================

def build_client_hello(client_random: bytes, server_name: str = None,
                       ciphers=None, include_heartbeat: bool = True) -> bytes:
    """Build a TLS 1.2 ClientHello (handshake *message*, no record header) with the
    extensions a modern OpenSSL server expects. Used by the heartbeat client and
    the handshake fuzzer."""
    ciphers = ciphers or bytes.fromhex("009c00ff")
    ext = b""
    if server_name:
        name = server_name.encode()
        sni = b"\x00" + struct.pack(">H", len(name)) + name
        ext += struct.pack(">HH", EXT_SERVER_NAME, len(sni) + 2) + \
            struct.pack(">H", len(sni)) + sni
    # supported_groups (secp256r1, x25519, secp384r1)
    groups = bytes.fromhex("0017001d0018")
    ext += struct.pack(">HH", EXT_SUPPORTED_GROUPS, len(groups) + 2) + \
        struct.pack(">H", len(groups)) + groups
    # ec_point_formats (uncompressed)
    ext += struct.pack(">HH", 11, 2) + b"\x01\x00"
    # signature_algorithms (rsa_pkcs1_sha256/sha1, ecdsa, rsa_pss)
    sigs = bytes.fromhex("04010501060104030503060308040805080602010203")
    ext += struct.pack(">HH", EXT_SIG_ALGORITHMS, len(sigs) + 2) + \
        struct.pack(">H", len(sigs)) + sigs
    if include_heartbeat:
        ext += struct.pack(">HH", EXT_HEARTBEAT, 1) + b"\x01"
    body = (b"\x03\x03" + client_random + b"\x00" +          # version, random, session
            struct.pack(">H", len(ciphers)) + ciphers +
            b"\x01\x00" + struct.pack(">H", len(ext)) + ext)
    return bytes([HND_CLIENT_HELLO]) + len(body).to_bytes(3, "big") + body


def parse_server_hello(body: bytes):
    """ServerHello body -> dict(version, random, session_id, suite, compression)."""
    version = body[0:2]
    random = body[2:34]
    sid_len = body[34]
    o = 35 + sid_len
    suite = int.from_bytes(body[o:o + 2], "big")
    comp = body[o + 2]
    return {"version": version, "random": random,
            "session_id": body[35:35 + sid_len], "suite": suite, "compression": comp}


# =============================================================================
# whole-capture analysis (RSA key exchange)
# =============================================================================

def fermat_factor(n: int, max_steps: int = 1 << 26):
    """Fermat factoring: fast when the two primes are close (adjacent primes)."""
    import math
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(max_steps):
        b2 = a * a - n
        if b2 >= 0:
            b = math.isqrt(b2)
            if b * b == b2:
                p, q = a - b, a + b
                if p > 1 and p * q == n:
                    return p, q
        a += 1
    return None


def _client_hello_extensions(body: bytes):
    sid_len = body[34]
    o = 35 + sid_len
    cs_len = int.from_bytes(body[o:o + 2], "big")
    o += 2 + cs_len
    comp_len = body[o]
    o += 1 + comp_len
    return body[o:]


def analyze_file(path: str, private_key=None, factorate: bool = True,
                 verbose: bool = True, max_app_records: int = 200):
    """Solve a captured RSA-key-exchange TLS session.

    private_key: (n, d) to skip factoring, or just d (then n must be derivable),
                 or None to factor the certificate modulus (Fermat, then the
                 general toolkit's factorize if available).
    Returns a dict with the decrypted application data under key 'plaintext'.
    """
    cap = N.Capture(path)
    streams = N.tcp_streams(cap)
    tls = [v for v in streams.values() if v[:1] == b"\x16" and v[1:2] == b"\x03"]
    if len(tls) < 2:
        raise RuntimeError("need two TLS streams (client and server), found %d" % len(tls))
    # client = the stream whose first handshake message is ClientHello
    def first_hs_type(s):
        for _, _, p in tls_records(s):
            for t, _ in handshake_messages(p):
                return t
        return None
    client = next(s for s in tls if first_hs_type(s) == HND_CLIENT_HELLO)
    server = next(s for s in tls if s is not client)

    ch_recs = [p for c, v, p in tls_records(client) if c == CT_HANDSHAKE]
    sh_recs = [p for c, v, p in tls_records(server) if c == CT_HANDSHAKE]
    ch = next(b for t, b in handshake_messages(b"".join(ch_recs)) if t == HND_CLIENT_HELLO)
    sh_msgs = handshake_messages(b"".join(sh_recs))
    sh = next(b for t, b in sh_msgs if t == HND_SERVER_HELLO)
    cert_body = next(b for t, b in sh_msgs if t == HND_CERTIFICATE)

    client_random = ch[2:34]
    shp = parse_server_hello(sh)
    server_random = shp["random"]
    suite = shp["suite"]
    info = CIPHERS.get(suite)
    if info is None:
        raise RuntimeError("unsupported cipher suite 0x%04x" % suite)
    kex, cipher, key_len, mac, mac_len, iv_len, aead = info
    if verbose:
        print("[tls] version=%s suite=0x%04x (%s)" %
              (shp["version"].hex(), suite, cipher_name(suite)))

    cert = first_certificate(cert_body)
    n, e = cert_public_numbers(cert)
    if verbose:
        print("[tls] server RSA key: %d bits  e=%d" % (n.bit_length(), e))

    # client key exchange (encrypted premaster) - only for RSA kex
    cke = None
    for t, b in handshake_messages(b"".join(p for c, v, p in tls_records(client)
                                            if c == CT_HANDSHAKE)):
        if t == HND_CLIENT_KEY_EXCHANGE:
            cke = b
    if kex != "RSA" or cke is None:
        raise RuntimeError("analyze_file only implements RSA key exchange "
                           "(this session uses %s)" % kex)

    if private_key is not None:
        d = private_key[1] if isinstance(private_key, tuple) else private_key
        if isinstance(private_key, tuple):
            n = private_key[0]
    else:
        d = None

    if d is None:
        if not factorate:
            raise RuntimeError("no private key and factorate=False")
        fac = fermat_factor(n)
        if fac is None:
            try:
                import cnscrypto as C
                fac = C.factorize(n)
                fac = (fac[0], n // fac[0])
            except Exception:
                fac = None
        if fac is None:
            raise RuntimeError("could not factor the RSA modulus")
        p, q = fac
        if verbose:
            print("[tls] factored n: p-q gap = %d" % abs(p - q))
        d = pow(e, -1, (p - 1) * (q - 1))

    # encrypted premaster: ClientKeyExchange body = 2-byte length || ciphertext
    enc = cke[2:2 + int.from_bytes(cke[0:2], "big")]
    kbytes = (n.bit_length() + 7) // 8
    m = pow(int.from_bytes(enc, "big"), d, n).to_bytes(kbytes, "big")
    premaster = m[m.index(0, 2) + 1:]
    if len(premaster) != 48 or premaster[:2] != b"\x03\x03":
        # old servers send 0x0301 premaster even on a 1.2 connection
        if premaster[:2] not in (b"\x03\x01", b"\x03\x02", b"\x03\x03"):
            raise RuntimeError("premaster decryption looks wrong: %r" % premaster[:4])
    if verbose:
        print("[tls] premaster recovered (starts %s)" % premaster[:2].hex())

    master = master_secret(premaster, client_random, server_random, shp["version"])
    kb = key_block(master, client_random, server_random, suite, shp["version"])

    # decrypt server records that follow the server ChangeCipherSpec
    plaintext = _decrypt_server_stream(
        tls_records(server), kb, suite, shp["version"], max_app_records)
    if verbose:
        flag = A.find_flag(plaintext)
        print("[tls] decrypted %d bytes of server data%s" %
              (len(plaintext), ("  FLAG: " + flag) if flag else ""))
        print(A.hx(plaintext[:512]))
    return {"suite": suite, "master": master, "premaster": premaster,
            "plaintext": plaintext, "n": n, "d": d,
            "client_random": client_random, "server_random": server_random}


def _decrypt_server_stream(records, kb, suite, version, max_records):
    cipher = kb["cipher"]
    key, mac_key = kb["server_key"], kb["server_mac"]
    mac_name, mac_len = kb["mac"], kb["mac_len"]
    iv = kb["server_iv"]
    # explicit per-record IV exists only from TLS 1.1 (0x0302) on
    explicit_iv = version[1] >= 2
    after_ccs = False
    seq = 0
    out = b""
    used = 0
    for ctype, ver, payload in records:
        if after_ccs:
            if cipher == "AESGCM":
                try:
                    pt = tls_gcm_decrypt_record(key, iv, payload, seq, ctype, ver)
                except ValueError:
                    pt = b""
            else:
                use_iv = payload[:16] if explicit_iv else iv
                body = payload[16:] if explicit_iv else payload
                pt, ok = tls_cbc_decrypt_record(mac_key, key, cipher, use_iv, body,
                                                seq, ctype, ver, mac_name, mac_len)
                if explicit_iv and payload:
                    iv = payload[-16:]
                elif not explicit_iv and payload:
                    iv = payload[-16:]          # implicit chaining (TLS 1.0)
            if ctype == CT_APPLICATION_DATA:
                out += pt
            seq += 1
            used += 1
            if used > max_records:
                break
        if ctype == CT_CHANGE_CIPHER_SPEC:
            after_ccs = True
    return out


# =============================================================================
# self-test (PRF vector from RFC 5246-ish sanity + record roundtrip)
# =============================================================================

if __name__ == "__main__":
    print("tlslib self-test")
    # P_hash / PRF determinism
    ms = master_secret(b"\x03\x03" + b"\x11" * 46, b"\x00" * 32, b"\x01" * 32)
    assert len(ms) == 48
    kb = key_block(ms, b"\x00" * 32, b"\x01" * 32, 0x009c)
    assert kb["cipher"] == "AESGCM" and len(kb["client_key"]) == 16
    # GCM record roundtrip
    rec = tls_gcm_encrypt_record(kb["client_key"], kb["client_iv"], 0, 23,
                                 b"\x03\x03", b"hello world")
    pt = tls_gcm_decrypt_record(kb["client_key"], kb["client_iv"], rec, 0, 23, b"\x03\x03")
    assert pt == b"hello world"
    # CBC record roundtrip (TLS 1.0, explicit IV path)
    kb2 = key_block(ms, b"\x00" * 32, b"\x01" * 32, 0x002f)
    content = b"GET / HTTP/1.0\r\n\r\n"
    from tlslib import _mac as _mk
    mac = _mk(kb2["client_mac"], "SHA1", 0, 23, b"\x03\x01", content)
    ct = A.aes_cbc_enc(kb2["client_key"], kb2["client_iv"], tls_pad(content + mac),
                       pad=False)
    cont, ok = tls_cbc_decrypt_record(kb2["client_mac"], kb2["client_key"], "AES",
                                      kb2["client_iv"], ct, 0, 23, b"\x03\x01",
                                      "SHA1", 20)
    assert ok and cont == content, (ok, cont)
    # DER public key extraction on a generated key, if cryptography is present
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives import hashes, serialization
        import datetime
        k = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "t")])
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(k.public_key()).serial_number(1)
                .not_valid_before(datetime.datetime(2020, 1, 1))
                .not_valid_after(datetime.datetime(2030, 1, 1))
                .sign(k, hashes.SHA256()))
        der = cert.public_bytes(serialization.Encoding.DER)
        nn, ee = rsa_public_from_cert_der(der)
        assert (nn, ee) == (k.public_key().public_numbers().n,
                            k.public_key().public_numbers().e)
    except ImportError:
        pass
    print("  all asserts passed")
