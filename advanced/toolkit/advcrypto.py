"""
advcrypto.py -- symmetric / hashing / MAC toolbox for the CNS advanced session.

Companion to the asymmetric toolkit (`../../toolkit/cnscrypto.py`). Everything
here is pure standard library: a correct AES (ECB/CBC/CTR/GCM), the classic
mode/keystream attacks, HMAC with a real SHA-256 length-extension primitive, and
JWT helpers. No pip installs, works offline.

Layout (search the ===== banners):
    1.  Small helpers            (xor, hexdump, flag scan, text scoring)
    2.  AES core                 (S-box, key schedule, encrypt/decrypt block)
    3.  AES modes                (ECB, CBC, CTR, GCM)
    4.  Block-cipher attacks     (ECB detect/crack, CBC bit-flip, padding oracle)
    5.  Stream-cipher attacks    (keystream reuse, repeating-key XOR)
    6.  SHA-256 + HMAC           (stateful SHA-256 -> length extension)
    7.  JWT                      (decode, alg=none, HS256 forge, alg confusion)

Docstrings say WHEN to reach for each function; those are the source for the
advanced cheatsheet.
"""

from __future__ import annotations
import re, hmac, hashlib, base64, json, struct, os
import Crypto.Util.number as numbers

# =============================================================================
# 1. SMALL HELPERS
# =============================================================================

FLAG_RE = re.compile(rb"[A-Za-z0-9_]{2,15}\{[^}\n]{1,200}\}")


def sd_to_bytes(s):
    return numbers.long_to_bytes(int(s))


def find_flag(data):
    """Return the first flag-looking token (e.g. cns{...}) in bytes/str, or None.
    Use it to scrape a decrypted stream, a leaked buffer, an HTTP body, ..."""
    if isinstance(data, str):
        data = data.encode("latin-1", "replace")
    m = FLAG_RE.search(data)
    return m.group(0).decode("latin-1") if m else None


def all_flags(data):
    """Every flag-looking token found (handy when a leak contains several)."""
    if isinstance(data, str):
        data = data.encode("latin-1", "replace")
    return [m.group(0).decode("latin-1") for m in FLAG_RE.finditer(data)]


def xor(a: bytes, b: bytes, longest: bool = False) -> bytes:
    """Byte-wise XOR. By default truncates to the shorter input; with
    `longest=True` keeps going, treating the shorter side as zero-padded."""
    n = max(len(a), len(b)) if longest else min(len(a), len(b))
    return bytes((a[i] if i < len(a) else 0) ^ (b[i] if i < len(b) else 0)
                 for i in range(n))


def hx(b: bytes, limit: int = 400, offset: int = 0) -> str:
    """Classic `xxd`-style dump. `limit` caps how many bytes are shown."""
    out = []
    for i in range(0, min(len(b), limit), 16):
        c = b[i:i + 16]
        out.append("  %06x  %-47s  %s" % (i + offset,
                   " ".join("%02x" % x for x in c),
                   "".join(chr(x) if 32 <= x < 127 else "." for x in c)))
    return "\n".join(out)


def looks_text(b: bytes, threshold: float = 0.85) -> bool:
    """Heuristic: is this mostly printable ASCII? Good for scoring brute force."""
    if not b:
        return False
    ok = sum(1 for c in b if 32 <= c < 127 or c in (9, 10, 13))
    return ok / len(b) >= threshold


_FREQ = {c: f for c, f in zip(b" etaoinshrdlucmfwypvbgkjqxz",
                              (12.7, 9.1, 8.2, 7.5, 7.0, 6.7, 6.3, 6.1, 6.0,
                               4.3, 4.0, 2.8, 2.8, 2.4, 2.4, 2.2, 2.0, 2.0,
                               1.9, 1.5, 1.0, 0.8, 0.2, 0.15, 0.15, 0.07))}


def english_score(b: bytes) -> float:
    """Rough chi-ish score: higher = more English-like. Use to rank brute-force
    candidates (single-byte XOR, Caesar, DES keys, ...)."""
    score = 0.0
    for c in b:
        lc = c | 0x20
        if lc in _FREQ:
            score += _FREQ[lc]
        elif 32 <= c < 127:
            score += 0.3
        else:
            score -= 5.0
    return score


def is_hex(s: str) -> bool:
    s = s.strip().replace(" ", "").replace("\n", "")
    if len(s) % 2:
        return False
    try:
        bytes.fromhex(s)
        return True
    except ValueError:
        return False


def to_bytes(v) -> bytes:
    """Best-effort: bytes stay, hex-string -> bytes, base64 -> bytes, else latin-1."""
    if isinstance(v, (bytes, bytearray)):
        return bytes(v)
    s = str(v).strip()
    if is_hex(s):
        return bytes.fromhex(s.replace(" ", "").replace("\n", ""))
    try:
        return base64.b64decode(s + "=" * (-len(s) % 4), validate=True)
    except Exception:
        return s.encode("latin-1")


# =============================================================================
# 2. AES CORE  (FIPS-197, pure Python, encrypt + decrypt)
# =============================================================================

def _build_tables():
    sbox = [0] * 256
    p = q = 1
    while True:
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        x = (q ^ ((q << 1) | (q >> 7)) ^ ((q << 2) | (q >> 6)) ^
             ((q << 3) | (q >> 5)) ^ ((q << 4) | (q >> 4))) & 0xFF
        sbox[p] = (x ^ 0x63) & 0xFF
        if p == 1:
            break
    sbox[0] = 0x63
    inv = [0] * 256
    for i, v in enumerate(sbox):
        inv[v] = i
    return sbox, inv


SBOX, INV_SBOX = _build_tables()


def _xtime(a):
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else (a << 1)


def _mul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r


def aes_expand_key(key: bytes):
    """AES key schedule. key in {16,24,32} bytes -> list of round-key byte lists."""
    nk = len(key) // 4
    nr = nk + 6
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rc = 1
    for i in range(nk, 4 * (nr + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = t[1:] + t[:1]
            t = [SBOX[b] for b in t]
            t[0] ^= rc
            rc = _xtime(rc)
        elif nk > 6 and i % nk == 4:
            t = [SBOX[b] for b in t]
        w.append([a ^ b for a, b in zip(w[i - nk], t)])
    return [sum(w[4 * r:4 * r + 4], []) for r in range(nr + 1)], nr


def aes_encrypt_block(key: bytes, block: bytes) -> bytes:
    """One AES block (16 bytes) encryption."""
    rk, nr = aes_expand_key(key) if not isinstance(key, tuple) else key
    s = [x ^ k for x, k in zip(block, rk[0])]
    for r in range(1, nr + 1):
        s = [SBOX[x] for x in s]
        s = [s[(i + 4 * (i % 4)) % 16] for i in range(16)]      # ShiftRows
        if r != nr:
            n = []
            for c in range(4):
                a = s[4 * c:4 * c + 4]
                n += [_mul(a[0], 2) ^ _mul(a[1], 3) ^ a[2] ^ a[3],
                      a[0] ^ _mul(a[1], 2) ^ _mul(a[2], 3) ^ a[3],
                      a[0] ^ a[1] ^ _mul(a[2], 2) ^ _mul(a[3], 3),
                      _mul(a[0], 3) ^ a[1] ^ a[2] ^ _mul(a[3], 2)]
            s = n
        s = [x ^ k for x, k in zip(s, rk[r])]
    return bytes(s)


def aes_decrypt_block(key: bytes, block: bytes) -> bytes:
    """One AES block (16 bytes) decryption."""
    rk, nr = aes_expand_key(key) if not isinstance(key, tuple) else key
    s = [x ^ k for x, k in zip(block, rk[-1])]
    for r in range(nr - 1, -1, -1):
        s = [s[(i - 4 * (i % 4)) % 16] for i in range(16)]      # InvShiftRows
        s = [INV_SBOX[x] for x in s]
        s = [x ^ k for x, k in zip(s, rk[r])]
        if r != 0:
            n = []
            for c in range(4):
                a = s[4 * c:4 * c + 4]
                n += [_mul(a[0], 14) ^ _mul(a[1], 11) ^ _mul(a[2], 13) ^ _mul(a[3], 9),
                      _mul(a[0], 9) ^ _mul(a[1], 14) ^ _mul(a[2], 11) ^ _mul(a[3], 13),
                      _mul(a[0], 13) ^ _mul(a[1], 9) ^ _mul(a[2], 14) ^ _mul(a[3], 11),
                      _mul(a[0], 11) ^ _mul(a[1], 13) ^ _mul(a[2], 9) ^ _mul(a[3], 14)]
            s = n
    return bytes(s)


# =============================================================================
# 3. AES MODES
# =============================================================================

def _pkcs7(data: bytes, bs: int = 16) -> bytes:
    pad = bs - len(data) % bs
    return data + bytes([pad]) * pad


def _unpkcs7(data: bytes, bs: int = 16) -> bytes:
    if not data or len(data) % bs:
        raise ValueError("bad length for PKCS#7")
    pad = data[-1]
    if not (1 <= pad <= bs) or data[-pad:] != bytes([pad]) * pad:
        raise ValueError("bad PKCS#7 padding")
    return data[:-pad]


def aes_ecb_enc(key: bytes, data: bytes, pad: bool = True) -> bytes:
    """AES-ECB encrypt. ECB is deterministic: equal plaintext blocks -> equal
    ciphertext blocks. Recognize: 'encrypt your input' service, ECB in the name."""
    if pad:
        data = _pkcs7(data)
    return b"".join(aes_encrypt_block(key, data[i:i + 16]) for i in range(0, len(data), 16))


def aes_ecb_dec(key: bytes, data: bytes, unpad: bool = False) -> bytes:
    """AES-ECB decrypt (optionally strips PKCS#7)."""
    out = b"".join(aes_decrypt_block(key, data[i:i + 16]) for i in range(0, len(data) - len(data) % 16, 16))
    return _unpkcs7(out) if unpad else out


def aes_cbc_enc(key: bytes, iv: bytes, data: bytes, pad: bool = True) -> bytes:
    """AES-CBC encrypt. CBC is malleable: flipping a ciphertext byte flips the
    matching plaintext byte in the NEXT block. Recognize: bit-flip / IV attacks."""
    if pad:
        data = _pkcs7(data)
    out, prev = b"", iv
    for i in range(0, len(data), 16):
        blk = xor(data[i:i + 16], prev)
        blk = aes_encrypt_block(key, blk)
        out += blk
        prev = blk
    return out


def aes_cbc_dec(key: bytes, iv: bytes, data: bytes, unpad: bool = False) -> bytes:
    """AES-CBC decrypt. IV is the caller's choice (implicit-IV history matters
    for old TLS: the previous record's last block is the next IV)."""
    out, prev = b"", iv
    for i in range(0, len(data) - len(data) % 16, 16):
        blk = data[i:i + 16]
        out += xor(aes_decrypt_block(key, blk), prev)
        prev = blk
    return _unpkcs7(out) if unpad else out


def aes_ctr_enc(key: bytes, nonce, data: bytes) -> bytes:
    """AES-CTR (and decrypt: same operation). `nonce` is either 16 bytes or an
    int counter. CTR turns AES into a stream cipher: reuse the same counter and
    you reuse the keystream (see ctr_keystream_reuse)."""
    ctr = int.from_bytes(nonce, "big") if isinstance(nonce, (bytes, bytearray)) else int(nonce)
    out = b""
    for i in range(0, len(data), 16):
        ks = aes_encrypt_block(key, ctr.to_bytes(16, "big"))
        out += xor(data[i:i + 16], ks)
        ctr += 1
    return out


aes_ctr_dec = aes_ctr_enc


# ---- AES-GCM (needed for TLS 1.2 GCM ciphersuites and heartbeat) -------------

_GF_R = 0xE1000000000000000000000000000000


def _gf_mul(x: int, y: int) -> int:
    z, v = 0, y
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        v = (v >> 1) ^ _GF_R if v & 1 else v >> 1
    return z


def _ghash(h: int, data: bytes) -> int:
    y = 0
    for i in range(0, len(data), 16):
        blk = data[i:i + 16]
        if len(blk) < 16:
            blk = blk + b"\x00" * (16 - len(blk))
        y = _gf_mul(y ^ int.from_bytes(blk, "big"), h)
    return y


def _gctr(key: bytes, icb: int, x: bytes) -> bytes:
    out = b""
    cb = icb
    for i in range(0, len(x), 16):
        ks = aes_encrypt_block(key, cb.to_bytes(16, "big"))
        out += xor(x[i:i + 16], ks)
        cb = (cb & ~0xFFFFFFFF) | ((cb + 1) & 0xFFFFFFFF)
    return out


def _gcm_ghash_input(aad: bytes, ct: bytes) -> bytes:
    pad_a = (16 - len(aad) % 16) % 16
    pad_c = (16 - len(ct) % 16) % 16
    return (aad + b"\x00" * pad_a + ct + b"\x00" * pad_c +
            struct.pack(">QQ", len(aad) * 8, len(ct) * 8))


def aes_gcm_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """AES-GCM AEAD encrypt (12-byte nonce). Returns ciphertext || 16-byte tag.
    Used by TLS 1.2 GCM records; nonce = 4-byte implicit salt || 8-byte explicit."""
    if len(nonce) != 12:
        raise ValueError("GCM nonce must be 12 bytes")
    h = int.from_bytes(aes_encrypt_block(key, bytes(16)), "big")
    j0 = nonce + b"\x00\x00\x00\x01"
    ct = _gctr(key, int.from_bytes(nonce + b"\x00\x00\x00\x02", "big"), plaintext)
    s = _ghash(h, _gcm_ghash_input(aad, ct))
    tag = _gctr(key, int.from_bytes(j0, "big"), s.to_bytes(16, "big"))
    return ct + tag


def aes_gcm_decrypt(key: bytes, nonce: bytes, data: bytes, aad: bytes = b"") -> bytes:
    """AES-GCM AEAD decrypt of ciphertext || tag. Raises ValueError on bad tag."""
    if len(nonce) != 12:
        raise ValueError("GCM nonce must be 12 bytes")
    ct, tag = data[:-16], data[-16:]
    h = int.from_bytes(aes_encrypt_block(key, bytes(16)), "big")
    j0 = nonce + b"\x00\x00\x00\x01"
    s = _ghash(h, _gcm_ghash_input(aad, ct))
    exp = _gctr(key, int.from_bytes(j0, "big"), s.to_bytes(16, "big"))
    if not hmac.compare_digest(exp, tag):
        raise ValueError("GCM tag mismatch")
    return _gctr(key, int.from_bytes(nonce + b"\x00\x00\x00\x02", "big"), ct)


# =============================================================================
# 4. BLOCK-CIPHER ATTACKS
# =============================================================================

def ecb_repeated_block(data: bytes, bs: int = 16):
    """Return the first ciphertext block that repeats, or None. A repeated block
    in a ciphertext is the ECB tell (identical plaintext block -> identical ct)."""
    seen = {}
    for i in range(0, len(data) - len(data) % bs, bs):
        blk = data[i:i + bs]
        if blk in seen:
            return blk
        seen[blk] = i
    return None


def detect_ecb(oracle, block_size: int = 16, probes: int = 4) -> bool:
    """Ask `oracle(bytes) -> ciphertext` to encrypt a repeated marker and look for
    duplicate blocks. Recognize: 'which mode is this?' with an encryption oracle."""
    r = oracle(b"A" * block_size * probes)
    return ecb_repeated_block(r, block_size) is not None


def ecb_byte_at_a_time(oracle, prefix_len: int, target_len: int,
                       block_size: int = 16, alphabet: bytes = None):
    """Classic 'ECB byte-at-a-time' decryption oracle attack.
    oracle(known_prefix + chosen) -> ECB ciphertext; prefix_len = bytes of the
    real secret already recovered; returns the full secret bytes.
    Recognize: 'encrypt(your_input + flag)' with ECB, block-aligned oracle."""
    if alphabet is None:
        alphabet = bytes(range(256))
    recovered = bytearray()
    while len(recovered) < target_len:
        fill = block_size - 1 - (len(recovered) % block_size)
        target_block = len(recovered) // block_size
        # dictionary: encrypt fill bytes + candidate for the next unknown byte
        base = b"A" * fill
        table = {}
        for c in alphabet:
            ct = oracle(base + bytes(recovered) + bytes([c]))
            table[ct[target_block * block_size:(target_block + 1) * block_size]] = c
        ct = oracle(base)
        want = ct[target_block * block_size:(target_block + 1) * block_size]
        if want not in table:
            break
        recovered.append(table[want])
    return bytes(recovered)


def cbc_bitflip(ciphertext: bytes, offset_in_block: int, wanted: bytes,
                block_size: int = 16):
    """CBC malleability: to change plaintext byte i of block N (i.e. at absolute
    offset `offset_in_block` within a block) to `wanted`, XOR that value into the
    PREVIOUS ciphertext block at the same offset. Returns the edited ciphertext.
    Recognize: an encrypted cookie/token whose plaintext you partly know."""
    if not (0 <= offset_in_block < block_size):
        raise ValueError("offset must be inside a block")
    ct = bytearray(ciphertext)
    # find the block that owns this offset, edit the block before it
    idx = (offset_in_block // block_size) * block_size
    for k, w in enumerate(wanted):
        ct[idx - block_size + (offset_in_block % block_size) + k] ^= w
    return bytes(ct)


def cbc_padding_oracle(ciphertext: bytes, iv: bytes, oracle,
                       block_size: int = 16) -> bytes:
    """Generic CBC padding-oracle decryption (Vaudenay). `oracle(ct) -> bool`
    returns True iff the padding of the decryption of ct (with the given IV) is
    valid. Recovers the plaintext block by block, last to first.
    Recognize: a service that says 'bad padding' vs anything else."""
    ct = bytes(ciphertext)
    blocks = [ct[i:i + block_size] for i in range(0, len(ct), block_size)]
    prev_blocks = [bytes(iv)] + blocks[:-1]
    out = b""
    for bi in range(len(blocks) - 1, -1, -1):
        cprev = bytearray(prev_blocks[bi])
        inter = bytearray(block_size)      # intermediate value D(C_i)
        plain = bytearray(block_size)
        for pad in range(1, block_size + 1):
            pos = block_size - pad
            for j in range(pos + 1, block_size):
                cprev[j] = inter[j] ^ pad
            found = None
            for g in range(256):
                cprev[pos] = g
                try:
                    valid = oracle(bytes(cprev) + blocks[bi])
                except Exception:
                    valid = False
                if not valid:
                    continue
                if pad == 1 and pos > 0:
                    # 2-in-1 ambiguity: the true "0x01" candidate keeps a valid
                    # padding when the preceding byte is flipped; a candidate that
                    # is really a longer padding (0x02 0x02 ...) breaks. Reject
                    # the ones that break.
                    cprev[pos - 1] ^= 1
                    try:
                        ok2 = oracle(bytes(cprev) + blocks[bi])
                    except Exception:
                        ok2 = False
                    cprev[pos - 1] ^= 1
                    if not ok2:
                        continue
                found = g
                break
            if found is None:
                raise RuntimeError("padding oracle gave no answer at pad=%d" % pad)
            inter[pos] = found ^ pad
            plain[pos] = inter[pos] ^ prev_blocks[bi][pos]
        out = bytes(plain) + out
    return out


# =============================================================================
# 5. STREAM-CIPHER ATTACKS
# =============================================================================

def ctr_keystream_reuse(known_pt: bytes, known_ct: bytes, target_ct: bytes) -> bytes:
    """Two messages encrypted with the SAME keystream (fixed nonce/counter, or a
    re-seeded PRNG stream cipher): ks = known_pt ^ known_ct, then target_pt =
    target_ct ^ ks. Recognize: 'nonce reused', 'same seed', status+secret pair."""
    return xor(xor(known_pt, known_ct), target_ct, longest=True)


def xor_repeating_key_break(data: bytes, max_keylen: int = 32):
    """Break repeating-key XOR. Returns (key_guess, plaintext_guess). Handy for
    single-byte Caesar/XOR too (key length 1)."""
    best = None
    for klen in range(1, max_keylen + 1):
        cols = [data[i::klen] for i in range(klen)]
        key = bytearray()
        for col in cols:
            cand = max(range(256), key=lambda k: english_score(bytes(c ^ k for c in col)))
            key.append(cand)
        pt = xor(data, bytes(key), longest=True)
        sc = english_score(pt)
        if best is None or sc > best[0]:
            best = (sc, bytes(key), pt)
    return best[1], best[2]


def salsa20_keystream_delta(known_pt: bytes, known_ct: bytes) -> bytes:
    """For a stream cipher record format `nonce || ciphertext`, isolate the
    keystream: ks = known_pt ^ ct_body. Feed ct_body (not the nonce) in."""
    return xor(known_pt, known_ct)


# =============================================================================
# 6. SHA-256 + HMAC  (stateful -> length extension)
# =============================================================================

_K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]
_H0 = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
       0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]


def _sha256_compress(state, block: bytes):
    w = list(struct.unpack(">16I", block)) + [0] * 48
    for i in range(16, 64):
        s0 = _rotr(w[i - 15], 7) ^ _rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
        s1 = _rotr(w[i - 2], 17) ^ _rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & 0xFFFFFFFF
    a, b, c, d, e, f, g, h = state
    for i in range(64):
        S1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
        ch = (e & f) ^ (~e & g)
        t1 = (h + S1 + ch + _K[i] + w[i]) & 0xFFFFFFFF
        S0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (S0 + maj) & 0xFFFFFFFF
        h, g, f, e, d, c, b, a = g, f, e, (d + t1) & 0xFFFFFFFF, c, b, a, (t1 + t2) & 0xFFFFFFFF
    return [(x + y) & 0xFFFFFFFF for x, y in zip(state, (a, b, c, d, e, f, g, h))]


def _rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def sha256_state(data: bytes, state=None, length: int = None):
    """SHA-256 that exposes its internal state. `length` is the true message
    length in bytes (needed when continuing a hash you did not compute).
    Returns (digest_bytes, state_list, total_length)."""
    state = list(_H0) if state is None else list(state)
    length = 0 if length is None else length
    total = length + len(data)
    padded = data + b"\x80"
    while len(padded) % 64 != 56:
        padded += b"\x00"
    padded += struct.pack(">Q", total * 8)
    for i in range(0, len(padded), 64):
        state = _sha256_compress(state, padded[i:i + 64])
    return b"".join(struct.pack(">I", x) for x in state), state, total


def sha256(data: bytes) -> bytes:
    return sha256_state(data)[0]


def hmac_sha256(key: bytes, msg: bytes) -> bytes:
    """Standard HMAC-SHA256. Recognize: a MAC you must forge with a known key or
    a length-extension candidate (use sha256_length_extension instead when the
    construction is secret-prefix hash rather than HMAC)."""
    return hmac.new(key, msg, hashlib.sha256).digest()


def sha256_length_extension(orig_msg: bytes, orig_digest: bytes, append: bytes,
                            key_len: int):
    """SHA-256 length-extension attack on the (insecure) MAC
        tag = SHA256(secret || message)
    Guess the secret length `key_len`; returns (forged_message, forged_tag,
    glue_padding). Forge a MAC for secret||message||glue||append without the key.
    Recognize: 'tag = sha256(secret + data)', a cookie/signature to extend."""
    glue = b"\x80"
    while (key_len + len(orig_msg) + len(glue)) % 64 != 56:
        glue += b"\x00"
    glue += struct.pack(">Q", (key_len + len(orig_msg)) * 8)
    state = list(struct.unpack(">8I", orig_digest))
    forged_tag, _, _ = sha256_state(append, state=state,
                                    length=key_len + len(orig_msg) + len(glue))
    return orig_msg + glue + append, forged_tag, glue


# =============================================================================
# 7. JWT
# =============================================================================

def b64url_decode(s: str) -> bytes:
    s = s.strip()
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def b64url_encode(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def jwt_decode(token: str):
    """Split a JWT and JSON-decode header + payload (signature left as bytes).
    Returns (header_dict, payload_dict, signature_bytes, signing_input_bytes)."""
    parts = token.split(".")
    hdr = json.loads(b64url_decode(parts[0]))
    pl = json.loads(b64url_decode(parts[1]))
    sig = b64url_decode(parts[2]) if len(parts) > 2 else b""
    signing_input = (parts[0] + "." + parts[1]).encode()
    return hdr, pl, sig, signing_input


def jwt_forge_none(payload: dict, header: dict = None) -> str:
    """'alg: none' bypass: the server trusts the header's algorithm and skips the
    signature. Recognize: a token whose header says which alg to use and a
    verifier that honours 'none' (try 'none', 'None', 'NONE', 'nOnE')."""
    header = {"alg": "none", "typ": "JWT"} if header is None else header
    h = b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    p = b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    return "%s.%s." % (h, p)


def jwt_hs256(payload: dict, key: bytes, header: dict = None) -> str:
    """Forge an HS256 token (when the secret key is known/weak/cracked)."""
    header = {"alg": "HS256", "typ": "JWT"} if header is None else header
    h = b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    p = b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = ("%s.%s" % (h, p)).encode()
    sig = hmac.new(key, signing_input, hashlib.sha256).digest()
    return "%s.%s.%s" % (h, p, b64url_encode(sig))


def jwt_alg_confusion(payload: dict, rsa_public_key_pem: bytes, header: dict = None) -> str:
    """RS256 -> HS256 confusion: sign with the server's PUBLIC key as the HMAC
    secret. Some verifiers use one code path keyed on the header. Recognize: a
    JWT library configured with an RSA public key that also accepts HS256."""
    header = {"alg": "HS256", "typ": "JWT"} if header is None else header
    h = b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    p = b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = ("%s.%s" % (h, p)).encode()
    sig = hmac.new(rsa_public_key_pem, signing_input, hashlib.sha256).digest()
    return "%s.%s.%s" % (h, p, b64url_encode(sig))


# =============================================================================
# 8. PASSWORD-SEALED CONFIG  (AES-256-GCM, PBKDF2-SHA256 key)
# =============================================================================

CONFIG_KDF_ITERATIONS = 200_000


def seal_with_password(password, obj, iterations: int = CONFIG_KDF_ITERATIONS) -> dict:
    """Encrypt a JSON-serialisable dict with a password-derived AES-256-GCM key.

    Key = PBKDF2-HMAC-SHA256(password, random 16-byte salt, `iterations`).
    A fresh 12-byte nonce is used each call. Returns a plain dict you can dump to
    JSON (salt/nonce/ciphertext are base64). Decrypt with open_with_password and
    the SAME password. Wrong password => GCM tag check fails (ValueError)."""
    if isinstance(password, str):
        password = password.encode()
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = hashlib.pbkdf2_hmac("sha256", password, salt, iterations, 32)
    ct = aes_gcm_encrypt(key, nonce, json.dumps(obj, separators=(",", ":")).encode())
    return {"v": 1, "kdf": "pbkdf2-sha256", "iterations": iterations,
            "salt": base64.b64encode(salt).decode(),
            "nonce": base64.b64encode(nonce).decode(),
            "ct": base64.b64encode(ct).decode()}


def open_with_password(password, blob: dict):
    """Reverse of seal_with_password: returns the dict. Raises ValueError on a
    wrong password or a tampered file (authenticated encryption)."""
    if isinstance(password, str):
        password = password.encode()
    salt = base64.b64decode(blob["salt"])
    nonce = base64.b64decode(blob["nonce"])
    ct = base64.b64decode(blob["ct"])
    iterations = int(blob.get("iterations", CONFIG_KDF_ITERATIONS))
    key = hashlib.pbkdf2_hmac("sha256", password, salt, iterations, 32)
    try:
        pt = aes_gcm_decrypt(key, nonce, ct)
    except ValueError:
        raise ValueError("wrong password or corrupted file")
    return json.loads(pt.decode())


# =============================================================================
# self-test
# =============================================================================

if __name__ == "__main__":
    print("advcrypto self-test")
    # FIPS-197 AES-128 test vector
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    ct = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
    assert aes_encrypt_block(key, pt) == ct
    assert aes_decrypt_block(key, ct) == pt
    # roundtrips
    data = b"the quick brown fox jumps over the lazy dog" * 3
    assert aes_ecb_dec(key, aes_ecb_enc(key, data))[:len(data)] == data
    assert aes_cbc_dec(key, bytes(16), aes_cbc_enc(key, bytes(16), data), unpad=True) == data
    assert aes_ctr_dec(key, 7, aes_ctr_enc(key, 7, data)) == data
    # GCM NIST test vector (AES-128, zero key/iv, empty aad)
    gk = bytes(16)
    g = aes_gcm_encrypt(gk, bytes(12), b"")
    assert g.hex() == "58e2fccefa7e3061367f1d57a4e7455a", g.hex()
    g = aes_gcm_encrypt(gk, bytes(12), bytes(16))
    assert g.hex() == ("0388dace60b6a392f328c2b971b2fe78"
                       "ab6e47d42cec13bdf53a67b21257bddf"), g.hex()
    assert aes_gcm_decrypt(gk, bytes(12), g) == bytes(16)
    # HMAC + length extension sanity
    dg = sha256(b"abc")
    assert dg.hex() == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", dg.hex()
    msg, tag, _ = sha256_length_extension(b"user", sha256(b"SECRETuser"), b"admin", 6)
    assert tag == sha256(b"SECRET" + msg)
    # password sealing round-trip
    blob = seal_with_password("hunter2", {"model": "m", "api_key": "k"}, iterations=1000)
    assert open_with_password("hunter2", blob) == {"model": "m", "api_key": "k"}
    try:
        open_with_password("wrong", blob)
        raise AssertionError("wrong password accepted")
    except ValueError:
        pass
    print("  all asserts passed")
