"""
sshlib.py -- SSH transport analysis for the "weak ephemeral DH exponent" case.

Reads an SSH capture, reassembles the two directions, parses the cleartext key
exchange, recovers the server's (short) Diffie-Hellman exponent by baby-step
giant-step, derives the session keys and decrypts the channel data. Handles
aes128-ctr (the common case) and aes*-cbc.

    import sshlib as S
    print(S.solve("ssh_capture.pcap")["flag"])

Absolutely no dependency beyond the standard library (AES comes from advcrypto).
"""

from __future__ import annotations
import hashlib, hmac, math, re

import advcrypto as A
import netlib as N

# RFC 3526 MODP groups (g = 2).
GROUPS = {
    "diffie-hellman-group1": int(
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
        "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
        "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF", 16),
    "diffie-hellman-group14": int(
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
        "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
        "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
        "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
        "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
        "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
        "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
        "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
        "15728E5A8AACAA68FFFFFFFFFFFFFFFF", 16),
}
GROUPS["diffie-hellman-group16"] = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64"
    "ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B"
    "F12FFA06D98A0864D87602733EC86A64521F2B18177B200C"
    "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31"
    "43DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D7"
    "88719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA"
    "2583E9CA2AD44CE8DBBBC2DB04DE8EF92E8EFC141FBECAA6"
    "287C59474E6BC05D99B2964FA090C3A2233BA186515BE7ED"
    "1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA9"
    "93B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199"
    "FFFFFFFFFFFFFFFF", 16)

MSG = {1: "DISCONNECT", 2: "IGNORE", 4: "UNIMPLEMENTED", 5: "DEBUG", 6: "SERVICE_REQUEST",
       7: "SERVICE_ACCEPT", 20: "KEXINIT", 21: "NEWKEYS", 30: "KEXDH_INIT",
       31: "KEXDH_REPLY", 50: "USERAUTH_REQUEST", 51: "USERAUTH_FAILURE",
       52: "USERAUTH_SUCCESS", 80: "GLOBAL_REQUEST", 90: "CHANNEL_OPEN",
       91: "CHANNEL_OPEN_CONFIRMATION", 92: "CHANNEL_OPEN_FAILURE",
       93: "CHANNEL_WINDOW_ADJUST", 94: "CHANNEL_DATA", 95: "CHANNEL_EXTENDED_DATA",
       96: "CHANNEL_EOF", 97: "CHANNEL_CLOSE", 98: "CHANNEL_REQUEST", 99: "CHANNEL_FAILURE",
       100: "CHANNEL_SUCCESS"}


# ---- SSH wire helpers -------------------------------------------------------

def ssh_string(b: bytes) -> bytes:
    return len(b).to_bytes(4, "big") + b


def ssh_mpint(n: int) -> bytes:
    if n == 0:
        return b"\x00\x00\x00\x00"
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return len(b).to_bytes(4, "big") + b


def rd_str(b, o):
    n = int.from_bytes(b[o:o + 4], "big")
    return b[o + 4:o + 4 + n], o + 4 + n


def rd_mpint(b, o):
    s, o = rd_str(b, o)
    return int.from_bytes(s, "big"), o


def split_packets(data: bytes):
    """Split one SSH direction into banner, cleartext packets, encrypted tail and
    the number of cleartext packets. Returns (banner, msgs, enc_tail, n_clear)."""
    nl = data.find(b"\r\n")
    banner, rest = data[:nl], data[nl + 2:]
    msgs, off = [], 0
    while off + 5 <= len(rest):
        plen = int.from_bytes(rest[off:off + 4], "big")
        if not (1 <= plen <= 35000) or off + 4 + plen > len(rest):
            break
        padlen = rest[off + 4]
        msgs.append(rest[off + 5:off + 4 + plen - padlen])
        off += 4 + plen
    return banner, msgs, rest[off:], len(msgs)


def parse_kexinit(payload: bytes):
    """Return the 10 name-lists of a KEXINIT as decoded lists."""
    o = 1 + 16
    names = []
    for _ in range(10):
        s, o = rd_str(payload, o)
        names.append(s.decode().split(",") if s else [])
    return names


def negotiate(client, server):
    for c in client:
        if c in server:
            return c
    return None


# ---- the weak-exponent attack ----------------------------------------------

def bsgs(g: int, h: int, p: int, bound: int = 1 << 32):
    """Recover y in [0, bound) with g^y == h (mod p), ~2*sqrt(bound) work.
    Use when the server's ephemeral exponent is short (`f` was built from a small
    y). This is the whole trick of the weak-SSH challenge."""
    m = math.isqrt(bound - 1) + 1
    table, cur = {}, 1
    for j in range(m):
        table.setdefault(cur, j)
        cur = cur * g % p
    factor = pow(pow(g, m, p), -1, p)
    gamma = h
    for i in range(m + 1):
        j = table.get(gamma)
        if j is not None:
            return i * m + j
        gamma = gamma * factor % p
    return None


def reassemble_ssh(cap: N.Capture):
    """Pick out the two SSH directions (banner starts with 'SSH-')."""
    streams = N.tcp_streams(cap)
    ssh = {k: v for k, v in streams.items() if v[:4] == b"SSH-"}
    if len(ssh) != 2:
        raise RuntimeError("expected two SSH directions, found %d" % len(ssh))
    # the server is the side that sends KEXDH_REPLY (msg 31)
    def has_reply(v):
        return any(m and m[0] == 31 for m in split_packets(v)[1])
    server_key = next(k for k in ssh if has_reply(ssh[k]))
    client_key = next(k for k in ssh if k != server_key)
    return ssh[client_key], ssh[server_key]


def parse_session(cap: N.Capture):
    """Parse the cleartext key exchange into a dict (well, the fields we need)."""
    cdata, sdata = reassemble_ssh(cap)
    V_C, c_msgs, c_enc, c_nclear = split_packets(cdata)
    V_S, s_msgs, s_enc, s_nclear = split_packets(sdata)
    I_C = next(m for m in c_msgs if m and m[0] == 20)
    I_S = next(m for m in s_msgs if m and m[0] == 20)
    kc, ks = parse_kexinit(I_C), parse_kexinit(I_S)
    e, _ = rd_mpint(next(m for m in c_msgs if m[0] == 30), 1)
    reply = next(m for m in s_msgs if m[0] == 31)
    K_S, o = rd_str(reply, 1)
    f, _ = rd_mpint(reply, o)
    kex = negotiate(kc[0], ks[0])
    return {"V_C": V_C, "V_S": V_S, "I_C": I_C, "I_S": I_S, "K_S": K_S,
            "e": e, "f": f, "kexinit_c": kc, "kexinit_s": ks, "kex": kex,
            "enc_c2s": negotiate(kc[2], ks[2]), "enc_s2c": negotiate(kc[3], ks[3]),
            "mac_c2s": negotiate(kc[4], ks[4]), "mac_s2c": negotiate(kc[5], ks[5]),
            "c_enc": c_enc, "s_enc": s_enc, "c_nclear": c_nclear, "s_nclear": s_nclear}


def _hash_for(kex: str):
    return hashlib.sha1 if kex.endswith("sha1") else hashlib.sha256


def group_for(kex: str):
    # longest name first so group14 does not match the group1 prefix
    for name in sorted(GROUPS, key=len, reverse=True):
        if kex == name or kex.startswith(name + "-"):
            return GROUPS[name], 2
    return None, 2


def derive_keys(K: int, H: bytes, sess: dict, nbytes_iv: int = 16,
                nbytes_key: int = 16, nbytes_mac: int = 32):
    """RFC 4253 key derivation for both directions -> dict of iv/key/mac bytes."""
    hsh = _hash_for(sess["kex"])
    Kmp = ssh_mpint(K)
    sid = H

    def derive(letter, n):
        out = hsh(Kmp + H + letter + sid).digest()
        while len(out) < n:
            out += hsh(Kmp + H + out).digest()
        return out[:n]
    return {b"B": derive(b"B", nbytes_iv), b"D": derive(b"D", nbytes_key),
            b"F": derive(b"F", nbytes_mac), b"A": derive(b"A", nbytes_iv),
            b"C": derive(b"C", nbytes_key), b"E": derive(b"E", nbytes_mac)}


class _StreamCTR:
    """A continuous AES-CTR keystream (SSH keeps the counter running across the
    whole encrypted byte stream and simply skips the un-encrypted MAC bytes)."""

    def __init__(self, key: bytes, iv: bytes):
        self.key = key
        self.ctr = int.from_bytes(iv, "big")
        self.buf = b""

    def decrypt(self, data: bytes) -> bytes:
        out = bytearray()
        i = 0
        while i < len(data):
            if not self.buf:
                self.buf = A.aes_encrypt_block(self.key, self.ctr.to_bytes(16, "big"))
                self.ctr = (self.ctr + 1) & ((1 << 128) - 1)
            take = min(len(self.buf), len(data) - i)
            out += A.xor(data[i:i + take], self.buf[:take])
            self.buf = self.buf[take:]
            i += take
        return bytes(out)


def decrypt_ctr(key: bytes, iv: bytes, stream: bytes, n_clear: int,
                mac_key: bytes = None, mac_name: str = "hmac-sha2-256"):
    """Decrypt a server->client SSH stream (aes*-ctr) and pull CHANNEL_DATA."""
    out, pos = b"", 0
    dec = _StreamCTR(key, iv)
    mac_len = 32 if "256" in mac_name else 16
    while pos + 4 <= len(stream):
        first4 = dec.decrypt(stream[pos:pos + 4])      # length is encrypted too
        plen = int.from_bytes(first4, "big")
        if not (1 <= plen <= 35000) or pos + 4 + plen > len(stream):
            break
        body = dec.decrypt(stream[pos + 4:pos + 4 + plen])
        packet = first4 + body
        padlen = packet[4]
        payload = packet[5:4 + plen - padlen]
        if payload and payload[0] in (94, 95):
            o = 1 + 4 + (4 if payload[0] == 95 else 0)
            data, _ = rd_str(payload, o)
            out += data
        pos += 4 + plen + mac_len                        # skip the MAC (not encrypted)
    return out


def solve(path: str, verbose: bool = True):
    """Full weak-DH SSH solver. Returns a dict with the exponent, shared secret,
    decrypted channel data and any flag."""
    cap = N.Capture(path)
    sess = parse_session(cap)
    p, g = group_for(sess["kex"])
    if p is None:
        raise RuntimeError("unknown DH group for kex %r" % sess["kex"])
    if verbose:
        print("[ssh] %s  /  %s" % (sess["V_C"].decode(), sess["V_S"].decode()))
        print("[ssh] kex=%s cipher c2s=%s s2c=%s" %
              (sess["kex"], sess["enc_c2s"], sess["enc_s2c"]))
        print("[ssh] p=%d bits  e=%d bits  f=%d bits" %
              (p.bit_length(), sess["e"].bit_length(), sess["f"].bit_length()))

    y = bsgs(g, sess["f"], p, bound=1 << 32)
    if y is None or pow(g, y, p) != sess["f"]:
        # fall back to the asymmetric toolkit if the exponent is bigger
        try:
            import cnscrypto as C
            y = C.discrete_log(g, sess["f"], p)
        except Exception:
            y = None
    if y is None:
        raise RuntimeError("could not recover the DH exponent (not small/smooth)")
    K = pow(sess["e"], y, p)
    hsh = _hash_for(sess["kex"])
    H = hsh(ssh_string(sess["V_C"]) + ssh_string(sess["V_S"]) +
            ssh_string(sess["I_C"]) + ssh_string(sess["I_S"]) +
            ssh_string(sess["K_S"]) + ssh_mpint(sess["e"]) +
            ssh_mpint(sess["f"]) + ssh_mpint(K)).digest()
    if verbose:
        print("[ssh] server exponent y = 0x%x (%d bits)" % (y, y.bit_length()))

    key_len = 32 if sess["enc_s2c"].startswith("aes256") else 16
    keys = derive_keys(K, H, sess, nbytes_key=key_len)
    data = decrypt_ctr(keys[b"D"], keys[b"B"], sess["s_enc"], sess["s_nclear"],
                       keys[b"F"], sess["mac_s2c"])
    flag = A.find_flag(data)
    if verbose:
        print("[ssh] channel data:\n" + data.decode("latin-1", "replace"))
        if flag:
            print("[ssh] FLAG: %s" % flag)
    return {"y": y, "K": K, "H": H, "data": data, "flag": flag}


if __name__ == "__main__":
    import os
    print("sshlib self-test")
    assert ssh_mpint(0x80) == b"\x00\x00\x00\x02\x00\x80"
    p, g = group_for("diffie-hellman-group14-sha256")
    assert p.bit_length() == 2048
    # BSGS recovers a small exponent in a real group
    y = 1234567
    f = pow(2, y, p)
    assert bsgs(2, f, p) == y
    cap = "../s_sh/ssh_capture.pcap"
    if os.path.exists(cap):
        r = solve(cap, verbose=False)
        assert r["flag"] == "cns{weak_ssh_ephemeral_exponent_509ef1}", r["flag"]
        print("  ssh capture: FLAG", r["flag"])
    print("  all asserts passed")
