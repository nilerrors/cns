#!/usr/bin/env python3
"""
SSH capture solver.
  STEP 1: read pcap, reassemble both TCP directions, list cleartext kex messages.
  STEP 2: extract V_C/V_S, I_C/I_S, e, f, K_S and the negotiated algorithms.

Run:  python3 solve.py ssh_capture.pcap
Needs: pip install scapy
"""
import sys
import re
import hmac
import hashlib
from math import isqrt
from scapy.all import rdpcap, TCP, IP, Raw
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

PCAP = sys.argv[1] if len(sys.argv) > 1 else "ssh_capture.pcap"

# RFC 3526 MODP groups; g = 2 for all of these.
GROUPS = {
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

def reassemble(pkts):
    segs = {}
    for p in pkts:
        if TCP in p and Raw in p and IP in p:
            key = (p[IP].src, p[TCP].sport, p[IP].dst, p[TCP].dport)
            segs.setdefault(key, {})[p[TCP].seq] = bytes(p[Raw].load)
    return {k: b"".join(d[s] for s in sorted(d)) for k, d in segs.items()}

def split_packets(data):
    """Return (banner, [cleartext_payloads], encrypted_tail, n_cleartext_pkts)."""
    nl = data.find(b"\r\n")
    banner, rest = data[:nl], data[nl+2:]
    msgs, off = [], 0
    while off + 5 <= len(rest):
        plen = int.from_bytes(rest[off:off+4], "big")
        if not (1 <= plen <= 35000) or off + 4 + plen > len(rest):
            break
        padlen = rest[off+4]
        msgs.append(rest[off+5:off+4+plen-padlen])
        off += 4 + plen
    return banner, msgs, rest[off:], len(msgs)

# SSH wire encoders (for the exchange hash and KDF)
def ssh_string(b):
    return len(b).to_bytes(4, "big") + b
def ssh_mpint(n):
    if n == 0:
        return b"\x00\x00\x00\x00"
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return len(b).to_bytes(4, "big") + b

# SSH wire readers
def rd_str(b, o):
    n = int.from_bytes(b[o:o+4], "big"); o += 4
    return b[o:o+n], o + n
def rd_mpint(b, o):
    s, o = rd_str(b, o)
    return int.from_bytes(s, "big"), o

def parse_kexinit(p):
    o = 1 + 16
    names = []
    for _ in range(10):
        s, o = rd_str(p, o)
        names.append(s.decode().split(",") if s else [])
    return names  # [kex, hostkey, enc_c2s, enc_s2c, mac_c2s, mac_s2c, ...]

def negotiate(client, server):
    for c in client:
        if c in server:
            return c
    return None

def bsgs(g, f, p, bound=1 << 32):
    """Recover y in [0, bound) with g^y == f (mod p). ~2*sqrt(bound) ops."""
    m = isqrt(bound - 1) + 1
    table, cur = {}, 1
    for j in range(m):
        if cur not in table:
            table[cur] = j
        cur = cur * g % p
    factor = pow(pow(g, m, p), -1, p)
    gamma = f
    for i in range(m):
        j = table.get(gamma)
        if j is not None:
            return i * m + j
        gamma = gamma * factor % p
    return None

def main():
    streams = reassemble(rdpcap(PCAP))
    ssh = {k: v for k, v in streams.items() if v[:4] == b"SSH-"}
    if len(ssh) != 2:
        print("expected 2 SSH directions, found", len(ssh)); return

    # server is the side on port 22
    server_key = next(k for k in ssh if k[1] == 22)
    client_key = next(k for k in ssh if k != server_key)
    V_S, s_msgs, s_enc, s_nclear = split_packets(ssh[server_key])
    V_C, c_msgs, c_enc, c_nclear = split_packets(ssh[client_key])

    I_C = next(m for m in c_msgs if m and m[0] == 20)
    I_S = next(m for m in s_msgs if m and m[0] == 20)
    kexinit_c = parse_kexinit(I_C)
    kexinit_s = parse_kexinit(I_S)

    e, _ = rd_mpint(next(m for m in c_msgs if m[0] == 30), 1)   # KEXDH_INIT: msg + e
    reply = next(m for m in s_msgs if m[0] == 31)               # KEXDH_REPLY
    K_S, o = rd_str(reply, 1)
    f, o = rd_mpint(reply, o)

    kex = negotiate(kexinit_c[0], kexinit_s[0])
    enc_sc = negotiate(kexinit_c[3], kexinit_s[3])
    enc_cs = negotiate(kexinit_c[2], kexinit_s[2])
    mac_sc = negotiate(kexinit_c[5], kexinit_s[5])
    mac_cs = negotiate(kexinit_c[4], kexinit_s[4])
    group = next((v for name, v in GROUPS.items() if kex.startswith(name)), None)
    g = 2

    print("V_C:", V_C.decode())
    print("V_S:", V_S.decode())
    print("negotiated kex   :", kex)
    print("negotiated cipher: c2s =", enc_cs, " s2c =", enc_sc)
    print("negotiated mac   : c2s =", mac_cs, " s2c =", mac_sc)
    print("host key type    :", rd_str(K_S, 0)[0].decode(errors="replace"))
    print()
    print("p bits:", group.bit_length() if group else "UNKNOWN GROUP", " g:", g)
    print("e bits:", e.bit_length())
    print("f bits:", f.bit_length(), "  <- server public; its exponent is the 32-bit one")
    print("I_C len:", len(I_C), " I_S len:", len(I_S), " K_S len:", len(K_S))
    print("e =", hex(e)[:50], "...")
    print("f =", hex(f)[:50], "...")

    print("\n[step 3] recovering the server's 32-bit exponent via BSGS...")
    y = bsgs(g, f, group)
    if y is None or pow(g, y, group) != f:
        print("  FAILED: exponent not within 2^32 (or wrong group)."); return
    K = pow(e, y, group)
    print("  y =", hex(y), f"({y.bit_length()} bits)")
    print("  verified: g^y mod p == f  ->", pow(g, y, group) == f)
    print("  shared secret K recovered:", K.bit_length(), "bits")
    print("  K =", hex(K)[:50], "...")

    print("\n[step 4] deriving session keys...")
    H = hashlib.sha256(
        ssh_string(V_C) + ssh_string(V_S) + ssh_string(I_C) + ssh_string(I_S) +
        ssh_string(K_S) + ssh_mpint(e) + ssh_mpint(f) + ssh_mpint(K)
    ).digest()
    sid = H
    Kmp = ssh_mpint(K)

    def derive(letter, nbytes):
        out = hashlib.sha256(Kmp + H + letter + sid).digest()
        while len(out) < nbytes:
            out += hashlib.sha256(Kmp + H + out).digest()
        return out[:nbytes]

    iv_sc  = derive(b"B", 16)   # server->client initial CTR block (AES-128)
    key_sc = derive(b"D", 16)   # server->client AES-128 key
    mac_sc = derive(b"F", 32)   # server->client HMAC-SHA2-256 key
    print("  H      =", H.hex())
    print("  IV  s2c=", iv_sc.hex())
    print("  key s2c=", key_sc.hex())
    print("  mac s2c=", mac_sc.hex())
    print("  (server sent", s_nclear, "cleartext packets;", len(s_enc), "encrypted bytes follow)")

    print("\n[step 5] decrypting server->client channel (AES-128-CTR) ...")
    MSG = {6: "SERVICE_ACCEPT", 52: "USERAUTH_SUCCESS", 80: "GLOBAL_REQUEST",
           90: "CHANNEL_OPEN", 91: "CHANNEL_OPEN_CONFIRMATION", 93: "CHANNEL_WINDOW_ADJUST",
           94: "CHANNEL_DATA", 95: "CHANNEL_EXTENDED_DATA", 96: "CHANNEL_EOF",
           97: "CHANNEL_CLOSE", 98: "CHANNEL_REQUEST", 99: "CHANNEL_FAILURE", 100: "CHANNEL_SUCCESS"}
    dec = Cipher(algorithms.AES(key_sc), modes.CTR(iv_sc)).decryptor()
    stream, pos, seq, blob = s_enc, 0, s_nclear, b""
    while pos + 4 <= len(stream):
        first4 = dec.update(stream[pos:pos+4])          # length is encrypted too (CTR)
        plen = int.from_bytes(first4, "big")
        if not (1 <= plen <= 35000) or pos + 4 + plen + 32 > len(stream):
            break
        packet = first4 + dec.update(stream[pos+4:pos+4+plen])
        mac = stream[pos+4+plen:pos+4+plen+32]          # MAC is NOT encrypted, not in CTR stream
        calc = hmac.new(mac_sc, seq.to_bytes(4, "big") + packet, hashlib.sha256).digest()
        padlen = packet[4]
        payload = packet[5:4+plen-padlen]
        mtype = payload[0] if payload else -1
        print(f"  seq {seq}: {str(MSG.get(mtype, mtype)):28} mac_ok={calc == mac} payload_len={len(payload)}")
        if mtype in (94, 95):                            # CHANNEL_DATA / CHANNEL_EXTENDED_DATA
            o = 1 + 4 + (4 if mtype == 95 else 0)
            data, _ = rd_str(payload, o)
            blob += data
        pos += 4 + plen + 32
        seq += 1

    print("\n  --- decrypted channel output ---")
    print(blob.decode("latin1", "replace"))
    m = re.search(rb"cns\{[^}]*\}", blob) or re.search(rb"cns\{[^}]*\}", stream)
    if m:
        print("\n==== FLAG:", m.group().decode(), "====")
    else:
        print("\n(no cns{...} found in channel data yet)")

if __name__ == "__main__":
    main()
