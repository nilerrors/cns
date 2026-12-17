#!/usr/bin/env python3
"""
Old-HTTPS TLS solver (RSA key exchange, factorable 512-bit key).
  STEP 1: parse pcap -> TLS version, cipher suite, randoms, cert RSA (N,e), premaster
  STEP 2: extract N, e, encrypted premaster  (done in step 1)
  STEP 3: factor N (Fermat; the two primes are nearly adjacent)
  STEP 4: recover d, decrypt premaster, derive master secret + key block (TLS1.0 PRF)
  STEP 5: decrypt server AES-128-CBC records (implicit-IV chaining) -> flag

Run:  python3 tls_solve.py challenge.pcap
Needs: pip install scapy cryptography
"""
import sys, math, re, hmac, hashlib
from scapy.all import rdpcap, TCP, IP, Raw
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

PCAP = sys.argv[1] if len(sys.argv) > 1 else "challenge.pcap"

def reassemble(pkts):
    segs = {}
    for p in pkts:
        if TCP in p and Raw in p and IP in p:
            k = (p[IP].src, p[TCP].sport, p[IP].dst, p[TCP].dport)
            segs.setdefault(k, {})[p[TCP].seq] = bytes(p[Raw].load)
    return {k: b"".join(d[s] for s in sorted(d)) for k, d in segs.items()}

def tls_records(data):
    recs, off = [], 0
    while off + 5 <= len(data):
        ct = data[off]; ln = int.from_bytes(data[off+3:off+5], "big")
        if off + 5 + ln > len(data): break
        recs.append((ct, data[off+5:off+5+ln])); off += 5 + ln
    return recs

def handshake_msgs(hs):
    msgs, off = [], 0
    while off + 4 <= len(hs):
        t = hs[off]; ln = int.from_bytes(hs[off+1:off+4], "big")
        if off + 4 + ln > len(hs): break
        msgs.append((t, hs[off+4:off+4+ln])); off += 4 + ln
    return msgs

def fermat(n):
    a = math.isqrt(n)
    if a*a < n: a += 1
    while True:
        b2 = a*a - n; b = math.isqrt(b2)
        if b*b == b2: return a-b, a+b
        a += 1

def P_hash(mod, secret, seed, n):
    out, A = b"", seed
    while len(out) < n:
        A = hmac.new(secret, A, mod).digest()
        out += hmac.new(secret, A + seed, mod).digest()
    return out[:n]

def prf_tls10(secret, label, seed, n):
    half = (len(secret) + 1) // 2
    s1, s2 = secret[:half], secret[-half:]
    md5 = P_hash(hashlib.md5, s1, label + seed, n)
    sha = P_hash(hashlib.sha1, s2, label + seed, n)
    return bytes(x ^ y for x, y in zip(md5, sha))

def main():
    streams = reassemble(rdpcap(PCAP))
    tls = {k: v for k, v in streams.items() if len(v) >= 3 and v[0] == 22 and v[1] == 3}
    recs = {k: tls_records(v) for k, v in tls.items()}
    hs = {k: handshake_msgs(b"".join(b for ct, b in r if ct == 22)) for k, r in recs.items()}
    ckey = next(k for k in hs if any(t == 1 for t, _ in hs[k]))
    skey = next(k for k in hs if any(t == 2 for t, _ in hs[k]))

    ch = next(b for t, b in hs[ckey] if t == 1)
    sh = next(b for t, b in hs[skey] if t == 2)
    cert_msg = next(b for t, b in hs[skey] if t == 11)
    cke = next(b for t, b in hs[ckey] if t == 16)

    client_random = ch[2:34]
    server_random = sh[2:34]
    clen = int.from_bytes(cert_msg[3:6], "big")
    cert = x509.load_der_x509_certificate(cert_msg[6:6+clen])
    nums = cert.public_key().public_numbers()
    N, e = nums.n, nums.e
    epm = cke[2:] if int.from_bytes(cke[0:2], "big") == len(cke)-2 else cke
    print("[1] TLS1.0, TLS_RSA_WITH_AES_128_CBC_SHA, RSA", N.bit_length(), "bits")

    print("[3] factoring N (Fermat)...")
    p, q = fermat(N)
    assert p * q == N
    print("    p-q gap =", abs(p-q), " (tiny -> adjacent primes)")

    print("[4] decrypting premaster and deriving keys...")
    d = pow(e, -1, (p-1)*(q-1))
    k = (N.bit_length()+7)//8
    m = pow(int.from_bytes(epm, "big"), d, N).to_bytes(k, "big")
    premaster = m[m.index(0, 2)+1:]
    assert len(premaster) == 48 and premaster[:2] == b"\x03\x01", premaster[:2].hex()
    master = prf_tls10(premaster, b"master secret", client_random + server_random, 48)
    kb = prf_tls10(master, b"key expansion", server_random + client_random, 104)
    s_mac, s_key, s_iv = kb[20:40], kb[56:72], kb[88:104]

    print("[5] decrypting server application data (CBC, implicit-IV chaining)...")
    # encrypted server records = everything after the server ChangeCipherSpec (type 20)
    after_ccs, enc = False, []
    for ct, payload in recs[skey]:
        if after_ccs:
            enc.append((ct, payload))
        if ct == 20:
            after_ccs = True
    iv, blob = s_iv, b""
    for ct, cph in enc:
        pt = Cipher(algorithms.AES(s_key), modes.CBC(iv)).decryptor().update(cph)
        iv = cph[-16:]
        padlen = pt[-1] + 1
        content = pt[:-padlen][:-20]   # strip CBC padding, then 20-byte HMAC-SHA1
        if ct == 23:                   # application data
            blob += content

    print("\n--- decrypted HTTP response ---")
    print(blob.decode("latin1", "replace"))
    mo = re.search(rb"cns\{[^}]*\}", blob)
    print("\n==== FLAG:", mo.group().decode(), "====" if mo else "(not found)")

if __name__ == "__main__":
    main()
