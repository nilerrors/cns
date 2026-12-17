"""
wpa.py -- WPA2-PSK four-way handshake cracking and CCMP decryption.

Pure stdlib for the crypto (PBKDF2 + the 802.11 PRF + AES-CTR via advcrypto),
plus netlib for the capture. Works on the `handshake.pcap` style capture:
SSID from the beacon, ANonce/SNonce from M1/M2, MIC from M2, then decrypt the
protected data frames with the derived temporal key.

    import wpa as W
    cap = W.load("handshake.pcap")
    hs  = W.extract_handshake(cap)
    pw  = W.crack(hs, "wordlist.txt")
    tk  = W.ptk_for(pw, hs)["tk"]
    print(W.recover_http(cap, tk))
"""

from __future__ import annotations
import hashlib, hmac, struct

import advcrypto as A
import netlib as N

PBKDF2_ROUNDS = 4096


def load(path: str) -> N.Capture:
    """Open a capture and assert it is 802.11 (radiotap or raw)."""
    cap = N.Capture(path)
    if cap.linktype not in (N.LINKTYPE_IEEE802_11, N.LINKTYPE_IEEE802_11_RADIOTAP):
        raise ValueError("not an 802.11 capture (linktype=%d)" % cap.linktype)
    return cap


def _eapol_offset(frame: bytes):
    """Return the offset of an EAPOL (0x888E) LLC/SNAP payload, or None."""
    h = N.dot11_header_len(frame)
    if frame[h:h + 8] == bytes.fromhex("aaaa03000000888e"):
        return h + 8
    if b"\x88\x8e" in frame[:h + 10]:
        return h + 8
    return None


def extract_handshake(cap: N.Capture):
    """Extract the WPA2 handshake parameters from an 802.11 capture.
    Returns a dict: ssid, ap, cl, anonce, snonce, eapol, mic."""
    ssid = ap = cl = anonce = snonce = m2 = mic = None
    for _ts, frame in N.dot11_frames(cap):
        typ, sub = N.dot11_fc(frame)
        if typ == 0 and sub == 8 and ssid is None:              # beacon -> SSID
            tp = frame[24 + 12:]
            i = 0
            while i + 2 <= len(tp):
                t, l = tp[i], tp[i + 1]
                if t == 0:
                    ssid = tp[i + 2:i + 2 + l]
                    break
                i += 2 + l
        off = _eapol_offset(frame)
        if off is None:
            continue
        eapol = frame[off:]
        if len(eapol) < 99:
            continue
        body = eapol[4:]
        ki = struct.unpack(">H", body[1:3])[0]
        nonce, mic_field = body[13:45], body[77:93]
        if not (ki & 0x100):                                   # M1: ANonce (AP -> ST)
            anonce = nonce
            ap, cl = frame[10:16], frame[4:10]
        elif (ki & 0x100) and not (ki & 0x40) and m2 is None:  # first M2: SNonce
            snonce, m2, mic = nonce, eapol, mic_field
    if ssid is None or anonce is None or snonce is None:
        raise RuntimeError("incomplete handshake (ssid=%s anonce=%s snonce=%s)"
                           % (bool(ssid), bool(anonce), bool(snonce)))
    return {"ssid": ssid, "ap": ap, "cl": cl, "anonce": anonce,
            "snonce": snonce, "eapol": m2, "mic": mic}


def pmk(passphrase: bytes, ssid: bytes) -> bytes:
    """PMK = PBKDF2-HMAC-SHA1(passphrase, SSID, 4096, 32 bytes)."""
    return hashlib.pbkdf2_hmac("sha1", passphrase, ssid, PBKDF2_ROUNDS, 32)


def _prf512(key: bytes, label: bytes, data: bytes) -> bytes:
    out, i = b"", 0
    while len(out) < 64:
        out += hmac.new(key, label + b"\x00" + data + bytes([i]), hashlib.sha1).digest()
        i += 1
    return out[:64]


def ptk_for(passphrase, hs) -> dict:
    """Derive the PTK (and split it) for a candidate passphrase.
    Returns dict(pmk, ptk, kck, kek, tk)."""
    if isinstance(passphrase, str):
        passphrase = passphrase.encode()
    p = pmk(passphrase, hs["ssid"])
    b = (min(hs["ap"], hs["cl"]) + max(hs["ap"], hs["cl"]) +
         min(hs["anonce"], hs["snonce"]) + max(hs["anonce"], hs["snonce"]))
    ptk = _prf512(p, b"Pairwise key expansion", b)
    return {"pmk": p, "ptk": ptk, "kck": ptk[:16], "kek": ptk[16:32], "tk": ptk[32:48]}


def mic_ok(passphrase, hs) -> bool:
    """Check a candidate passphrase against the M2 MIC (the actual handshake
    check). Uses the whole EAPOL frame with the MIC field zeroed."""
    kck = ptk_for(passphrase, hs)["kck"]
    eapol = bytearray(hs["eapol"])
    eapol[4 + 77:4 + 77 + 16] = b"\x00" * 16
    test = hmac.new(kck, bytes(eapol), hashlib.sha1).digest()[:16]
    return hmac.compare_digest(test, hs["mic"])


def crack(hs, wordlist, max_words=None, verbose=True):
    """Walk a wordlist and return the matching passphrase (bytes) or None."""
    with open(wordlist, "rb") as f:
        for i, line in enumerate(f):
            if max_words and i >= max_words:
                break
            pw = line.rstrip(b"\r\n")
            if not pw:
                continue
            if mic_ok(pw, hs):
                return pw
            if verbose and i and i % 5000 == 0:
                print("  ... %d candidates" % i)
    return None


# =============================================================================
# CCMP decryption
# =============================================================================

def decrypt_ccmp(tk: bytes, frame: bytes, pn_little: bool = False) -> bytes:
    """Decrypt one protected 802.11 data frame -> LLC/SNAP plaintext.
    `pn_little`: this capture uses little-endian packet numbers; stock Wireshark
    would NOT decrypt it (flip the flag if you get garbage)."""
    h = N.dot11_header_len(frame)
    a2 = frame[10:16]
    ccmp = frame[h:h + 8]
    data = frame[h + 8:]
    pn = bytes([ccmp[0], ccmp[1], ccmp[4], ccmp[5], ccmp[6], ccmp[7]])
    if not pn_little:
        pn = pn[::-1]
    ctr0 = bytes([1, 0]) + a2 + pn + b"\x00\x01"
    return A.aes_ctr_enc(tk, ctr0, data[:-8])          # drop the 8-byte MIC


def _parse_ipv4_tcp(pt: bytes):
    """Return (fromDS_hint_ok, payload) if `pt` is LLC/SNAP IPv4 TCP, else None."""
    if pt[:6] != bytes.fromhex("aaaa03000000") or pt[6:8] != b"\x08\x00":
        return None
    ip = pt[8:]
    if len(ip) < 20 or ip[0] >> 4 != 4:
        return None
    ihl = (ip[0] & 0xF) * 4
    total = struct.unpack(">H", ip[2:4])[0]
    if ip[9] != 6:
        return None
    tcp = ip[ihl:total] if total >= ihl else ip[ihl:]
    doff = (tcp[12] >> 4) * 4
    return tcp[4:8], tcp[doff:]


def recover_http(cap: N.Capture, tk: bytes, pn_little: bool = False) -> bytes:
    """Reassemble the server->client TCP payload from CCMP-protected frames."""
    seg = {}
    for _ts, frame in N.dot11_frames(cap):
        fc = struct.unpack("<H", frame[:2])[0]
        if (fc >> 2) & 3 != 2:                 # only data frames
            continue
        if not (fc >> 14) & 1:                 # only protected frames
            continue
        pt = decrypt_ccmp(tk, frame, pn_little=pn_little)
        parsed = _parse_ipv4_tcp(pt)
        if not parsed:
            continue
        seqbytes, payload = parsed
        if payload and (fc >> 9) & 1:          # fromDS -> server to client
            seg[struct.unpack(">I", seqbytes)[0]] = payload
    return b"".join(seg[s] for s in sorted(seg))


def solve(path: str, wordlist: str, pn_little=None, verbose: bool = True):
    """End-to-end: crack the passphrase and return (passphrase, decrypted_http).

    Packet-number endianness is a per-capture quirk; pass `pn_little` to force it,
    or leave it None to try both and keep whichever yields data."""
    cap = load(path)
    hs = extract_handshake(cap)
    if verbose:
        print("[wpa] ssid=%r" % hs["ssid"].decode("latin-1"))
    pw = crack(hs, wordlist, verbose=verbose)
    if pw is None:
        return None, None
    keys = ptk_for(pw, hs)
    if pn_little is not None:
        return pw, recover_http(cap, keys["tk"], pn_little=pn_little)
    best = b""
    for little in (True, False):
        data = recover_http(cap, keys["tk"], pn_little=little)
        if A.find_flag(data):
            return pw, data
        if len(data) > len(best):
            best = data
    return pw, best


# =============================================================================
# self-test: PBKDF2/PRF roundtrip against the real capture if present
# =============================================================================

if __name__ == "__main__":
    import os, sys
    print("wpa self-test")
    # WPA PRF sanity: 64-byte output, deterministic
    k = _prf512(b"\x00" * 32, b"Pairwise key expansion", b"\x11" * 48)
    assert len(k) == 64
    assert ptk_for(b"x", {"ssid": b"s", "ap": b"\x01" * 6, "cl": b"\x02" * 6,
                          "anonce": b"\x03" * 32, "snonce": b"\x04" * 32})["tk"].__len__() == 16
    cap = "../handshake/handshake.pcap"
    if os.path.exists(cap):
        hs = extract_handshake(load(cap))
        assert hs["ssid"] == b"cns-lab"
        assert mic_ok(b"handshake2026", hs)
        assert not mic_ok(b"handshake2027", hs)
        print("  handshake crack check: OK (handshake2026)")
    print("  all asserts passed")
