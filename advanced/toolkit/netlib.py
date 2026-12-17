"""
netlib.py -- capture reading, packet parsing and TCP reassembly, pure stdlib.

No scapy needed. Handles both classic `pcap` and `pcapng`, the link types that
show up in the course (Ethernet, Linux cooked/SLL, raw IP, 802.11 and radiotap),
and gives you the two things you always want in a network challenge:
    * the reassembled byte stream of every TCP conversation, and
    * a quick way to peek at UDP payloads / 802.11 frames.

Typical use:
    import netlib as N
    cap = N.Capture("challenge.pcap")
    cap.summary()
    streams = N.tcp_streams(cap)          # {(src,sport,dst,dport): bytes}
    for k, data in streams.items(): ...
"""

from __future__ import annotations
import struct, re

# link types (DLT)
LINKTYPE_NULL = 0
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LINUX_SLL = 113
LINKTYPE_IEEE802_11 = 105
LINKTYPE_IEEE802_11_RADIOTAP = 127

_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 0),   # little-endian, microseconds
    b"\xa1\xb2\xc3\xd4": (">", 0),   # big-endian, microseconds
    b"\x4d\x3c\xb2\xa1": ("<", 1),   # little-endian, nanoseconds
    b"\xa1\xb2\x3c\x4d": (">", 1),   # big-endian, nanoseconds
}
_PCAPNG_SHB = b"\x0a\x0d\x0d\x0a"


class Capture:
    """A capture: a link type plus a list of (ts, link_layer_bytes) packets."""

    def __init__(self, path):
        with open(path, "rb") as f:
            self.raw = f.read()
        self.path = path
        self.packets = []        # list[(float ts, int orig_len, bytes frame)]
        if self.raw[:4] == _PCAPNG_SHB:
            self._read_pcapng()
        elif self.raw[:4] in _PCAP_MAGICS:
            self._read_pcap()
        else:
            raise ValueError("not a pcap/pcapng file: %s" % path)
        self.linktype = self._linktype

    # -- classic pcap ---------------------------------------------------------
    def _read_pcap(self):
        endian, nano = _PCAP_MAGICS[self.raw[:4]]
        self._linktype = struct.unpack(endian + "I", self.raw[20:24])[0]
        off, div = 24, (1_000_000_000 if nano else 1_000_000)
        d = self.raw
        while off + 16 <= len(d):
            ts_s, ts_frac, incl, orig = struct.unpack(endian + "IIII", d[off:off + 16])
            off += 16
            frame = d[off:off + incl]
            off += incl
            self.packets.append((ts_s + ts_frac / div, orig, frame))

    # -- pcapng ---------------------------------------------------------------
    def _read_pcapng(self):
        d = self.raw
        off = 0
        endian = "<"
        linktypes = {}       # interface id -> link type
        iface = 0
        self._linktype = LINKTYPE_ETHERNET
        while off + 12 <= len(d):
            btype = int.from_bytes(d[off:off + 4], "little")
            if d[off:off + 4] == _PCAPNG_SHB or d[off:off + 4][::-1] == _PCAPNG_SHB:
                # section header: learn byte order from the byte-order magic
                bom = d[off + 8:off + 12]
                endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
                blen = struct.unpack(endian + "I", d[off + 4:off + 8])[0]
                linktypes.clear()
                iface = 0
                off += blen
                continue
            blen = struct.unpack(endian + "I", d[off + 4:off + 8])[0]
            if blen < 12:
                break
            body = d[off + 8:off + blen - 4]
            if btype == 1:      # Interface Description Block
                lt = struct.unpack(endian + "H", body[0:2])[0]
                linktypes[iface] = lt
                self._linktype = lt
                iface += 1
            elif btype == 6:    # Enhanced Packet Block
                iid, tsh, tsl, cap_len, orig_len = struct.unpack(endian + "IIIII", body[:20])
                frame = body[20:20 + cap_len]
                ts = ((tsh << 32) | tsl) / 1_000_000.0
                self.packets.append((ts, orig_len, frame))
            elif btype == 3:    # Simple Packet Block
                orig_len = struct.unpack(endian + "I", body[:4])[0]
                self.packets.append((0.0, orig_len, body[4:]))
            off += blen

    # -- convenience ----------------------------------------------------------
    def summary(self):
        """Print a one-line-per-conversation overview (protocols, ports, sizes)."""
        streams = tcp_streams(self)
        print("[capture] %s  linktype=%d  packets=%d  tcp-streams=%d"
              % (self.path, self._linktype, len(self.packets), len(streams)))
        for k, v in sorted(streams.items(), key=lambda kv: -len(kv[1])):
            s = "%s:%d -> %s:%d" % k
            hint = ""
            if v[:2] == b"\x16\x03": hint = "TLS"
            elif v[:4] == b"SSH-": hint = "SSH"
            elif v[:4] in (b"GET ", b"POST", b"HEAD") or b"HTTP/" in v[:20]: hint = "HTTP"
            print("  %-45s %6d bytes  %s" % (s, len(v), hint))
        return streams


# =============================================================================
# layer parsers (each returns None when the layer is absent)
# =============================================================================

def _u16be(b, o):
    return int.from_bytes(b[o:o + 2], "big")


def parse_ethernet(frame: bytes):
    """(ethertype, payload) after a 14-byte Ethernet header. Handles one VLAN."""
    if len(frame) < 14:
        return None
    ethertype = _u16be(frame, 12)
    payload = frame[14:]
    if ethertype == 0x8100 and len(payload) >= 4:  # 802.1Q
        ethertype = _u16be(payload, 2)
        payload = payload[4:]
    return ethertype, payload


def parse_linux_sll(frame: bytes):
    """Linux cooked capture: 16-byte header, then the network layer."""
    if len(frame) < 16:
        return None
    return _u16be(frame, 14), frame[16:]


def parse_radiotap(frame: bytes):
    """Strip a radiotap header, returning the 802.11 frame or None.
    Radiotap fields are little-endian."""
    if len(frame) < 4:
        return None
    hlen = int.from_bytes(frame[2:4], "little")
    return frame[hlen:] if 0 < hlen <= len(frame) else None


def l3_from_link(frame: bytes, linktype: int):
    """Return (ethertype, layer3_bytes) for the capture's link type."""
    if linktype == LINKTYPE_ETHERNET:
        return parse_ethernet(frame)
    if linktype == LINKTYPE_LINUX_SLL:
        return parse_linux_sll(frame)
    if linktype in (LINKTYPE_RAW, LINKTYPE_NULL):
        # raw IP; guess v4 vs v6 from the version nibble
        if frame and frame[0] >> 4 == 6:
            return 0x86DD, frame
        return 0x0800, frame
    if linktype in (LINKTYPE_IEEE802_11, LINKTYPE_IEEE802_11_RADIOTAP):
        return None       # use wpa.py / dot11_* helpers for 802.11
    if frame and frame[0] >> 4 in (4, 6):
        return (0x0800 if frame[0] >> 4 == 4 else 0x86DD), frame
    return parse_ethernet(frame)


def parse_ipv4(pkt: bytes):
    """Return dict(proto, src, dst, payload) or None. No IP reassembly."""
    if len(pkt) < 20 or pkt[0] >> 4 != 4:
        return None
    ihl = (pkt[0] & 0xF) * 4
    total = _u16be(pkt, 2)
    if pkt[9] in (6, 17) and len(pkt) >= ihl:
        payload = pkt[ihl:total] if total >= ihl else pkt[ihl:]
    else:
        payload = pkt[ihl:]
    return {"proto": pkt[9],
            "src": ".".join(str(b) for b in pkt[12:16]),
            "dst": ".".join(str(b) for b in pkt[16:20]),
            "payload": payload}


def parse_ipv6(pkt: bytes):
    """Return dict(proto, src, dst, payload) for the common case (no ext hdrs)."""
    if len(pkt) < 40 or pkt[0] >> 4 != 6:
        return None
    nxt = pkt[6]
    payload = pkt[40:]
    # skip a couple of the most common extension headers
    while nxt in (0, 43, 60) and len(payload) >= 8:
        nxt = payload[0]
        payload = payload[8 + _u16be(payload, 2):]
    def _addr(o):
        return ":".join("%x" % _u16be(pkt, o + 2 * i) for i in range(8))
    return {"proto": nxt, "src": _addr(8), "dst": _addr(24), "payload": payload}


def parse_tcp(seg: bytes):
    """Return dict(sport, dport, seq, ack, flags, payload) or None."""
    if len(seg) < 20:
        return None
    sport, dport, seq, ack = struct.unpack(">HHII", seg[:12])
    doff = (seg[12] >> 4) * 4
    flags = seg[13]
    return {"sport": sport, "dport": dport, "seq": seq, "ack": ack,
            "flags": flags, "payload": seg[doff:] if doff >= 20 else b""}


def parse_udp(seg: bytes):
    """Return dict(sport, dport, payload) or None."""
    if len(seg) < 8:
        return None
    sport, dport, length = struct.unpack(">HHH", seg[:6])
    return {"sport": sport, "dport": dport, "payload": seg[8:length] if length >= 8 else seg[8:]}


def packets(cap: Capture):
    """Yield (ts, l3dict_or_None, l4dict_or_None) for every IP packet."""
    for ts, _, frame in cap.packets:
        l3 = l3_from_link(frame, cap._linktype)
        if not l3:
            continue
        etype, l3bytes = l3
        ip = parse_ipv4(l3bytes) if etype == 0x0800 else \
            (parse_ipv6(l3bytes) if etype == 0x86DD else None)
        if not ip:
            continue
        l4 = parse_tcp(ip["payload"]) if ip["proto"] == 6 else \
            (parse_udp(ip["payload"]) if ip["proto"] == 17 else None)
        yield ts, ip, l4


# =============================================================================
# TCP reassembly
# =============================================================================

def tcp_streams(cap: Capture):
    """Reassemble every TCP conversation into one bytes object per direction.

    Key = (src_ip, src_port, dst_ip, dst_port). Segments are ordered by sequence
    number and overlapping retransmissions are de-duplicated (later bytes win,
    which is what you want for a mostly-clean capture)."""
    segs = {}
    for _, ip, tcp in packets(cap):
        if tcp is None:
            continue
        payload = tcp["payload"]
        if not payload:
            continue
        key = (ip["src"], tcp["sport"], ip["dst"], tcp["dport"])
        segs.setdefault(key, {})[tcp["seq"]] = payload

    streams = {}
    for key, d in segs.items():
        ordered = sorted(d.items())
        buf = bytearray()
        # base sequence = lowest ISN; place each segment at (seq - base)
        base = ordered[0][0]
        for seq, data in ordered:
            off = seq - base
            if off < 0:
                continue
            if off > len(buf):
                buf.extend(b"\x00" * (off - len(buf)))
            end = off + len(data)
            if end > len(buf):
                buf.extend(b"\x00" * (end - len(buf)))
            buf[off:end] = data
        streams[key] = bytes(buf)
    return streams


def udp_datagrams(cap: Capture):
    """List of (src, sport, dst, dport, payload) UDP datagrams (no reassembly)."""
    out = []
    for _, ip, udp in packets(cap):
        if udp is None:
            continue
        out.append((ip["src"], udp["sport"], ip["dst"], udp["dport"], udp["payload"]))
    return out


# =============================================================================
# 802.11 helpers (frame-level; the WPA logic lives in wpa.py)
# =============================================================================

def dot11_frames(cap: Capture):
    """Yield the 802.11 frames of a capture (stripping radiotap if present)."""
    lt = cap._linktype
    for ts, _, frame in cap.packets:
        if lt == LINKTYPE_IEEE802_11_RADIOTAP:
            frame = parse_radiotap(frame)
            if frame is None:
                continue
        elif lt != LINKTYPE_IEEE802_11:
            raise ValueError("capture is not 802.11 (linktype=%d)" % lt)
        yield ts, frame


def dot11_fc(frame: bytes):
    """(type, subtype) of an 802.11 frame (frame control is little-endian)."""
    fc = int.from_bytes(frame[0:2], "little")
    return (fc >> 2) & 3, (fc >> 4) & 0xF


def dot11_is_qos(frame: bytes) -> bool:
    return bool((int.from_bytes(frame[0:2], "little") >> 4) & 0x8)


def dot11_header_len(frame: bytes) -> int:
    """802.11 MAC header length (24, or 26 with QoS)."""
    return 24 + (2 if dot11_is_qos(frame) else 0)


# =============================================================================
# self-test (builds synthetic Ethernet/IPv4/TCP packets and reassembles them)
# =============================================================================

def _mk_ipv4_tcp(src, dst, sport, dport, seq, payload):
    tcp = struct.pack(">HHIIBBHHH", sport, dport, seq, 0, 5 << 4, 0x18, 0, 0, 0) + payload
    ip = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0) + \
        bytes(map(int, src.split("."))) + bytes(map(int, dst.split("."))) + tcp
    eth = b"\x11" * 6 + b"\x22" * 6 + b"\x08\x00"
    return eth + ip


if __name__ == "__main__":
    print("netlib self-test")
    assert parse_ethernet(b"\x00" * 12 + b"\x08\x00" + b"XX") == (0x0800, b"XX")
    ip4 = struct.pack(">BBHHHBBH", 0x45, 0, 20 + 3, 0, 0, 64, 17, 0) + bytes([127, 0, 0, 1]) * 2 + b"abc"
    assert parse_ipv4(ip4)["proto"] == 17 and parse_ipv4(ip4)["src"] == "127.0.0.1"
    # synthetic capture reconstructed in memory
    cap = Capture.__new__(Capture)
    cap.path = "<mem>"
    frames = [_mk_ipv4_tcp("10.0.0.1", "10.0.0.2", 1111, 80, 1000, b"hello "),
              _mk_ipv4_tcp("10.0.0.1", "10.0.0.2", 1111, 80, 1006, b"world")]
    cap.packets = [(float(i), len(f), f) for i, f in enumerate(frames)]
    cap._linktype = LINKTYPE_ETHERNET
    streams = tcp_streams(cap)
    assert streams[("10.0.0.1", 1111, "10.0.0.2", 80)] == b"hello world", streams
    print("  all asserts passed")
