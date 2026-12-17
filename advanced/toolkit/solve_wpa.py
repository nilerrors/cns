#!/usr/bin/env python3
"""
solve_wpa.py -- crack a WPA2-PSK passphrase from a capture and decrypt the
protected traffic.

    python3 solve_wpa.py handshake.pcap wordlist.txt
    python3 solve_wpa.py handshake.pcap wordlist.txt --pn-little

Packet-number endianness is auto-detected unless you force it with
--pn-little/--pn-big. Prints the passphrase, the reassembled HTTP response and
any flag.
"""
import sys, os, argparse
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import wpa as W
import advcrypto as A


def main():
    ap = argparse.ArgumentParser(description="WPA2-PSK handshake cracker + CCMP decrypt")
    ap.add_argument("pcap")
    ap.add_argument("wordlist")
    ap.add_argument("--pn-little", dest="pn", action="store_const", const=True,
                    help="force little-endian packet numbers")
    ap.add_argument("--pn-big", dest="pn", action="store_const", const=False,
                    help="force big-endian packet numbers")
    ap.add_argument("-q", "--quiet", action="store_true")
    ap.set_defaults(pn=None)
    args = ap.parse_args()

    try:
        cap = W.load(args.pcap)
    except Exception as e:
        print("[-] %s: %s" % (type(e).__name__, e)); return 1
    try:
        hs = W.extract_handshake(cap)
    except Exception as e:
        print("[-] could not extract handshake: %s" % e); return 1
    print("[*] ssid=%r" % hs["ssid"].decode("latin-1"))
    pw = W.crack(hs, args.wordlist, verbose=not args.quiet)
    if pw is None:
        print("[-] passphrase not in wordlist"); return 1
    print("[+] passphrase: %s" % pw.decode("latin-1"))
    keys = W.ptk_for(pw, hs)
    orderings = [args.pn] if args.pn is not None else [True, False]
    best = b""
    for little in orderings:
        data = W.recover_http(cap, keys["tk"], pn_little=little)
        if A.find_flag(data):
            best = data; break
        if len(data) > len(best):
            best = data
    # keep the display readable: show from the first HTTP response onward, or a
    # printable-only strip if the stream is framed differently
    idx = best.find(b"HTTP/")
    shown = best[idx:] if idx >= 0 else bytes(
        b for b in best if 32 <= b < 127 or b in (9, 10, 13))
    print("\n--- decrypted traffic (%d bytes) ---" % len(best))
    print(shown.decode("latin-1", "replace"))
    flag = A.find_flag(best)
    print("\n[+] FLAG: %s" % flag if flag else "\n[-] no cns{...} found")
    return 0 if flag else 1


if __name__ == "__main__":
    sys.exit(main())
