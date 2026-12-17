#!/usr/bin/env python3
"""
solve_tls.py -- recover a captured TLS session by breaking its RSA key exchange.

    python3 solve_tls.py challenge.pcap
    python3 solve_tls.py challenge.pcap --d <private_exponent>
    python3 solve_tls.py challenge.pcap --no-factor

Handles TLS 1.0/1.1/1.2, RSA key exchange, AES-CBC and AES-GCM suites. It parses
the handshake, factors the (weak) RSA modulus with Fermat, decrypts the
premaster, derives the master/keys, and prints the decrypted server data.
Needs `cnscrypto.py` on the path only as a fallback factorizer; otherwise
self-contained.
"""
import sys, os, argparse
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tlslib as T
import advcrypto as A


def main():
    ap = argparse.ArgumentParser(description="TLS capture solver (RSA key exchange)")
    ap.add_argument("pcap")
    ap.add_argument("--d", type=str, help="private exponent (skip factoring)")
    ap.add_argument("--no-factor", action="store_true", help="do not factor")
    ap.add_argument("-q", "--quiet", action="store_true")
    args = ap.parse_args()

    priv = None
    if args.d:
        priv = int(args.d, 0)

    try:
        res = T.analyze_file(args.pcap, private_key=priv,
                             factorate=not args.no_factor, verbose=not args.quiet)
    except Exception as e:
        print("[-] %s: %s" % (type(e).__name__, e))
        return 1
    text = res["plaintext"].decode("latin-1", "replace")
    print("\n--- decrypted server data (%d bytes) ---" % len(res["plaintext"]))
    print(text)
    flag = A.find_flag(res["plaintext"])
    print("\n[+] FLAG: %s" % flag if flag else "\n[-] no cns{...} found")
    return 0 if flag else 1


if __name__ == "__main__":
    sys.exit(main())
