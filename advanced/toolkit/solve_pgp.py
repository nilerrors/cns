#!/usr/bin/env python3
"""
solve_pgp.py -- OpenPGP challenge solver (Web of Trust + Tampered Attachment).

Tampered attachment (verify each detached signature, keep the good parts):
    python3 solve_pgp.py tampered --base ../tampered_attachment

Web of Trust (walk the signature graph from the root, then decrypt):
    python3 solve_pgp.py wot --base ../web_of_trust \
        --root 777794A596D47B7CD021CEA3CD8F65DEE2610F1E
"""
import sys, os, argparse
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pgplib as P


def main():
    ap = argparse.ArgumentParser(description="OpenPGP challenge solver")
    sub = ap.add_subparsers(dest="cmd", required=True)

    t = sub.add_parser("tampered", help="verify per-artifact signatures")
    t.add_argument("--base", default=".")
    t.add_argument("--key", default="archivist.asc", help="signer public key")

    w = sub.add_parser("wot", help="walk the Web of Trust and decrypt")
    w.add_argument("--base", default=".")
    w.add_argument("--root", required=True, help="root fingerprint")
    w.add_argument("--keys", default="keys/*")
    w.add_argument("--secrets", default="secrets/*")
    w.add_argument("--message", default="message.asc")
    w.add_argument("--root-file", default="root.asc")

    args = ap.parse_args()
    g = P.GPG()

    if args.cmd == "tampered":
        key = os.path.join(args.base, args.key)
        if os.path.exists(key):
            g.import_files([key])
        flag, parts = P.solve_tampered(g, args.base)
        print("[+] concatenated parts: %s" % parts)
        print("[+] FLAG: %s" % flag if flag else "[-] no flag assembled")
        return 0 if flag else 1

    if args.cmd == "wot":
        flag, order = P.solve_web_of_trust(
            g, args.root,
            keys_glob=os.path.join(args.base, args.keys),
            secrets_glob=os.path.join(args.base, args.secrets),
            message=os.path.join(args.base, args.message),
            root_file=os.path.join(args.base, args.root_file))
        print("[+] FLAG: %s" % flag if flag else "[-] decryption produced no flag")
        return 0 if flag else 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
