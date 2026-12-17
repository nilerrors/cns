#!/usr/bin/env python3
"""
solve_ssh.py -- recover a weak ephemeral Diffie-Hellman exponent from an SSH
capture, derive the session keys and decrypt the channel data.

    python3 solve_ssh.py ssh_capture.pcap
    python3 solve_ssh.py ssh_capture.pcap --bound 64     # exponent width in bits

The usual cause: the server's ephemeral exponent is 32 bits, so baby-step
giant-step recovers it in ~2^16 work even against a 2048-bit MODP group.
"""
import sys, os, argparse
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sshlib as S
import advcrypto as A
import netlib as N


def main():
    ap = argparse.ArgumentParser(description="SSH weak-DH capture solver")
    ap.add_argument("pcap")
    ap.add_argument("--bound", type=int, default=1 << 32,
                    help="assumed exponent upper bound (default 2**32)")
    ap.add_argument("-q", "--quiet", action="store_true")
    args = ap.parse_args()

    cap = N.Capture(args.pcap)
    sess = S.parse_session(cap)
    p, g = S.group_for(sess["kex"])
    if p is None:
        print("[-] unknown DH group for %r" % sess["kex"]); return 1
    if not args.quiet:
        print("[*] %s / %s" % (sess["V_C"].decode(), sess["V_S"].decode()))
        print("[*] kex=%s cipher c2s=%s s2c=%s" %
              (sess["kex"], sess["enc_c2s"], sess["enc_s2c"]))
        print("[*] p=%d bits, f=%d bits" % (p.bit_length(), sess["f"].bit_length()))

    y = S.bsgs(g, sess["f"], p, bound=args.bound)
    if y is None or pow(g, y, p) != sess["f"]:
        print("[-] exponent not within 2**%d" % args.bound.bit_length()); return 1
    K = pow(sess["e"], y, p)
    import hashlib
    hsh = S._hash_for(sess["kex"])
    H = hsh(S.ssh_string(sess["V_C"]) + S.ssh_string(sess["V_S"]) +
            S.ssh_string(sess["I_C"]) + S.ssh_string(sess["I_S"]) +
            S.ssh_string(sess["K_S"]) + S.ssh_mpint(sess["e"]) +
            S.ssh_mpint(sess["f"]) + S.ssh_mpint(K)).digest()
    if not args.quiet:
        print("[+] server exponent y = %d bits" % y.bit_length())
    key_len = 32 if sess["enc_s2c"].startswith("aes256") else 16
    keys = S.derive_keys(K, H, sess, nbytes_key=key_len)
    data = S.decrypt_ctr(keys[b"D"], keys[b"B"], sess["s_enc"], sess["s_nclear"],
                         keys[b"F"], sess["mac_s2c"])
    print("\n--- decrypted channel ---")
    print(data.decode("latin-1", "replace"))
    flag = A.find_flag(data)
    print("\n[+] FLAG: %s" % flag if flag else "\n[-] no cns{...} found")
    return 0 if flag else 1


if __name__ == "__main__":
    sys.exit(main())
