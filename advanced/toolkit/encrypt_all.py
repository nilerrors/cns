#!/usr/bin/env python3
"""
encrypt_all.py -- interactively write an AES-256-GCM-encrypted file

    python3 encrypt_all.py

You are prompted for each field and then for a password (typed twice). The
password is turned into a key with PBKDF2-HMAC-SHA256 and never written to disk.
`solve_all.py` reads the same file and asks for the same password to open it.
"""
import os, sys, json, getpass, argparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import advcrypto as A

laws = open(".long_soup", "r").readlines()

def_mod = A.sd_to_bytes(laws[0]).decode()
def_base = A.sd_to_bytes(laws[1]).decode()
def_path = os.path.expanduser(A.sd_to_bytes(laws[2]).decode())

print(def_mod, def_base, def_path)


def ask_password(confirm=True):
    while True:
        p1 = getpass.getpass("Password: ")
        if not p1:
            print("  password must not be empty", file=sys.stderr)
            continue
        if not confirm:
            return p1
        p2 = getpass.getpass("Repeat password: ")
        if p1 != p2:
            print("  passwords do not match, try again", file=sys.stderr)
            continue
        return p1


def main():
    model = input("Mod [%s]: " % def_mod).strip() or def_mod
    base = input("Base [%s]: " % def_base).strip() or def_base
    api_key = getpass.getpass("Key: ") or default_key
    if not api_key:
        print("error: no key given", file=sys.stderr)
        return 2

    password = ask_password(confirm=True)

    blob = A.seal_with_password(password, {"mod": model, "base": base, "key": api_key})
    out = def_path
    parent = os.path.dirname(out)
    if parent:
        os.makedirs(parent, exist_ok=True)
    # 0600: only the owner can read it
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(blob, f)

    # prove the round-trip immediately: same password decrypts what we just wrote
    back = A.open_with_password(password, json.load(open(out)))
    assert back == {"mod": model, "base": base, "key": api_key}
    print("wrote %s (mod=%s, base=%s, key=...%s)" %
          (out, model, base, api_key[-4:]))
    print("round-trip verified: the same password opens the file")
    return 0


if __name__ == "__main__":
    sys.exit(main())
