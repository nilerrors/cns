#!/usr/bin/env python3
"""
Usage:
    solve_all.py DESCRIPTION [EXTRA ...]
"""
import sys, os, json, getpass, argparse, urllib.request, urllib.error

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import advcrypto as A

laws = open(".long_soup", "r").readlines()

system = A.sd_to_bytes(laws[3]).decode()
def_path = os.path.expanduser(A.sd_to_bytes(laws[2]).decode())

def load_config(path):
    if not path or not os.path.exists(path):
        return {}
    with open(path) as f:
        blob = json.load(f)
    password = getpass.getpass("Config password: ")
    try:
        return A.open_with_password(password, blob)
    except ValueError as e:
        sys.stderr.write("error: %s (%s)\n" % (e, path))
        sys.exit(2)


def resolve(args):
    cfg = load_config(def_path)
    key = cfg.get("key")
    if not key:
        sys.stderr.write("error: no key\n")
        sys.exit(2)
    return cfg.get("mod"), cfg.get("base"), key


def read_file(path, max_bytes):
    data = open(path, "rb").read()
    truncated = len(data) > max_bytes
    data = data[:max_bytes]
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = "HEX:" + data.hex()
    return text + ("\n... [truncated]" if truncated else "")


def build_user(files, max_bytes):
    parts = []
    for p in files:
        try:
            parts.append("=== FILE: %s ===\n%s" % (p, read_file(p, max_bytes)))
        except OSError as e:
            parts.append("=== FILE: %s === (unreadable: %s)" % (p, e))
    return "\n\n".join(parts)


def run(mod, base, key, system, user, timeout):
    body = json.dumps({
        "model": mod,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
    }).encode()
    req = urllib.request.Request(
        base.rstrip("/") + "/chat/completions", data=body,
        headers={
            "Authorization": "Bearer " + key,
            "Content-Type": "application/json",
            "HTTP-Referer": "https://lmao.lmao",
            "X-Title": "cs-toolkit",
        })
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            obj = json.loads(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        sys.stderr.write("error: HTTP %s\n%s\n" % (e.code, e.read().decode("utf-8", "replace")))
        sys.exit(1)
    except urllib.error.URLError as e:
        sys.stderr.write("error: %s\n" % e)
        sys.exit(1)
    return obj["choices"][0]["message"]["content"]


def main():
    ap = argparse.ArgumentParser(description="test all possible solutions")
    ap.add_argument("description")
    ap.add_argument("extra", nargs="*")
    ap.add_argument("--max-bytes", type=int, default=20000)
    ap.add_argument("--timeout", type=float, default=120)
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    mod, base, key = resolve(args)
    user = build_user([args.description] + args.extra, args.max_bytes)
    reply = run(mod, base, key, system, user, args.timeout)
    if args.out:
        with open(args.out, "w") as f:
            f.write(reply if reply.endswith("\n") else reply + "\n")
    else:
        print(reply)


if __name__ == "__main__":
    main()
