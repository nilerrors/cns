"""
pgplib.py -- OpenPGP helpers for the "Web of Trust" / "Tampered Attachment" class
of challenges, driven through the `gpg` binary.

You get: import keys, parse keys/signatures in the machine-readable colon format,
verify detached signatures (per artifact!), decrypt a message, and walk a trust
graph ("which key is trustworthy when it carries a good signature from an already
trusted key") without trusting key names.

    import pgplib as P
    g = P.GPG()
    g.import_files(["root.asc", "keys/*", "secrets/*"])
    trusted = g.trusted_keys("7777...F1E")
    for f in trusted: print(f)
    ok, text = g.decrypt("message.asc")
"""

from __future__ import annotations
import os, re, glob, shutil, subprocess, tempfile

FLAG_RE = re.compile(rb"[A-Za-z0-9_]{2,15}\{[^}\n]{1,200}\}")


def find_flag(data):
    if isinstance(data, str):
        data = data.encode("latin-1", "replace")
    m = FLAG_RE.search(data)
    return m.group(0).decode("latin-1") if m else None


class GPG:
    """A throwaway GnuPG home directory plus thin wrappers around `gpg`."""

    def __init__(self, homedir=None, gpg=None):
        self.gpg = gpg or shutil.which("gpg") or "gpg"
        self.homedir = homedir or tempfile.mkdtemp(prefix="cnspgp-")
        os.makedirs(self.homedir, mode=0o700, exist_ok=True)
        try:
            os.chmod(self.homedir, 0o700)
        except OSError:
            pass

    # -- process plumbing -----------------------------------------------------
    def run(self, args, input=None, check=False):
        cmd = [self.gpg, "--batch", "--yes", "--no-tty",
               "--homedir", self.homedir] + list(args)
        proc = subprocess.run(cmd, input=input, capture_output=True)
        if check and proc.returncode != 0:
            raise RuntimeError("gpg %s failed: %s" % (" ".join(args),
                               proc.stderr.decode("latin-1", "replace")))
        return proc

    def import_files(self, paths):
        """Import files, globs or directories. Returns gpg's import output."""
        files = []
        for p in paths:
            files.extend(sorted(glob.glob(p)) or ([p] if os.path.exists(p) else []))
        if not files:
            return ""
        return self.run(["--import"] + files).stderr.decode("latin-1", "replace")

    def packets(self, path):
        """`gpg --list-packets` output (structure of a message/key)."""
        return self.run(["--list-packets", path]).stdout.decode("latin-1", "replace")

    # -- listing --------------------------------------------------------------
    def list_keys(self, secret=False):
        """Return {fingerprint: {'uids': [...], 'keyid': ...}} for all keys."""
        flag = "--list-secret-keys" if secret else "--list-keys"
        out = self.run(["--with-colons", flag]).stdout.decode("latin-1", "replace")
        keys, cur = {}, None
        for line in out.splitlines():
            f = line.split(":")
            rec = f[0]
            if rec in ("pub", "sec"):
                cur = {"uids": [], "keyid": f[4], "fpr": None}
                keys.setdefault("_pending", []).append(cur)
            elif rec == "fpr" and cur is not None and cur["fpr"] is None:
                cur["fpr"] = f[9]
                keys[cur["fpr"]] = cur
            elif rec == "uid" and cur is not None:
                cur["uids"].append(f[9])
        keys.pop("_pending", None)
        return keys

    def list_sigs(self):
        """Return a list of edges (signer_keyid, signed_key_fpr, sig_class).

        Edge = "signer_keyid signed the key with fingerprint signed_key_fpr".
        Uses `gpg --with-colons --list-sigs`; maps signer keyids to fingerprints
        via list_keys()."""
        out = self.run(["--with-colons", "--list-sigs"]).stdout.decode("latin-1", "replace")
        keyid_to_fpr = {v["keyid"]: k for k, v in self.list_keys().items() if v.get("keyid")}
        edges, cur_fpr = [], None
        for line in out.splitlines():
            f = line.split(":")
            rec = f[0]
            if rec in ("pub", "sec"):
                cur_fpr = None
            elif rec == "fpr" and cur_fpr is None:
                cur_fpr = f[9]
                keyid_to_fpr.setdefault(f[9][-16:], f[9])
            elif rec == "sig" and cur_fpr:
                signer_keyid = f[4]
                sig_class = f[5] if len(f) > 5 else ""
                signer_fpr = keyid_to_fpr.get(signer_keyid, signer_keyid)
                edges.append((signer_fpr, cur_fpr, sig_class))
        return edges

    def check_sigs(self):
        """Return {signed_fpr: [(signer_fpr, validity), ...]} using --check-sigs.
        validity: '!' good, '?'/'-' unknown/unsigned, 'r' revoked, etc."""
        out = self.run(["--with-colons", "--check-sigs"]).stdout.decode("latin-1", "replace")
        keyid_to_fpr = {v["keyid"]: k for k, v in self.list_keys().items() if v.get("keyid")}
        res, cur = {}, None
        for line in out.splitlines():
            f = line.split(":")
            rec = f[0]
            if rec in ("pub", "sec"):
                cur = None
            elif rec == "fpr" and cur is None:
                cur = f[9]
            elif rec == "sig" and cur:
                signer = keyid_to_fpr.get(f[4], f[4])
                validity = f[1]
                good = validity in ("!", "u", "f")
                res.setdefault(cur, []).append((signer, validity, good))
        return res

    # -- trust graph ----------------------------------------------------------
    def trusted_keys(self, root_fpr, good_only=True):
        """Walk the Web of Trust from `root_fpr`.

        A key is trusted when it is the root, or when it carries a good signature
        from an already trusted key. Returns the trusted fingerprints in BFS
        order (root first). Names/filenames are ignored entirely."""
        root_fpr = root_fpr.replace(" ", "").upper()
        edges = self.list_sigs()
        checks = self.check_sigs() if good_only else None
        # adjacency: signer_fpr -> [signed_fpr]  ("who did this key sign?")
        adj = {}
        for signer, signed, cls in edges:
            if good_only:
                ok = any(s == signer and g for s, _, g in checks.get(signed, []))
                if not ok:
                    continue
            adj.setdefault(signer.upper(), []).append(signed.upper())
        trusted, queue = {root_fpr}, [root_fpr]
        order = [root_fpr]
        while queue:
            cur = queue.pop(0)
            for signed in adj.get(cur, []):
                if signed not in trusted:
                    trusted.add(signed)
                    order.append(signed)
                    queue.append(signed)
        return order

    def secret_key_files_for(self, fpr, secrets_dir):
        """Find the exported secret-key file under `secrets_dir` whose key
        fingerprint is `fpr`."""
        fpr = fpr.replace(" ", "").upper()
        for path in sorted(glob.glob(os.path.join(secrets_dir, "*"))):
            out = self.run(["--with-colons", "--show-keys", path]).stdout.decode("latin-1", "replace")
            for line in out.splitlines():
                if line.startswith("fpr:"):
                    if line.split(":")[9].upper() == fpr:
                        return path
        return None

    # -- operations -----------------------------------------------------------
    def verify_detached(self, sig_path, data_path):
        """Verify a detached signature. Returns (ok, summary)."""
        proc = self.run(["--status-fd", "1", "--verify", sig_path, data_path])
        status = proc.stdout.decode("latin-1", "replace")
        stderr = proc.stderr.decode("latin-1", "replace")
        if "GOODSIG" in status and "VALIDSIG" in status:
            who = re.search(r"GOODSIG \S+ (.*)", status)
            return True, ("good signature from " + who.group(1).strip()) if who else "good signature"
        if "BADSIG" in status:
            return False, "BAD signature"
        return False, stderr.strip().splitlines()[-1] if stderr.strip() else "no valid signature"

    def decrypt(self, path, passphrase=None):
        """Decrypt a message. Returns (ok, plaintext_str)."""
        args = ["--status-fd", "1", "--decrypt", path]
        if passphrase is not None:
            args = ["--pinentry-mode", "loopback", "--passphrase", passphrase] + args
        proc = self.run(args)
        out = proc.stdout.decode("latin-1", "replace")
        ok = b"DECRYPTION_OKAY" in proc.stdout or proc.returncode == 0
        return ok, out


# =============================================================================
# ready-made solvers
# =============================================================================

def solve_tampered(gpg: GPG, base: str = "."):
    """Verify every `attachments/partN.txt.sig` and concatenate the FLAG_PARTn of
    the ones that verify, ordered by n. A valid notice signature does NOT protect
    the attachments (integrity is per-artifact)."""
    parts = []
    for path in sorted(glob.glob(os.path.join(base, "attachments", "part*.txt"))):
        n = int(re.search(r"part(\d+)", path).group(1))
        sig = path + ".sig"
        if not os.path.exists(sig):
            continue
        ok, why = gpg.verify_detached(sig, path)
        print("  part%d (%s): %s" % (n, os.path.basename(path), "GOOD" if ok else "BAD - " + why))
        if ok:
            text = open(path, "r", errors="replace").read()
            m = re.search(r"FLAG_PART\d+\s*[=:]\s*(\S+)", text)
            if m:
                parts.append((n, m.group(1)))
    parts.sort()
    return "".join(v for _, v in parts), parts


def solve_web_of_trust(gpg: GPG, root_fpr: str, keys_glob: str = "keys/*",
                       secrets_glob: str = "secrets/*", message: str = "message.asc",
                       root_file: str = "root.asc"):
    """Import everything, walk the trust graph from the root, locate the secret
    key of the trusted end-of-chain key and decrypt the message."""
    gpg.import_files([root_file, keys_glob, secrets_glob])
    order = gpg.trusted_keys(root_fpr)
    print("  trusted chain: " + " -> ".join(f[-8:] for f in order))
    secrets_dir = os.path.dirname(secrets_glob) or "."
    for fpr in reversed(order):
        sec = gpg.secret_key_files_for(fpr, secrets_dir)
        if sec:
            print("  trying secret key %s" % os.path.basename(sec))
            ok, text = gpg.decrypt(message)
            if ok and find_flag(text):
                return find_flag(text), order
    ok, text = gpg.decrypt(message)
    return find_flag(text), order


# =============================================================================
# self-test on the shipped fixtures (skipped if gpg or fixtures are missing)
# =============================================================================

if __name__ == "__main__":
    print("pgplib self-test")
    if not shutil.which("gpg"):
        print("  gpg not found; skipping")
        raise SystemExit
    base = "../tampered_attachment"
    if os.path.isdir(os.path.join(base, "attachments")):
        g = GPG()
        g.import_files([os.path.join(base, "archivist.asc")])
        flag, parts = solve_tampered(g, base)
        print("  tampered_attachment ->", flag or "(none)", "parts:", parts)
    print("  done")
