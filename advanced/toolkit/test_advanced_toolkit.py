#!/usr/bin/env python3
"""
test_advanced_toolkit.py -- offline test suite for the advanced toolkit.

Reproduces the flags of the local captures that ship with the repo
(`http_s`, `handshake`, `s_sh`), exercises the crypto primitives against NIST /
FIPS / RFC vectors, and checks the OpenPGP + web helpers against the local
fixtures. Network tests are opt-in with `--net`.

    python3 test_advanced_toolkit.py
    python3 test_advanced_toolkit.py --net        # also hit the lab endpoint
"""
import os, sys, re, traceback

HERE = os.path.dirname(os.path.abspath(__file__))
ADV = os.path.dirname(HERE)          # sessions/advanced
sys.path.insert(0, HERE)

PASS, FAIL, SKIP = [], [], []


def test(fn):
    name = fn.__name__
    try:
        r = fn()
        if r is None:
            PASS.append(name); print("PASS  %s" % name)
        else:
            SKIP.append((name, r)); print("SKIP  %s  (%s)" % (name, r))
    except Exception as e:
        FAIL.append((name, e)); print("FAIL  %s  (%s: %s)" % (name, type(e).__name__, e))
        traceback.print_exc()


def test_advcrypto():
    import advcrypto as A
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    assert A.aes_encrypt_block(key, pt).hex() == "69c4e0d86a7b0430d8cdb78070b4c55a"
    assert A.aes_gcm_encrypt(bytes(16), bytes(12), bytes(16)).hex() == \
        "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf"
    assert A.sha256(b"abc").hex().startswith("ba7816bf")
    msg, tag, _ = A.sha256_length_extension(b"user", A.sha256(b"SECRETuser"), b"admin", 6)
    assert tag == A.sha256(b"SECRET" + msg)


def test_padding_oracle():
    import advcrypto as A
    key, bs = bytes(range(16)), 16
    secret = b"flag=oracle-ok"
    iv = b"\x00" * 16
    ct = A.aes_cbc_enc(key, iv, A._pkcs7(secret), pad=False)

    def oracle(trial):
        try:
            A.aes_cbc_dec(key, iv, trial, unpad=True); return True
        except ValueError:
            return False
    # our oracle uses PKCS#7; the attack assumes the block-cipher padding check
    got = A.cbc_padding_oracle(ct, iv, oracle, bs)
    assert secret in got, got


def test_netlib():
    import netlib as N
    cap = N.Capture(os.path.join(ADV, "http_s", "challenge.pcap"))
    streams = N.tcp_streams(cap)
    assert len(streams) == 2
    assert any(v[:2] == b"\x16\x03" for v in streams.values())


def test_tlslib_https():
    import tlslib as T, advcrypto as A
    res = T.analyze_file(os.path.join(ADV, "http_s", "challenge.pcap"), verbose=False)
    assert A.find_flag(res["plaintext"]) == "cns{w34k_r54_k3y_1s_n0t_s3cur3_8e4caa}"


def test_wpa():
    import wpa as W, advcrypto as A
    cap = W.load(os.path.join(ADV, "handshake", "handshake.pcap"))
    hs = W.extract_handshake(cap)
    assert hs["ssid"] == b"cns-lab"
    assert W.mic_ok(b"handshake2026", hs) and not W.mic_ok(b"nope", hs)
    tk = W.ptk_for(b"handshake2026", hs)["tk"]
    data = W.recover_http(cap, tk, pn_little=True)
    assert A.find_flag(data) == "cns{0ffl1n3_h4ndsh4k3_cr4ck3d}"


def test_sshlib():
    import sshlib as S
    r = S.solve(os.path.join(ADV, "s_sh", "ssh_capture.pcap"), verbose=False)
    assert r["flag"] == "cns{weak_ssh_ephemeral_exponent_509ef1}"


def test_heartbleed_framing():
    import heartbleed as H, tlslib as T
    assert T.heartbeat_msg(1, b"AB", 0) == b"\x01\x00\x02AB"
    try:
        from cryptography.hazmat.primitives.asymmetric import rsa
    except ImportError:
        return "cryptography not installed"
    k = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    nums = k.private_numbers()
    n, e, d = nums.public_numbers.n, nums.public_numbers.e, nums.d
    enc = H.pkcs1v15_encrypt(n, e, b"\x03\x03" + b"x" * 46)
    dec = pow(int.from_bytes(enc, "big"), d, n).to_bytes((n.bit_length() + 7) // 8, "big")
    assert dec[:2] == b"\x00\x02"


def test_pgplib():
    import pgplib as P
    if not __import__("shutil").which("gpg"):
        return "gpg not installed"
    base = os.path.join(ADV, "tampered_attachment")
    if not os.path.isdir(os.path.join(base, "attachments")):
        return "fixtures missing"
    g = P.GPG()
    g.import_files([os.path.join(base, "archivist.asc")])
    flag, parts = P.solve_tampered(g, base)
    assert flag == "cns{S1gned_4tt4chm3nts_4r3_s4f3}", (flag, parts)

    base = os.path.join(ADV, "web_of_trust")
    if not os.path.isdir(os.path.join(base, "keys")):
        return "wot fixtures missing"
    g2 = P.GPG()
    flag, order = P.solve_web_of_trust(
        g2, "777794A596D47B7CD021CEA3CD8F65DEE2610F1E",
        keys_glob=os.path.join(base, "keys", "*"),
        secrets_glob=os.path.join(base, "secrets", "*"),
        message=os.path.join(base, "message.asc"),
        root_file=os.path.join(base, "root.asc"))
    assert flag == "cns{w0t_1s_4_ch41n_n0t_4_w3b}", flag
    assert order[-1] == "37C1270A991F1678154A77AC221814FD5B868FC9"


def test_weblib():
    import weblib as W
    assert W.find_flag("x cns{abc} y") == "cns{abc}"
    # port-knock + http against a throwaway local server
    import http.server, threading

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            self.send_response(200); self.end_headers()
            self.wfile.write(b"cns{x}" if self.path == "/flag" else b"ok")
    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = "http://127.0.0.1:%d" % srv.server_address[1]
    st, body = W.port_knock_http(base, [1, 2, 3], delay=0)
    srv.shutdown()
    assert W.find_flag(body) == "cns{x}"


def test_solve_clis():
    import subprocess
    py = sys.executable
    for script in ("solve_tls.py", "solve_wpa.py", "solve_ssh.py"):
        p = subprocess.run([py, os.path.join(HERE, script), "--help"],
                           capture_output=True)
        assert p.returncode == 0, (script, p.stderr.decode())


def test_network():
    import heartbleed as H, tlslib as T
    c = H.TLSClient("cns-test.idlab.uantwerpen.be", 50021,
                    sni="legacy.cns.local", timeout=10)
    suite = c.handshake()
    assert suite and c.mode in ("GCM", "CBC")
    c.close()


if __name__ == "__main__":
    run_net = "--net" in sys.argv
    print("== advanced toolkit tests ==")
    for fn in (test_advcrypto, test_padding_oracle, test_netlib, test_tlslib_https,
               test_wpa, test_sshlib, test_heartbleed_framing, test_pgplib,
               test_weblib, test_solve_clis):
        test(fn)
    if run_net:
        test(test_network)
    print("\n%d passed, %d failed, %d skipped" % (len(PASS), len(FAIL), len(SKIP)))
    for name, reason in SKIP:
        print("  skip: %s (%s)" % (name, reason))
    for name, e in FAIL:
        print("  fail: %s (%s)" % (name, e))
    sys.exit(1 if FAIL else 0)
