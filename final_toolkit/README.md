# CNS final hacking-session toolkit

Standalone, offline-first solvers for the final advanced CNS session. This is an
independent implementation in `sessions/final_toolkit/`. It does not import,
edit, or install over `sessions/advanced/toolkit/`, so it can coexist with
DeepSeek's work.

Use network drivers only for the supplied course targets or another explicitly
authorized lab. Offline captures and unit tests never contact those targets.

## Quick start

From this directory:

```bash
../venv/bin/python -m pytest -q
../venv/bin/python -m finalkit --help
```

The source-tree launcher also works:

```bash
./cns-final --help
```

Optional editable installation adds only the `cns-final` command:

```bash
../venv/bin/python -m pip install -e '.[test,pcap,length-extension]'
cns-final --help
```

Core packet and TLS code uses `cryptography`. Scapy is needed only for pcapng,
`hashpumpy` only for generic length extension, and `pycryptodome` for AES/DES
helpers. All are already present in the supplied session venv.

## What is verified offline

The test suite currently has 33 tests, including known-good solutions for all
supplied advanced offline artifacts:

| Exercise | Command from `final_toolkit/` | Checks |
|---|---|---|
| Handshake | `../venv/bin/python -m finalkit wpa ../advanced/handshake/handshake.pcap ../advanced/handshake/wordlist.txt` | M2 MIC, passphrase, CCMP, HTTP, flag |
| HTTP"S" | `../venv/bin/python -m finalkit tls ../advanced/http_s/challenge.pcap` | weak RSA, premaster, TLS keys, both record-MAC directions, flag |
| "S"SH | `../venv/bin/python -m finalkit ssh ../advanced/s_sh/ssh_capture.pcap` | bounded BSGS, exchange hash, AES-CTR, every packet MAC, flag |
| Tampered Attachment | `../venv/bin/python -m finalkit tampered ../advanced/tampered_attachment` | isolated GPG home, notice and each signature, excludes bad part |
| Web of Trust | `../venv/bin/python -m finalkit wot ../advanced/web_of_trust 777794A596D47B7CD021CEA3CD8F65DEE2610F1E` | good-signature graph, root chain, correct vault, plaintext |

Add `--output recovered.bin` to the WPA, TLS, SSH, or Web-of-Trust command to
preserve the plaintext. Inspect any capture's directional streams with:

```bash
../venv/bin/python -m finalkit streams ../advanced/http_s/challenge.pcap
```

The earlier DES key-standardization challenge and both reversible custom-hash
challenges are also regression-tested. The reusable asymmetric backend is the
existing `sessions/toolkit/cnscrypto.py`, not a second implementation.

## Network challenge drivers

These commands are not run by the tests.

### Catalogue

Review the schema first, then retrieve the flag:

```bash
../venv/bin/python -m finalkit catalogue http://cns-test.idlab.uantwerpen.be:50010 --schema
../venv/bin/python -m finalkit catalogue http://cns-test.idlab.uantwerpen.be:50010
```

The two SQL statements are visible in `finalkit/web.py`. There is no crawler or
target discovery.

### Doorman

Use the base URL and service port supplied for the running instance. Knock in
order and request `/flag` immediately:

```bash
../venv/bin/python -m finalkit knock http://cns-test.idlab.uantwerpen.be:50032 9001,9002,9003
```

`parse_knockd_config()` extracts a sequence and timeouts from another knockd
configuration without executing its commands.

### My heart only bleeds for you

Start with the bounded course-specific sweep. Save every response and error:

```bash
../venv/bin/python -m finalkit heartbleed cns-test.idlab.uantwerpen.be 50021 \
  --sni legacy.cns.local --rounds 4 --output-dir leaks/default
```

The client performs a real TLS 1.2 RSA/AES-128-GCM handshake, verifies both
Finished messages, sends encrypted heartbeats, authenticates responses, and
separates actual payload bytes from over-read material. It is sequential and
limited to at most 10,000 requests. There is no thread pool or scanner.

The previous notes in the challenge directory report a response ceiling near
`0x54`, which is the default maximum here. If the service build differs, use a
small, explicit probing grid instead of an unbounded `0x4000` loop:

```bash
../venv/bin/python -m finalkit heartbleed cns-test.idlab.uantwerpen.be 50021 \
  --min-claim 0x40 --max-claim 0x400 --step 0x40 --rounds 1 \
  --output-dir leaks/wider
```

Actual payload and padding are independent options. This matters because they
change which bytes are echoed and which bytes come from adjacent memory:

```bash
../venv/bin/python -m finalkit heartbleed cns-test.idlab.uantwerpen.be 50021 \
  --max-claim 0x54 --payload 41 --padding 16 --output-dir leaks/one-byte
```

**Status:** this solver has not been live-verified against the course service,
and no flag is claimed. Unlike the older probes, it preserves precise handshake,
alert, authentication, and short-response errors so a failed run remains useful.
It does not concatenate unrelated leaks into a fictitious flag.

## Existing RSA, ElGamal, and DSA solvers

Arguments after the subcommand go to the existing solver unchanged:

```bash
../venv/bin/python -m finalkit rsa ../asymmetric_encryption/rsa/sifting_sand/challenge.json
../venv/bin/python -m finalkit rsa ../asymmetric_encryption/rsa/free_keys/challenge.json
../venv/bin/python -m finalkit rsa ../asymmetric_encryption/rsa/sports_car_desire/challenge.json
../venv/bin/python -m finalkit elgamal ../asymmetric_encryption/elgamal/asymmetric_nonsense/challenge.json
../venv/bin/python -m finalkit dsa ../asymmetric_encryption/digital_signatures/dsa1_challenge.json
```

The adapter also exposes `cnscrypto` through `finalkit.asymmetric`, including
factoring, batch GCD, Wiener, Hastad, common-modulus, RSA oracle, ElGamal nonce,
DSA nonce, Diffie-Hellman, BSGS, and Pohlig-Hellman helpers.

## General-purpose library map

| Module | Main tools |
|---|---|
| `common.py` | strict hex/base64/integer parsing, XOR, blocks, flags, entropy |
| `classical.py` | Caesar, Atbash, Vigenere, single/repeating XOR, IC, crib dragging |
| `course.py` | both reversible custom hashes, rotor machine, weak LCG recovery |
| `gf.py` | GF(2) polynomial arithmetic, inverse/exponentiation, AES GF(256), MixColumns |
| `symmetric.py` | PKCS#7, ECB detection and suffix recovery, stream/CBC malleability, AES/DES dictionary search, double-AES MITM, CBC padding-oracle decrypt and forge |
| `hashmac.py` | digest identification, salted dictionary search, HMAC, length extension, birthday collisions |
| `tokens.py` | strict base64url, JWT decode/none/HS256/confusion, duplicate-key JSON |
| `oracle.py` | bounded TCP lines, median timing-prefix recovery, boolean-byte oracle |
| `capture.py` | pcap/pcapng, Ethernet/VLAN/raw IP, TCP overlap/gap-safe reassembly |
| `wpa.py` | WPA2 PBKDF2/PTK/M2 MIC, CCMP decrypt, per-connection recovery |
| `tls.py` | TLS PRFs, key block, CBC/GCM record authentication, weak static RSA captures |
| `ssh.py` | SSH wire parsing, bounded BSGS, RFC key derivation, AES-CTR and HMAC verification |
| `heartbleed.py` | TLS heartbeat framing, GCM records, verified handshake, bounded leak collection |
| `openpgp.py` | isolated GPG, detached verification, trust-graph walk, vault selection |
| `media.py` | HTTP/RTSP Digest, interleaved RTSP, RTP, H.264 STAP-A/FU-A, Annex-B |
| `web.py` | SQLite UNION builder, Catalogue driver, knockd parser and port knocking |
| `asymmetric.py` | adapter for the existing RSA/ElGamal/DSA/factoring/DLP toolkit |

## Copy-paste recipes

### Reused stream cipher or CTR nonce

```python
from finalkit.symmetric import recover_keystream, apply_keystream

keystream = recover_keystream(known_ciphertext, known_plaintext)
candidate = apply_keystream(target_ciphertext, keystream)
print(candidate)
```

For two unknown plaintexts, use `classical.crib_drag(ciphertext1, ciphertext2,
b" known phrase ")`. A crib hit is evidence to inspect, not proof.

### CBC padding oracle

The callback receives exactly `crafted_previous || target_block` and returns
True only for valid PKCS#7 padding:

```python
from finalkit.symmetric import padding_oracle_decrypt, padding_oracle_encrypt

plaintext = padding_oracle_decrypt(oracle, ciphertext, iv, unpad=True)
forged_iv, forged_ciphertext = padding_oracle_encrypt(oracle, b"role=admin")
```

The implementation checks the usual last-byte false positive. CBC bit flipping
is separately available as `cbc_malleate()` when the plaintext is already known.

### ECB suffix oracle

For `AES-ECB(attacker_input || secret || PKCS#7)`:

```python
from finalkit.symmetric import discover_ecb_suffix_length, ecb_byte_at_a_time

length = discover_ecb_suffix_length(oracle)
secret = ecb_byte_at_a_time(oracle, length)
```

### Double encryption

Generate the bounded key sets, then use meet-in-the-middle instead of the full
product:

```python
from finalkit.symmetric import double_aes_meet_in_the_middle

keys = lambda: (value.to_bytes(3, "big") + b"\x00" * 13 for value in range(1 << 20))
hits = double_aes_meet_in_the_middle(
    keys(), keys(), known_plaintext, known_ciphertext, max_table_entries=1 << 20
)
```

The default table limit is one million entries. The supplied 20-bit exercise
needs the explicit `1 << 20` cap shown above, so memory limits still matter.

### Secret-prefix MAC length extension

```python
from finalkit.hashmac import length_extension

new_digest, forged_message = length_extension(
    old_digest_hex, old_message, b"&role=admin", secret_length, "sha256"
)
```

This applies to `H(secret || message)`, not HMAC, SHA-3, or BLAKE2. Use
`brute_secret_length_extension()` with a bounded length iterable when needed.

### Duplicate JSON keys

```python
from finalkit.tokens import duplicate_key_json, json_key_orders

body = duplicate_key_json([("action", "view"), ("role", "admin"), ("role", "user")])
first_parser, last_parser = json_key_orders(body)
```

Reuse an existing valid signature only when the lab authenticates one parser's
view and authorizes another parser's view.

### Timing oracle

```python
from finalkit.oracle import recover_timing_prefix, timed_call

prefix = recover_timing_prefix(
    lambda candidate: timed_call(lambda: submit(candidate)),
    length=20,
    samples=3,
    template=lambda prefix: prefix.ljust(32, b"0"),
)
```

Median samples are used instead of the noisier maximum. Keep the candidate
alphabet and length bounded.

## Scope and limitations

- No live flag is embedded in the toolkit. Tests reproduce offline artifacts.
- WPA passphrases are verified by the M2 MIC. Decrypted CCMP payload MICs are not
  currently checked; HTTP structure and flags are used to choose the PN order.
- TLS capture recovery supports static RSA with AES-CBC or AES-GCM. It does not
  decrypt ECDHE, TLS 1.3, or a strong RSA key without the private exponent.
- SSH recovery currently supports group14-sha256, aes128-ctr, and hmac-sha2-256.
  Other negotiated algorithms fail explicitly.
- Classical plaintext scores are ranking heuristics, not correctness proofs.
- X.509 certificate extraction is covered through TLS. This is not a replacement
  for a full hostname, revocation, and path-validation library.
- IPsec, KRACK, S/MIME, and XSS are recognition topics in `CHEATSHEET.md`, but
  there are no supplied advanced artifacts for them and no pretend solver here.
