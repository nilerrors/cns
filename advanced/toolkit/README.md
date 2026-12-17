# CNS advanced hacking-session toolkit

Prepared code for the **final (advanced-topics) hacking session**. It is the
companion to `../../toolkit/` (the asymmetric toolkit): that one covers RSA /
ElGamal / DSA / DH, this one covers the advanced material seen across the course
- TLS and its old bugs, WPA2, SSH, OpenPGP, HTTP/SQL, port knocking, plus the
symmetric / hashing / MAC gaps (`advcrypto.py`).

Everything is **pure standard library**: no `pip install`, works offline. Only
`gpg` (OpenPGP challenges) and optionally `cryptography` (faster cert handling /
key generation in tests) are external, and both are present on the lab venv.

Tested against the already-solved exercises in `../`: it reproduces the flags of
`http_s`, `handshake`, `s_sh`, `tampered_attachment` and `web_of_trust` offline
(`python3 test_advanced_toolkit.py`).

## One command first

```bash
cd sessions/advanced/toolkit
python3 test_advanced_toolkit.py          # offline: vectors + local captures
python3 test_advanced_toolkit.py --net    # also do a live TLS handshake to the lab
```

## Layout

```
toolkit/
  README.md                  <- you are here
  advcrypto.py               AES (ECB/CBC/CTR/GCM), mode/keystream attacks,
                             SHA-256 + length extension, HMAC, JWT, scoring
  netlib.py                  pcap/pcapng reader, Ethernet/IP/TCP/UDP + 802.11
                             parsing, TCP reassembly (no scapy)
  tlslib.py                  TLS 1.0/1.1/1.2 records, PRF, key schedule, CBC/GCM
                             record decrypt, heartbeat, whole-capture analysis
  heartbleed.py              from-scratch TLS 1.2 Heartbleed client (RSA kex)
  wpa.py                     WPA2 four-way handshake crack + CCMP decrypt
  sshlib.py                  SSH transport parse, weak-DH BSGS, channel decrypt
  pgplib.py                  OpenPGP via gpg: trust graph, detached verify, decrypt
  weblib.py                  HTTP, SQL-injection search, port knocking, token MACs

  solve_tls.py               CLI: solve a captured RSA-key-exchange TLS session
  solve_heartbleed.py        CLI: Heartbleed sweep / hunt / fuzz
  solve_wpa.py               CLI: crack + decrypt a WPA2 capture
  solve_ssh.py               CLI: weak-DH SSH capture solver
  solve_pgp.py               CLI: tampered-attachment + web-of-trust
  solve_web.py               CLI: SQL injection + port knocking
  solve_tokens.py            CLI: JWT alg=none / HS256, HMAC duplicate-key

  test_advanced_toolkit.py   offline test suite
  encrypt_config.py          interactively write an AES-encrypted config
                             (model / base URL / API key) for solve_all.py
  solve_all.py               DESCRIPTION [EXTRA ...] -> prints a model reply
                             (reads the encrypted config and prompts for the pw)
```

## Which tool for which exercise

| Session exercise | Topic | Tool |
| --- | --- | --- |
| `http_s` (HTTP"S") | old TLS, weak RSA key | `solve_tls.py challenge.pcap` |
| `my_heart_only_bleeds_for_you` | TLS Heartbleed | `solve_heartbleed.py HOST PORT --sni legacy.cns.local` |
| `handshake` | WPA2-PSK handshake | `solve_wpa.py handshake.pcap wordlist.txt` |
| `s_sh` ("S"SH) | SSH weak ephemeral DH | `solve_ssh.py ssh_capture.pcap` |
| `tampered_attachment` | detached signatures | `solve_pgp.py tampered --base ../tampered_attachment` |
| `web_of_trust` | OpenPGP trust graph | `solve_pgp.py wot --root 7777...0F1E --base ../web_of_trust` |
| `catalogue` | SQL injection | `solve_web.py sqli --url http://HOST:50010/search --q Widget` |
| `doorman` | port knocking | `solve_web.py knock --base http://HOST --ports 9001,9002,9003` |
| `token_of_trust` | JWT alg=none | `solve_tokens.py jwt-none --login ... --admin ... --set role=admin` |
| `signed_sealed_misinterpreted` | HMAC duplicate key | `solve_tokens.py hmac-dup --challenge ... --vault ...` |

Earlier-session topics (block/stream ciphers, hashes, MACs) are covered by
importing `advcrypto`: `aes_ecb_dec`, `ctr_keystream_reuse`,
`cbc_padding_oracle`, `xor_repeating_key_break`, `sha256_length_extension`,
`jwt_forge_none`, ...

## Exact commands (copy-paste)

```bash
py=../../venv/bin/python          # or just `python3`

# --- pcap challenges ---------------------------------------------------------
$py solve_tls.py ../http_s/challenge.pcap
$py solve_wpa.py ../handshake/handshake.pcap ../handshake/wordlist.txt
$py solve_ssh.py ../s_sh/ssh_capture.pcap

# --- Heartbleed (network; lab VPN required) ----------------------------------
$py solve_heartbleed.py cns-test.idlab.uantwerpen.be 50021 \
        --sni legacy.cns.local --mode handshake     # just prove the handshake
$py solve_heartbleed.py cns-test.idlab.uantwerpen.be 50021 \
        --sni legacy.cns.local --mode sweep         # over-read sweep (GCM + CBC)
$py solve_heartbleed.py cns-test.idlab.uantwerpen.be 50021 --mode hunt

# --- OpenPGP -----------------------------------------------------------------
$py solve_pgp.py tampered --base ../tampered_attachment
$py solve_pgp.py wot --base ../web_of_trust \
        --root 777794A596D47B7CD021CEA3CD8F65DEE2610F1E

# --- web ---------------------------------------------------------------------
$py solve_web.py sqli  --url http://cns-test.idlab.uantwerpen.be:50010/search --q Widget
$py solve_web.py knock --base http://cns-test.idlab.uantwerpen.be --ports 9001,9002,9003
$py solve_tokens.py jwt-none --login http://cns-test.idlab.uantwerpen.be:50009/login \
        --admin http://cns-test.idlab.uantwerpen.be:50009/admin --set role=admin
```

Every module also runs its own self-test: `$py tlslib.py`, `$py wpa.py`,
`$py sshlib.py`, `$py advcrypto.py`, `$py weblib.py`, `$py heartbleed.py`,
`$py pgplib.py`.

## Model helper config (solve_all.py)

`encrypt_config.py` asks for the model, API base URL and OpenRouter API key,
then a password, and writes `~/.cns_solve_all.enc` (AES-256-GCM, key from
PBKDF2-HMAC-SHA256; 0600). `solve_all.py` reads it back and asks for the same
password:

```bash
$py encrypt_config.py                       # prompts for the fields + password
$py solve_all.py ../catalogue/description.md # prompts for the password
$py solve_all.py ../http_s/description.md ../http_s/challenge.pcap
```

Same password both ways; a wrong password fails the GCM tag check. Override the
path with `SOLVE_ALL_CONFIG` (or `--config`), and set the password up front with
`SOLVE_ALL_PASSWORD` for non-interactive use.

## Library quick reference

**advcrypto** `aes_encrypt_block` `aes_decrypt_block` `aes_ecb_enc/dec`
`aes_cbc_enc/dec` `aes_ctr_enc` `aes_gcm_encrypt/decrypt` `ecb_repeated_block`
`detect_ecb` `ecb_byte_at_a_time` `cbc_bitflip` `cbc_padding_oracle`
`ctr_keystream_reuse` `xor_repeating_key_break` `sha256` `sha256_state`
`sha256_length_extension` `hmac_sha256` `jwt_decode` `jwt_forge_none`
`jwt_hs256` `jwt_alg_confusion` `find_flag` `xor` `hx` `english_score`
`seal_with_password` `open_with_password`

**netlib** `Capture` `tcp_streams` `udp_datagrams` `packets` `parse_ethernet`
`parse_ipv4` `dot11_frames` `dot11_fc` `dot11_header_len`

**tlslib** `tls_records` `handshake_messages` `prf` `master_secret` `key_block`
`cert_public_numbers` `tls_cbc_decrypt_record` `tls_gcm_decrypt_record`
`heartbeat_msg` `build_client_hello` `fermat_factor` `analyze_file`

**wpa** `extract_handshake` `pmk` `ptk_for` `mic_ok` `crack` `decrypt_ccmp`
`recover_http` `solve`

**sshlib** `reassemble_ssh` `parse_session` `bsgs` `derive_keys` `decrypt_ctr`
`solve`

**pgplib** `GPG.import_files` `list_keys` `list_sigs` `check_sigs`
`trusted_keys` `verify_detached` `decrypt` `solve_tampered` `solve_web_of_trust`

**weblib** `get` `post` `get_json` `sqli_search` `sqli_extract`
`port_knock_http` `port_knock_tcp` `jwt_none` `jwt_hs256` `length_extension`

## Notes on the untrustworthy-looking bits

* **Heartbleed client (`heartbleed.py`).** The over-read works: it completes a
  real TLS 1.2 handshake (RSA key exchange, AES-GCM *and* AES-CBC) and the
  server echoes back memory past the heartbeat payload. Two implementation
  details that bite on real servers: TLS CBC padding is `P` bytes of value
  `P-1` (not PKCS#7), and some builds use encrypt-then-MAC and/or extended
  master secret. The over-read window here is capped (claimed length above
  `0x54` resets the connection) and the reachable memory does not contain
  `cns{...}` on the current build - the challenge is the one marked *not solved*.
  The tool drives the technique end to end and the `--mode hunt` keeps trying
  the largest lenient length; see the module docstring.

* **WPA packet-number endianness.** `solve_wpa.py` auto-detects `pn_little`
  (this capture is little-endian; stock Wireshark would not decrypt it).

* **TLS CBC suites.** The GCM path is preferred; CBC support exists so the
  heartbeat sweep can also be run over `AES128-SHA`/`AES128-SHA256`.

## Caveats

* The server challenges (Heartbleed, SQLi, knock, tokens) need the lab network /
  VPN. The pcap and OpenPGP challenges are fully offline.
* Run from this directory (or keep the modules together); the solvers
  `sys.path.insert` their own directory.
