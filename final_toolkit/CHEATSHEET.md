# Final-session attack recognition sheet

Start with the artifact and the exact mismatch. Do not throw every attack at
every challenge. Validate each candidate against a known pair, signature, MIC,
MAC, or protocol check.

## Encoding and classical cryptography

| Observation | First move | Toolkit |
|---|---|---|
| Hex, base64, base64url, decimal big integer | Decode explicitly; avoid ambiguous auto parsing | `common.parse_bytes`, `long_to_bytes` |
| Letters shifted, punctuation unchanged | Try all Caesar shifts | `classical.crack_caesar` |
| Keyboard or fixed alphabet permutation | Build the inverse mapping | `common`, exercise-specific substitution |
| Key word and letter shifts | Vigenere, then IC and column frequency | `classical.crack_vigenere` |
| Same alphabet through rotating permutations | Model stepping before encryption | `course.RotorMachine` |
| One unknown XOR byte | Rank all 256 candidates | `classical.crack_single_byte_xor` |
| Repeating XOR key | Hamming key sizes and transposed columns | `classical.crack_repeating_xor` |

## Stream and block ciphers

| Observation | Vulnerability | Toolkit |
|---|---|---|
| Known plaintext and ciphertext share nonce/seed | `keystream = plaintext XOR ciphertext` | `recover_keystream`, `apply_keystream` |
| Two ciphertexts share a stream | XOR removes the stream; try cribs | `classical.crib_drag` |
| Encrypted JSON/account fields must change | Stream/CTR/OFB/CFB malleability | `stream_malleate` |
| CBC plaintext block 0 must change | Edit IV; later blocks edit previous ciphertext | `cbc_malleate` |
| Repeated ciphertext blocks | ECB information leak | `detect_ecb` |
| Oracle encrypts input followed by a secret | ECB byte-at-a-time | `ecb_byte_at_a_time` |
| Valid-padding response differs from other errors | CBC padding oracle | `padding_oracle_decrypt`, `padding_oracle_encrypt` |
| Two 20-bit or otherwise small AES keys | Meet-in-the-middle, not 2^40 trials | `double_aes_meet_in_the_middle` |
| Eight-byte DES key with a known namespace | Bounded key-candidate dictionary | `brute_force_des_ecb` |
| AES byte-field or MixColumns exercise | GF(2^8), modulus `0x11b` | `gf.gf256_mul`, `gf.aes_mix_column` |

CBC, CTR, OFB, and CFB malleability does not defeat a correctly verified MAC or
AEAD tag. Check integrity before assuming a modified token will be accepted.

## Hashes, MACs, tokens, and passwords

| Observation | Vulnerability | Toolkit |
|---|---|---|
| `H(secret || message)`, digest and message known | Merkle-Damgard length extension | `hashmac.length_extension` |
| HMAC with the same construction | Not length extensible; look elsewhere | `hashmac.hmac_digest` |
| Only 32 or 64 digest bits retained | Birthday collision, about 2^(bits/2) work | `find_truncated_collision` |
| Custom hash uses only XOR, rotations, addition, rotations of state | Check whether every round is invertible | `course.invert_better_hash`, `invert_betterer_hash` |
| Fast unsalted password hash | Bounded dictionary attack | `crack_hash` |
| HTTP or RTSP Digest response | Recompute HA1, HA2, response offline | `media.digest_response`, `crack_digest_response` |
| JWT header selects `none` | Empty-signature parser test | `tokens.jwt_alg_none` |
| RSA public key also accepted as HMAC secret | RS256 to HS256 confusion | `jwt_public_key_hs256_confusion` |
| Signature valid but role changes between parsers | Duplicate JSON keys or serialization differential | `duplicate_key_json`, `json_key_orders` |
| Correct prefix increases response time | Median timing measurements per candidate | `oracle.recover_timing_prefix` |
| LCG outputs reveal the same middle byte | Enumerate unknown bits and verify a stream | `course.recover_lcg_seed_from_bytes` |

## RSA, ElGamal, DSA, and Diffie-Hellman

Use `finalkit.asymmetric` or the `cns-final rsa`, `elgamal`, and `dsa` adapters.

| Observation | Attack |
|---|---|
| Many moduli, any shared prime | Batch GCD |
| Same message, small e, enough different moduli | Hastad broadcast and integer root |
| Same n, same m, coprime e1/e2 | Common-modulus Bezout recovery |
| Very small private exponent d | Wiener continued fractions |
| p and q close | Fermat factoring |
| p-1 smooth | Pollard p-1 |
| Small general modulus | Pollard rho and trial division |
| Unpadded small m^e below n | Integer e-th root |
| Raw RSA decryption reveals parity | LSB interval narrowing |
| Raw RSA accepts multiplied ciphertext | Multiplicative CCA/malleability |
| ElGamal c1 reused with known plaintext | Recover mask and decrypt the other c2 |
| ElGamal c1' = c1*g and same plaintext known | Related nonce, scale the mask |
| DSA r reused | Recover k, then x |
| DSA k known or linearly related | Direct or linear nonce equations |
| DH/ElGamal group small or smooth | BSGS or Pohlig-Hellman |
| Public directory can be overwritten | Register your own key under the victim name |

## TLS, SSH, WPA, and network artifacts

| Observation | First move | Toolkit |
|---|---|---|
| TLS static RSA and close-prime certificate modulus | Factor n, decrypt premaster, derive key block | `tls.solve_rsa_capture` |
| TLS 1.0 CBC records | Implicit IV is previous ciphertext block | `tls.decrypt_stream` |
| TLS heartbeat extension, declared length unchecked | Over-read response memory, preserve raw evidence | `heartbleed.collect_leaks` |
| CBC padding error in legacy TLS | POODLE/padding-oracle family | `symmetric` padding-oracle functions |
| SSH modern group but exponent only 32 bits | Bounded BSGS, exchange hash, RFC keys | `ssh.solve_capture` |
| WPA M1/M2 and wordlist | PBKDF2, PTK, M2 MIC verification | `wpa.crack_passphrase` |
| WPA CCMP data after correct passphrase | Derive TK, test documented PN order | `wpa.recover_streams` |
| WPA key reinstallation symptom | Inspect nonce/PN reuse; this is KRACK, not dictionary cracking | capture triage |
| RTSP on a nonstandard port | Digest auth, then `$` framing and RTP | `media.py` |
| H.264 fragments | Handle single NAL, STAP-A, FU-A | `media.depacketize_h264` |
| TCP decryption looks partly right | Separate connections; check gaps and retransmissions | `capture.reassemble_tcp` |

## Trust and signatures

| Observation | Rule | Toolkit |
|---|---|---|
| One attachment among several changed | Verify every detached signature independently | `openpgp.solve_tampered_attachments` |
| Only one OpenPGP root may be trusted | BFS over good signer-to-certified-key edges | `trusted_from_root` |
| Names suggest a key is trusted | Ignore names; use fingerprints and signatures | `solve_web_of_trust` |
| Many exported secret keys | Select only the trusted message recipient | `GPG.show_keys` |
| X.509 static RSA key in TLS | Extract the public key, then assess weakness | `tls.solve_rsa_capture` |

GPG commands run in a temporary home. Your normal keyring and trustdb are not
used.

## Web and firewall topics

- SQL injection: first establish column count and database type, then read
  `sqlite_master` or the equivalent catalog. `SQLiteUnionOracle` keeps the SQL
  visible. Do not confuse a UNION-compatible endpoint with a blind endpoint.
- XSS: identify HTML, attribute, JavaScript, and URL output contexts separately.
  Use inert markers first in the lab, then the smallest context-appropriate test
  payload. Encoding is context-specific; one payload does not fit every sink.
- Port knocking: read sequence, ordering, `seq_timeout`, and `cmd_timeout`.
  Knock sequentially and request the protected resource immediately.
- Packet filtering: distinguish stateless rules from stateful
  `ESTABLISHED,RELATED`; source-port assumptions are not identity.
- IPsec: identify AH versus ESP, transport versus tunnel, SPI/SA direction, and
  anti-replay windows. A capture without keys is not automatically solvable.
- S/MIME versus OpenPGP: X.509 uses CA chains; OpenPGP uses certifications and
  web-of-trust policy. Do not apply one trust model to the other.

## When a solver fails

1. Verify parsing before attacking cryptography. Print lengths and offsets.
2. Verify a known pair, MIC, MAC, Finished message, or signature.
3. Separate connections and directions. Never concatenate unrelated streams.
4. Check nonce, sequence number, endianness, IV chaining, and padding variants.
5. Preserve the raw artifact and the exact failure. Do not replace it with a
   generic "not vulnerable" message.
6. Distinguish "not found within this bound" from "no solution exists".
