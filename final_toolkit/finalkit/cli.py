"""The `cns-final` command-line interface."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import asymmetric
from .common import find_flags, parse_bytes


def _flags(data: bytes) -> int:
    found = find_flags(data)
    for flag in found:
        print(flag)
    return 0 if found else 2


def _write_optional(path: str | None, data: bytes) -> None:
    if path:
        Path(path).write_bytes(data)


def _passthrough(arguments: list[str], target) -> int:
    sys.argv = [sys.argv[0], *arguments]
    target()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cns-final",
        description="Offline-first solvers for the authorized CNS final lab.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    caesar = sub.add_parser("caesar", help="rank Caesar shifts")
    caesar.add_argument("text")

    xor = sub.add_parser("xor", help="rank single-byte XOR keys")
    xor.add_argument("data", help="hexadecimal ciphertext")
    xor.add_argument("--limit", type=int, default=5)

    vigenere = sub.add_parser("vigenere", help="rank Vigenere keys")
    vigenere.add_argument("text")
    vigenere.add_argument("--max-key", type=int, default=20)

    for name, help_text in (("jwt-decode", "decode a JWT without validating it"),):
        command = sub.add_parser(name, help=help_text)
        command.add_argument("token")

    none = sub.add_parser("jwt-none", help="build an alg=none lab token")
    none.add_argument("payload", help="JSON object")

    hs = sub.add_parser("jwt-hs256", help="sign an HS256 lab token")
    hs.add_argument("payload", help="JSON object")
    hs.add_argument("key", help="key text or hex:...")

    extend = sub.add_parser("length-extend", help="extend a secret-prefix Merkle-Damgard MAC")
    extend.add_argument("digest")
    extend.add_argument("message", help="message text or hex:...")
    extend.add_argument("suffix", help="suffix text or hex:...")
    extend.add_argument("secret_length", type=int)
    extend.add_argument("--algorithm", default="sha1")

    crack = sub.add_parser("hash-crack", help="try a bounded wordlist against a raw hash")
    crack.add_argument("digest")
    crack.add_argument("wordlist")
    crack.add_argument("--algorithm", default="md5")
    crack.add_argument("--salt", default="")
    crack.add_argument("--salt-position", choices=("prefix", "suffix", "none"), default="prefix")
    crack.add_argument("--limit", type=int, default=1000000)

    wpa = sub.add_parser("wpa", help="crack WPA2 and decrypt a lab pcap")
    wpa.add_argument("pcap")
    wpa.add_argument("wordlist")
    wpa.add_argument("--max-candidates", type=int)
    wpa.add_argument("--output")

    tls = sub.add_parser("tls", help="decrypt weak RSA-key-exchange TLS from a pcap")
    tls.add_argument("pcap")
    tls.add_argument("--private-exponent", type=lambda value: int(value, 0))
    tls.add_argument("--factor-steps", type=int, default=1 << 26)
    tls.add_argument("--allow-bad-mac", action="store_true")
    tls.add_argument("--output")

    ssh = sub.add_parser("ssh", help="decrypt SSH with a bounded weak DH exponent")
    ssh.add_argument("pcap")
    ssh.add_argument("--exponent-bits", type=int, default=32)
    ssh.add_argument("--output")

    heart = sub.add_parser("heartbleed", help="run a bounded heartbeat-overread lab collection")
    heart.add_argument("host")
    heart.add_argument("port", type=int)
    heart.add_argument("--sni", default="legacy.cns.local")
    heart.add_argument("--min-claim", type=lambda value: int(value, 0), default=1)
    heart.add_argument("--max-claim", type=lambda value: int(value, 0), default=0x54)
    heart.add_argument("--step", type=lambda value: int(value, 0), default=1)
    heart.add_argument("--rounds", type=int, default=1)
    heart.add_argument("--payload", default="", help="hexadecimal actual payload")
    heart.add_argument("--padding", type=int, default=0)
    heart.add_argument("--timeout", type=float, default=5.0)
    heart.add_argument("--delay", type=float, default=0.05)
    heart.add_argument("--output-dir")

    tampered = sub.add_parser("tampered", help="verify signed attachments in isolation")
    tampered.add_argument("directory")

    wot = sub.add_parser("wot", help="walk an OpenPGP trust chain and decrypt")
    wot.add_argument("directory")
    wot.add_argument("root_fingerprint")
    wot.add_argument("--output")

    catalogue = sub.add_parser("catalogue", help="solve the Catalogue SQLite UNION lab")
    catalogue.add_argument("url")
    catalogue.add_argument("--schema", action="store_true")

    knock = sub.add_parser("knock", help="perform an explicit HTTP port-knock sequence")
    knock.add_argument("url")
    knock.add_argument("ports", help="comma-separated ports")
    knock.add_argument("--flag-path", default="/flag")

    streams = sub.add_parser("streams", help="list directional TCP streams in a capture")
    streams.add_argument("pcap")

    for name, help_text in (
        ("rsa", "pass arguments to the existing RSA solver"),
        ("elgamal", "pass arguments to the existing ElGamal solver"),
        ("dsa", "pass arguments to the existing DSA solver"),
    ):
        command = sub.add_parser(name, help=help_text, add_help=False)
        command.add_argument("arguments", nargs=argparse.REMAINDER)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "caesar":
            from .classical import crack_caesar

            for candidate in crack_caesar(args.text, limit=5):
                print(f"{candidate.score:8.3f} shift={candidate.key:2} {candidate.plaintext.decode('latin-1')}")
            return 0
        if args.command == "xor":
            from .classical import crack_single_byte_xor

            for candidate in crack_single_byte_xor(bytes.fromhex(args.data), args.limit):
                print(f"{candidate.score:8.3f} key=0x{candidate.key:02x} {candidate.plaintext!r}")
            return 0
        if args.command == "vigenere":
            from .classical import crack_vigenere

            for candidate in crack_vigenere(args.text, maximum=args.max_key):
                print(f"{candidate.score:8.3f} key={candidate.key.decode()} {candidate.plaintext.decode('latin-1')}")
            return 0
        if args.command == "jwt-decode":
            from .tokens import jwt_decode

            decoded = jwt_decode(args.token)
            print(json.dumps({"header": decoded.header, "payload": decoded.payload}, indent=2))
            print("signature:", decoded.signature.hex())
            return 0
        if args.command == "jwt-none":
            from .tokens import jwt_alg_none

            print(jwt_alg_none(json.loads(args.payload)))
            return 0
        if args.command == "jwt-hs256":
            from .tokens import jwt_hs256

            print(jwt_hs256(json.loads(args.payload), parse_bytes(args.key)))
            return 0
        if args.command == "length-extend":
            from .hashmac import length_extension

            digest, message = length_extension(
                args.digest,
                parse_bytes(args.message),
                parse_bytes(args.suffix),
                args.secret_length,
                args.algorithm,
            )
            print("digest:", digest)
            print("message_hex:", message.hex())
            return 0
        if args.command == "hash-crack":
            from .hashmac import crack_hash

            with open(args.wordlist, "rb") as source:
                from itertools import islice

                hits = crack_hash(
                    args.digest,
                    islice(source, args.limit),
                    args.algorithm,
                    args.salt.encode(),
                    args.salt_position,
                )
            for hit in hits:
                print(hit.candidate.decode("utf-8", "backslashreplace"))
            return 0 if hits else 2
        if args.command == "wpa":
            from .wpa import candidates_from_file, solve_capture

            result = solve_capture(args.pcap, candidates_from_file(args.wordlist), args.max_candidates)
            print("SSID:", result.handshake.ssid.decode("latin-1"), file=sys.stderr)
            print("passphrase:", result.keys.passphrase.decode("utf-8", "backslashreplace"), file=sys.stderr)
            _write_optional(args.output, result.plaintext)
            return _flags(result.plaintext)
        if args.command == "tls":
            from .tls import solve_rsa_capture

            result = solve_rsa_capture(
                args.pcap, args.private_exponent, args.factor_steps, not args.allow_bad_mac
            )
            _write_optional(args.output, result.server.application_data)
            return _flags(result.client.application_data + result.server.application_data)
        if args.command == "ssh":
            from .ssh import solve_capture

            result = solve_capture(args.pcap, args.exponent_bits)
            print(f"server exponent: {result.server_exponent:#x}", file=sys.stderr)
            _write_optional(args.output, result.output)
            return _flags(result.output)
        if args.command == "heartbleed":
            from .heartbleed import collect_leaks, printable_strings

            if args.step <= 0 or not 0 <= args.min_claim <= args.max_claim <= 0xFFFF:
                raise ValueError("invalid heartbeat claimed-length range")
            lengths = list(range(args.max_claim, args.min_claim - 1, -args.step))
            report = collect_leaks(
                args.host,
                args.port,
                lengths,
                args.sni,
                bytes.fromhex(args.payload),
                args.padding,
                args.rounds,
                args.timeout,
                args.delay,
                args.output_dir,
            )
            print(f"successful heartbeat responses: {len(report.successful)}/{len(report.attempts)}", file=sys.stderr)
            for attempt in report.attempts:
                if attempt.error:
                    print(f"claimed={attempt.claimed:#x}: {attempt.error}", file=sys.stderr)
            if report.flags:
                for flag in report.flags:
                    print(flag)
                return 0
            if report.best:
                print("best printable leak strings:", file=sys.stderr)
                for value in printable_strings(report.best.new_material):
                    print(value, file=sys.stderr)
            print("no flag found; raw responses and errors were preserved when --output-dir was used", file=sys.stderr)
            return 2
        if args.command == "tampered":
            from .openpgp import solve_tampered_attachments

            result = solve_tampered_attachments(args.directory)
            print("parts:", result.parts, file=sys.stderr)
            print(result.flag)
            return 0 if result.flag else 2
        if args.command == "wot":
            from .openpgp import solve_web_of_trust

            result = solve_web_of_trust(args.directory, args.root_fingerprint)
            print("trusted chain:", " -> ".join(result.chain), file=sys.stderr)
            print("vault:", result.vault, file=sys.stderr)
            _write_optional(args.output, result.plaintext)
            return _flags(result.plaintext)
        if args.command == "catalogue":
            from .web import CatalogueSolver

            solver = CatalogueSolver(args.url)
            print(solver.schema() if args.schema else "\n".join(solver.read_flag()))
            return 0
        if args.command == "knock":
            from .web import port_knock

            ports = tuple(int(port, 0) for port in args.ports.split(","))
            result = port_knock(args.url, ports, args.flag_path)
            print(f"HTTP {result.status} in {result.elapsed:.3f}s", file=sys.stderr)
            sys.stdout.buffer.write(result.body)
            return 0 if result.status == 200 else 2
        if args.command == "streams":
            from .capture import Capture

            capture = Capture.load(args.pcap)
            for key, data in capture.tcp_streams().items():
                print(f"{key[0]}:{key[1]} -> {key[2]}:{key[3]}  {len(data)} bytes")
            return 0
        if args.command == "rsa":
            return _passthrough(args.arguments, asymmetric.rsa_main)
        if args.command == "elgamal":
            return _passthrough(args.arguments, asymmetric.elgamal_main)
        if args.command == "dsa":
            return _passthrough(args.arguments, asymmetric.dsa_main)
        raise ValueError(f"unhandled command {args.command}")
    except (ValueError, RuntimeError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
