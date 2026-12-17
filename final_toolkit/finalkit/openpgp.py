"""Isolated GnuPG verification, detached artifacts, and Web-of-Trust walkers."""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .common import find_flags


@dataclass(frozen=True)
class SignatureResult:
    """GnuPG's parsed signature status, not just its process exit code."""

    valid: bool
    statuses: tuple[str, ...]
    fingerprint: str | None
    output: str


@dataclass(frozen=True)
class TrustGraph:
    """Good certification edges and key-ID to primary-fingerprint mappings."""

    edges: dict[str, set[str]]
    key_owners: dict[str, str]
    fingerprints: set[str]


@dataclass(frozen=True)
class AttachmentSolution:
    """Verification results and the concatenation of only valid parts."""

    notice_valid: bool
    parts: dict[int, bool]
    flag: str


@dataclass(frozen=True)
class TrustSolution:
    """The trusted recipient, certification chain, and decrypted plaintext."""

    plaintext: bytes
    trusted: frozenset[str]
    target: str
    chain: tuple[str, ...]
    vault: Path

    @property
    def flags(self) -> list[str]:
        return find_flags(self.plaintext)


class GPG:
    """A GnuPG subprocess wrapper that always uses an isolated home directory."""

    def __init__(self, home: str | Path | None = None):
        self._temporary = None if home else tempfile.TemporaryDirectory(prefix="cns-final-gpg-")
        if self._temporary is None:
            self.home = Path(home)  # type: ignore[arg-type]
        else:
            self.home = Path(self._temporary.name)
        self.home.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.home, 0o700)

    def close(self) -> None:
        if self._temporary is not None:
            self._temporary.cleanup()

    def __enter__(self) -> "GPG":
        return self

    def __exit__(self, *_args) -> None:
        self.close()

    def run(
        self,
        *arguments: str,
        input_data: bytes | None = None,
        allowed: tuple[int, ...] = (0,),
    ) -> subprocess.CompletedProcess[bytes]:
        """Run GPG without a terminal, agent interaction, or inherited keyring."""
        command = [
            "gpg",
            "--batch",
            "--yes",
            "--no-tty",
            "--homedir",
            str(self.home),
            *arguments,
        ]
        result = subprocess.run(command, input=input_data, capture_output=True, check=False)
        if result.returncode not in allowed:
            output = (result.stdout + result.stderr).decode("utf-8", "replace")
            raise RuntimeError(f"GPG failed ({result.returncode}): {output.strip()}")
        return result

    def import_keys(self, *paths: str | Path) -> None:
        """Import public or secret keys into this isolated keyring."""
        if not paths:
            raise ValueError("no key files supplied")
        self.run("--import", *(str(path) for path in paths))

    def verify(self, signature: str | Path, data: str | Path) -> SignatureResult:
        """Verify a detached signature and reject bad, expired, or revoked keys."""
        result = self.run(
            "--status-fd",
            "1",
            "--verify",
            str(signature),
            str(data),
            allowed=(0, 1, 2),
        )
        output = (result.stdout + result.stderr).decode("utf-8", "replace")
        statuses = tuple(
            line.split()[1]
            for line in output.splitlines()
            if line.startswith("[GNUPG:] ") and len(line.split()) > 1
        )
        fingerprint = None
        for line in output.splitlines():
            fields = line.split()
            if line.startswith("[GNUPG:] VALIDSIG ") and len(fields) >= 3:
                fingerprint = fields[2].upper()
        required = {"GOODSIG", "VALIDSIG"}
        forbidden = {"BADSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG", "KEYREVOKED", "NO_PUBKEY"}
        valid = required.issubset(statuses) and not forbidden.intersection(statuses)
        return SignatureResult(valid, statuses, fingerprint, output)

    def decrypt(self, message: str | Path) -> bytes:
        """Decrypt a message using keys already imported into this keyring."""
        return self.run("--decrypt", str(message)).stdout

    def show_keys(self, path: str | Path, secret: bool = False) -> TrustGraph:
        """Parse fingerprints from an exported key file without importing it."""
        arguments = ["--show-keys", "--with-colons", "--fingerprint"]
        if secret:
            arguments.append("--with-secret")
        result = self.run(*arguments, str(path))
        return _parse_key_listing(result.stdout.decode("utf-8", "replace"), certifications=False)

    def signature_graph(self) -> TrustGraph:
        """Return edges for good signatures reported by `--check-sigs`."""
        result = self.run("--with-colons", "--check-sigs")
        return _parse_key_listing(result.stdout.decode("utf-8", "replace"), certifications=True)

    def message_keyids(self, message: str | Path) -> set[str]:
        """List recipient key IDs without attempting secret-key decryption."""
        result = self.run("--list-only", "--list-packets", str(message), allowed=(0, 2))
        output = (result.stdout + result.stderr).decode("ascii", "replace")
        return {keyid.upper() for keyid in re.findall(r"\bkeyid ([0-9A-Fa-f]{16})\b", output)}


def _parse_key_listing(text: str, certifications: bool) -> TrustGraph:
    edges: dict[str, set[str]] = {}
    key_owners: dict[str, str] = {}
    fingerprints: set[str] = set()
    primary: str | None = None
    pending_fingerprint = False
    for line in text.splitlines():
        fields = line.split(":")
        record = fields[0]
        if record in {"pub", "sec"}:
            pending_fingerprint = True
            primary = None
            if len(fields) > 4 and re.fullmatch(r"[0-9A-Fa-f]{16}", fields[4]):
                # Remember the primary key ID until its full fingerprint arrives.
                key_owners[fields[4].upper()] = fields[4].upper()
        elif record in {"sub", "ssb"}:
            pending_fingerprint = True
        elif record == "fpr" and len(fields) > 9:
            fingerprint = fields[9].upper()
            if not re.fullmatch(r"[0-9A-Fa-f]{40,64}", fingerprint):
                continue
            fingerprints.add(fingerprint)
            if pending_fingerprint and primary is None:
                primary = fingerprint
                pending_fingerprint = False
            if primary is not None:
                key_owners[fingerprint[-16:]] = primary
                key_owners[fingerprint] = primary
                # Replace the temporary primary-key-ID self mapping.
                for keyid, owner in list(key_owners.items()):
                    if owner == keyid and owner != primary[-16:]:
                        del key_owners[keyid]
            pending_fingerprint = False
        elif record == "sig" and certifications and primary is not None:
            good = len(fields) > 1 and fields[1] == "!"
            signer = fields[4].upper() if len(fields) > 4 else ""
            if good and re.fullmatch(r"[0-9A-Fa-f]{16}", signer):
                edges.setdefault(signer, set()).add(primary)
    return TrustGraph(edges, key_owners, fingerprints)


def trusted_from_root(graph: TrustGraph, root_fingerprint: str) -> tuple[frozenset[str], dict[str, str]]:
    """Walk only good certification edges from the explicitly trusted root."""
    root = root_fingerprint.upper().replace(" ", "")
    if root not in graph.fingerprints:
        raise ValueError("trusted root fingerprint is absent from the keyring")
    trusted = {root}
    parent: dict[str, str] = {}
    queue = [root]
    for current in queue:
        current_keyid = current[-16:]
        for target in sorted(graph.edges.get(current_keyid, set())):
            if target != current and target not in trusted:
                trusted.add(target)
                parent[target] = current
                queue.append(target)
    return frozenset(trusted), parent


def _chain(target: str, root: str, parent: dict[str, str]) -> tuple[str, ...]:
    chain = [target]
    while chain[-1] != root:
        if chain[-1] not in parent:
            raise ValueError("target has no trust chain to the root")
        chain.append(parent[chain[-1]])
    return tuple(reversed(chain))


def solve_tampered_attachments(directory: str | Path) -> AttachmentSolution:
    """Verify the notice and every attachment independently, then combine parts."""
    base = Path(directory)
    with GPG() as gpg:
        gpg.import_keys(base / "archivist.asc")
        notice = gpg.verify(base / "message.txt.sig", base / "message.txt")
        parts: dict[int, bool] = {}
        values: dict[int, str] = {}
        for data in sorted((base / "attachments").glob("part*.txt")):
            match = re.fullmatch(r"part(\d+)\.txt", data.name)
            if not match:
                continue
            number = int(match.group(1))
            signature = data.with_suffix(data.suffix + ".sig")
            result = gpg.verify(signature, data) if notice.valid else SignatureResult(False, (), None, "notice invalid")
            parts[number] = result.valid
            if result.valid:
                content = data.read_text(encoding="utf-8")
                part = re.search(rf"^FLAG_PART{number}\s*=\s*(\S+)\s*$", content, re.MULTILINE)
                if part:
                    values[number] = part.group(1)
        flag = "".join(values[number] for number in sorted(values))
        return AttachmentSolution(notice.valid, parts, flag)


def solve_web_of_trust(
    directory: str | Path,
    root_fingerprint: str,
) -> TrustSolution:
    """Find a trusted message recipient and decrypt with its matching vault key."""
    base = Path(directory)
    root = root_fingerprint.upper().replace(" ", "")
    with GPG() as gpg:
        gpg.import_keys(base / "root.asc", *sorted((base / "keys").glob("*.asc")))
        graph = gpg.signature_graph()
        trusted, parent = trusted_from_root(graph, root)
        recipients = gpg.message_keyids(base / "message.asc")
        target_primaries = {
            graph.key_owners[keyid]
            for keyid in recipients
            if keyid in graph.key_owners and graph.key_owners[keyid] in trusted
        }
        if len(target_primaries) != 1:
            raise ValueError(f"expected one trusted message recipient, found {len(target_primaries)}")
        target = target_primaries.pop()
        target_keyids = {keyid for keyid, owner in graph.key_owners.items() if owner == target}
        selected_vault = None
        for vault in sorted((base / "secrets").glob("vault-*.asc")):
            exported = gpg.show_keys(vault, secret=True)
            if recipients.intersection(exported.key_owners) or target_keyids.intersection(exported.key_owners):
                selected_vault = vault
                break
        if selected_vault is None:
            raise ValueError("no vault secret key matches the trusted recipient")
        gpg.import_keys(selected_vault)
        plaintext = gpg.decrypt(base / "message.asc")
        return TrustSolution(
            plaintext,
            trusted,
            target,
            _chain(target, root, parent),
            selected_vault,
        )
