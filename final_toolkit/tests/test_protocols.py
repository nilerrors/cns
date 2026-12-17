from __future__ import annotations

from pathlib import Path

import pytest

from finalkit.capture import Capture, TCPSegment, reassemble_tcp
from finalkit.openpgp import solve_tampered_attachments, solve_web_of_trust
from finalkit.ssh import solve_capture as solve_ssh
from finalkit.tls import solve_rsa_capture
from finalkit.wpa import candidates_from_file, solve_capture as solve_wpa

SESSIONS = Path(__file__).resolve().parents[2]
ADVANCED = SESSIONS / "advanced"


def test_wpa_real_capture_and_flag():
    base = ADVANCED / "handshake"
    result = solve_wpa(base / "handshake.pcap", candidates_from_file(base / "wordlist.txt"))
    assert result.keys.passphrase == b"handshake2026"
    assert result.packet_number_little_endian
    assert result.flags == ["cns{0ffl1n3_h4ndsh4k3_cr4ck3d}"]
    assert result.plaintext.startswith(b"HTTP/")


def test_tls_real_capture_authenticates_both_directions():
    result = solve_rsa_capture(ADVANCED / "http_s" / "challenge.pcap")
    assert result.client.fully_authenticated
    assert result.server.fully_authenticated
    assert result.flags == ["cns{w34k_r54_k3y_1s_n0t_s3cur3_8e4caa}"]


def test_ssh_real_capture_recovers_bounded_exponent():
    result = solve_ssh(ADVANCED / "s_sh" / "ssh_capture.pcap")
    assert result.server_exponent == 0x75084793
    assert result.packets == 5 and result.authenticated
    assert result.flags == ["cns{weak_ssh_ephemeral_exponent_509ef1}"]


def test_tampered_attachment_excludes_bad_part_without_touching_user_keyring():
    result = solve_tampered_attachments(ADVANCED / "tampered_attachment")
    assert result.notice_valid
    assert result.parts == {1: True, 2: True, 3: False}
    assert result.flag == "cns{S1gned_4tt4chm3nts_4r3_s4f3}"


def test_web_of_trust_uses_chain_not_names_or_cycle():
    result = solve_web_of_trust(
        ADVANCED / "web_of_trust", "777794A596D47B7CD021CEA3CD8F65DEE2610F1E"
    )
    assert len(result.trusted) == 4
    assert result.vault.name == "vault-03.asc"
    assert result.flags == ["cns{w0t_1s_4_ch41n_n0t_4_w3b}"]


def test_pcapng_fallback_and_tcp_stream_separation():
    capture = Capture.load(SESSIONS / "hashing" / "security-cam.pcapng")
    assert capture.linktype == 1
    assert len(capture.frames) == 853
    assert len(capture.tcp_streams()) == 2


def test_tcp_retransmission_overlap_and_gap_limit():
    def segment(sequence, payload):
        return TCPSegment("a", 1, "b", 2, sequence, payload)

    result = reassemble_tcp([segment(100, b"hello"), segment(100, b"hello"), segment(103, b"lo world")])
    assert result.data == b"hello world" and not result.conflicts
    conflict = reassemble_tcp([segment(100, b"hello"), segment(100, b"jello")])
    assert conflict.conflicts == [100]
    with pytest.raises(ValueError, match="safety limit"):
        reassemble_tcp([segment(0, b"a"), segment(1_000_000, b"b")])
