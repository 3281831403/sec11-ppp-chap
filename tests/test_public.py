"""Public smoke tests for PPP CHAP packets."""

from __future__ import annotations

import hashlib

import pytest

from chap import (
    chap_step,
    challenge_digest,
    encode_packet,
    evaluate,
    parse_packet,
    verify_response,
)

SECRET = "chap-shared-secret-1"
CHALLENGE = "11" * 16
IDENT = 7
NAME = "peer1"


def digest(ident=IDENT, secret=SECRET, challenge=CHALLENGE):
    return hashlib.md5(bytes([ident]) + secret.encode("ascii")
                       + bytes.fromhex(challenge)).hexdigest()


def packet(code=2, ident=IDENT, value=None, name=NAME, secret=SECRET,
           challenge=CHALLENGE):
    if value is None:
        value = digest(ident, secret, challenge)
    raw = (
        bytes([code, ident])
        + (4 + 1 + len(value) // 2 + len(name)).to_bytes(2, "big")
        + bytes([len(value) // 2])
        + bytes.fromhex(value)
        + name.encode("ascii")
    )
    return raw.hex()


def ctx(**extra):
    base = {
        "state": "challenged",
        "event": "respond",
        "secret": SECRET,
        "ident": IDENT,
        "name": NAME,
        "challenge": CHALLENGE,
    }
    base.update(extra)
    return base


def test_packet_surface() -> None:
    text = packet()
    record = parse_packet(text)
    assert (record["code"], record["ident"], record["name"]) == (2, IDENT, NAME)
    assert record["value"] == digest()
    assert record["length"] == 4 + 1 + 16 + len(NAME)
    assert record["length"] == len(bytes.fromhex(text))
    assert encode_packet(record) == text
    assert parse_packet(text.upper())["hex"] == text
    assert parse_packet(packet(name="Peer1"))["name"] == "Peer1"
    challenge = parse_packet(packet(code=1, value="", name=NAME))
    assert (challenge["code"], challenge["value"]) == (1, "")
    for bad in (
        packet(code=0),
        packet(code=5),
        packet(value=digest() + "00"),
        packet(name=""),
        packet(name="peer/1"),
        text[:4] + "0000" + text[8:],
        text[:-1],
        "",
        "zz",
    ):
        with pytest.raises(ValueError):
            parse_packet(bad)


def test_digest_binds_ident_secret_and_challenge() -> None:
    assert challenge_digest(IDENT, SECRET, CHALLENGE) == digest()
    assert len(challenge_digest(IDENT, SECRET, CHALLENGE)) == 32
    assert challenge_digest(IDENT + 1, SECRET, CHALLENGE) != digest()
    assert challenge_digest(IDENT, SECRET + "x", CHALLENGE) != digest()
    assert challenge_digest(IDENT, SECRET, "22" * 16) != digest()
    for bad in ((256, SECRET, CHALLENGE), (True, SECRET, CHALLENGE),
                (IDENT, "short", CHALLENGE), (IDENT, SECRET, "11" * 15)):
        with pytest.raises(ValueError):
            challenge_digest(*bad)


def test_response_verification() -> None:
    assert verify_response(packet(), SECRET, IDENT, NAME, CHALLENGE) is True
    assert verify_response(packet(), "other-secret-1", IDENT, NAME,
                           CHALLENGE) is False
    assert verify_response(packet(ident=8), SECRET, IDENT, NAME,
                           CHALLENGE) is False
    assert verify_response(packet(name="peer2"), SECRET, IDENT, NAME,
                           CHALLENGE) is False
    assert verify_response(packet(name="PEER1"), SECRET, IDENT, NAME,
                           CHALLENGE) is False
    bad = digest()
    bad = bad[:-1] + ("0" if bad[-1] != "0" else "1")
    assert verify_response(packet(value=bad), SECRET, IDENT, NAME,
                           CHALLENGE) is False
    assert verify_response(packet(code=1, value="", name=NAME), SECRET, IDENT,
                           NAME, CHALLENGE) is False


def test_ladder_is_closed() -> None:
    assert chap_step("idle", "challenge") == "challenged"
    assert chap_step("challenged", "respond") == "responded"
    assert chap_step("responded", "succeed") == "acknowledged"
    assert chap_step("challenged", "fail") == "rejected"
    assert chap_step("responded", "fail") == "rejected"
    for event in ("challenge", "respond", "succeed", "fail"):
        with pytest.raises(ValueError):
            chap_step("acknowledged", event)
        with pytest.raises(ValueError):
            chap_step("rejected", event)
    with pytest.raises(ValueError):
        chap_step("idle", "respond")


def test_pipeline_and_stage_markers() -> None:
    out = evaluate(packet(), ctx())
    assert out["verdict"] == "allow"
    assert out["stage"] == "settle"
    assert (out["state"], out["ident"], out["name"]) == ("responded", IDENT,
                                                         NAME)
    assert out["auth_ok"] is True
    assert evaluate(packet(), ctx(ident=8))["reason"] == "ident_mismatch"
    assert evaluate(packet(value="00" * 15), ctx())["reason"] == "bad_value"
    assert evaluate(packet(), ctx(name="peer2"))["reason"] == "name_mismatch"
    tampered = digest()
    tampered = tampered[:-1] + ("0" if tampered[-1] != "0" else "1")
    assert evaluate(packet(value=tampered), ctx())["reason"] == "bad_digest"
    assert evaluate(packet(), ctx(state="idle"))["reason"] == "event_mismatch"
    assert evaluate("30", ctx())["reason"] == "malformed"