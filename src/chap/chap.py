"""PPP CHAP challenge and response handling.

A packet is a lowercase hex string with the code, the identifier, the big
endian total length in octets including the four octet header, the value size,
the value and the name.  The response value is MD5 over the identifier octet,
the shared secret and the challenge value, in that order.  ``evaluate`` walks
parse, ident, value, digest, name, state, transition and settle.
"""

from __future__ import annotations

import hashlib
import hmac

VERSION = "1"
CODES = (1, 2, 3, 4)
CHALLENGE = 1
RESPONSE = 2
MAX_LENGTH = 1024
MAX_VALUE = 16
MAX_NAME = 32
MIN_SECRET = 8
MAX_SECRET = 64
STATES = ("idle", "challenged", "responded", "acknowledged", "rejected")
EVENTS = ("challenge", "respond", "succeed", "fail")
TERMINAL = ("acknowledged", "rejected")
_HEX = set("0123456789abcdef")
_NAME = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_")
_TRANSITIONS = {
    ("idle", "challenge"): "challenged",
    ("challenged", "respond"): "responded",
    ("challenged", "fail"): "rejected",
    ("responded", "succeed"): "acknowledged",
    ("responded", "fail"): "rejected",
}
_NEED_STATE = {
    "challenge": ("idle",),
    "respond": ("challenged",),
    "succeed": ("responded",),
    "fail": ("challenged", "responded"),
}
_ERROR = "invalid chap packet"
_EMPTY = {
    "verdict": "none",
    "stage": "parse",
    "reason": "malformed",
    "code": None,
    "ident": None,
    "value": None,
    "name": None,
    "auth_ok": False,
    "state": None,
}


def _blob(text):
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    body = text.strip().lower()
    if not body or len(body) % 2 or set(body) - _HEX:
        raise ValueError(_ERROR)
    return bytes.fromhex(body)


def _value(text):
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    body = text.strip().lower()
    if len(body) % 2 or set(body) - _HEX:
        raise ValueError(_ERROR)
    return body


def _secret(secret):
    if not isinstance(secret, str) or not MIN_SECRET <= len(secret) <= MAX_SECRET:
        raise ValueError(_ERROR)
    return secret


def _ident(value):
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(_ERROR)
    if not 0 <= value <= 0xFF:
        raise ValueError(_ERROR)
    return value


def parse_packet(text):
    """Return the decoded code, identifier, value and name of one packet."""
    raw = _blob(text)
    if len(raw) < 5:
        raise ValueError(_ERROR)
    code = raw[0]
    if code not in CODES:
        raise ValueError(_ERROR)
    ident = raw[1]
    length = int.from_bytes(raw[2:4], "big")
    if length != len(raw):
        raise ValueError(_ERROR)
    if length > MAX_LENGTH:
        raise ValueError(_ERROR)
    size = raw[4]
    if size > MAX_VALUE:
        raise ValueError(_ERROR)
    if len(raw) < 5 + size:
        raise ValueError(_ERROR)
    value = raw[5:5 + size]
    try:
        name = raw[5 + size:].decode("ascii")
    except UnicodeDecodeError:
        raise ValueError(_ERROR) from None
    if not 1 <= len(name) <= MAX_NAME:
        raise ValueError(_ERROR)
    if set(name) - _NAME:
        raise ValueError(_ERROR)
    return {
        "code": code,
        "ident": ident,
        "length": length,
        "value": value.hex(),
        "name": name,
        "hex": raw.hex(),
    }


def encode_packet(record):
    """Return the canonical lowercase hex for one packet record."""
    if not isinstance(record, dict):
        raise ValueError(_ERROR)
    try:
        code = _ident(record["code"])
        ident = _ident(record["ident"])
        value = _value(record["value"])
        name = str(record["name"])
    except (KeyError, TypeError, ValueError):
        raise ValueError(_ERROR) from None
    if code not in CODES:
        raise ValueError(_ERROR)
    if not 1 <= len(name) <= MAX_NAME or set(name) - _NAME:
        raise ValueError(_ERROR)
    size = len(value) // 2
    if size > MAX_VALUE:
        raise ValueError(_ERROR)
    length = 4 + 1 + size + len(name)
    if length > MAX_LENGTH:
        raise ValueError(_ERROR)
    raw = (
        bytes([code, ident])
        + length.to_bytes(2, "big")
        + bytes([size])
        + bytes.fromhex(value)
        + name.encode("ascii")
    )
    text = raw.hex()
    parse_packet(text)
    return text


def challenge_digest(ident, secret, challenge):
    """Return the MD5 hex over the identifier, the secret and the challenge."""
    number = _ident(ident)
    key = _secret(secret)
    value = _value(challenge)
    if len(value) != 32:
        raise ValueError(_ERROR)
    raw = bytes([number]) + key.encode("ascii") + bytes.fromhex(value)
    return hashlib.md5(raw).hexdigest()


def verify_response(text, secret, ident, name, challenge):
    """Return True only for a response that matches ident, digest and name."""
    record = parse_packet(text)
    if record["code"] != RESPONSE:
        return False
    if record["ident"] != ident:
        return False
    if len(record["value"]) != 32:
        return False
    expected = challenge_digest(record["ident"], secret, challenge)
    if not hmac.compare_digest(record["value"], expected):
        return False
    if record["name"] != name:
        return False
    return True


def chap_step(state, event):
    """Return the successor session state; acknowledged and rejected are final."""
    if state not in STATES or event not in EVENTS:
        raise ValueError(_ERROR)
    if state in TERMINAL:
        raise ValueError(_ERROR)
    if state not in _NEED_STATE[event]:
        raise ValueError(_ERROR)
    try:
        return _TRANSITIONS[(state, event)]
    except KeyError:
        raise ValueError(_ERROR) from None


def evaluate(text, ctx):
    """Walk the ordered stages and return one atomic challenge verdict."""
    result = dict(_EMPTY)
    try:
        record = parse_packet(text)
        state = ctx["state"]
        event = ctx["event"]
        secret = ctx["secret"]
        ident = _ident(ctx["ident"])
        name = str(ctx["name"])
        challenge = _value(ctx["challenge"])
    except (ValueError, KeyError, TypeError):
        return result
    if state not in STATES or event not in EVENTS:
        return result
    # Parse stage confirmed: only the code is known so far.
    result["code"] = record["code"]
    # Ident stage.
    result["stage"] = "ident"
    result["reason"] = "ident_mismatch"
    if record["ident"] != ident:
        return result
    result["ident"] = record["ident"]
    # Value length stage.
    result["stage"] = "value"
    result["reason"] = "bad_value"
    if len(record["value"]) != 32:
        return result
    result["value"] = record["value"]
    # Digest stage.
    result["stage"] = "digest"
    result["reason"] = "bad_digest"
    try:
        expected = challenge_digest(record["ident"], secret, challenge)
    except ValueError:
        return result
    if not hmac.compare_digest(record["value"], expected):
        return result
    # Name stage.
    result["stage"] = "name"
    result["reason"] = "name_mismatch"
    if record["name"] != name:
        return result
    result["name"] = record["name"]
    result["auth_ok"] = True
    # State stage.
    result["stage"] = "state"
    result["reason"] = "event_mismatch"
    if state not in _NEED_STATE[event]:
        return result
    # Transition and settle stage.
    result["stage"] = "transition"
    result["reason"] = "bad_transition"
    try:
        settled = chap_step(state, event)
    except ValueError:
        return result
    result["state"] = settled
    result["stage"] = "settle"
    result["reason"] = ""
    result["verdict"] = "allow"
    return result


__all__ = [
    "VERSION",
    "CODES",
    "CHALLENGE",
    "RESPONSE",
    "STATES",
    "EVENTS",
    "MAX_LENGTH",
    "MAX_VALUE",
    "MAX_NAME",
    "parse_packet",
    "encode_packet",
    "challenge_digest",
    "verify_response",
    "chap_step",
    "evaluate",
]