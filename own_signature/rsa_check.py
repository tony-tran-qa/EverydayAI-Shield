"""Is this signature made with this key? RSA with 2048 bits, PKCS #1 v1.5 and SHA-256: what Windows Hello makes.

Only the public half is used here, so there is nothing secret in this file. The whole padded block is built and compared, never taken apart: taking it apart is where such checks went
wrong in the past.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac

BITS = 2048
_RSA = bytes.fromhex("300d06092a864886f70d0101010500")                       # "this is an RSA key", as every X.509 public key begins
_SHA256 = bytes.fromhex("3031300d060960864801650304020105000420")             # "this is a SHA-256", from RFC 8017


class BadKey(ValueError):
    """The text is not a public key of the kind Windows Hello makes."""


def _part(data: bytes, kind: int) -> tuple:
    """The first DER element of `data`, which must be of this kind. -> (its content, what follows it)"""
    if len(data) < 2 or data[0] != kind:
        raise BadKey("not a public key")
    size, at = data[1], 2
    if size & 0x80:
        n = size & 0x7F
        size, at = int.from_bytes(data[2:2 + n], "big"), 2 + n
    if len(data) < at + size:
        raise BadKey("the public key is cut short")
    return data[at:at + size], data[at + size:]


def numbers(public: str) -> tuple:
    """(modulus, exponent) of a public key: base64 of the usual X.509 form."""
    try:
        data = base64.b64decode(public, validate=True)
    except (binascii.Error, ValueError, TypeError):
        raise BadKey("not a public key") from None
    whole, rest = _part(data, 0x30)
    if rest or not whole.startswith(_RSA):
        raise BadKey("not an RSA public key")
    bits, rest = _part(whole[len(_RSA):], 0x03)
    if rest or bits[:1] != b"\0":
        raise BadKey("not an RSA public key")
    pair, rest = _part(bits[1:], 0x30)
    n, more = _part(pair, 0x02)
    e, end = _part(more, 0x02)
    if rest or end:
        raise BadKey("not an RSA public key")
    n, e = int.from_bytes(n, "big"), int.from_bytes(e, "big")
    if n.bit_length() != BITS or e != 65537:
        raise BadKey("not a key as Windows Hello makes them")
    return n, e


def fingerprint(public: str) -> str:
    """A short name for a key, for a person to compare: 32 letters and digits in groups of four."""
    numbers(public)
    short = hashlib.sha256(base64.b64decode(public)).hexdigest()[:32]
    return "-".join(short[i:i + 4] for i in range(0, 32, 4))


def is_signed(public: str, data: bytes, signature: str) -> bool:
    """True only when exactly these bytes were signed with the private half of this key."""
    return is_signed_digest(public, hashlib.sha256(data).digest(), signature)


def is_signed_digest(public: str, sha256: bytes, signature: str) -> bool:
    """The same, for bytes of which only the SHA-256 is known."""
    n, e = numbers(public)
    try:
        signed = base64.b64decode(signature, validate=True)
    except (binascii.Error, ValueError, TypeError):
        return False
    size = BITS // 8
    if len(signed) != size or int.from_bytes(signed, "big") >= n:
        return False
    tail = _SHA256 + sha256
    expected = b"\0\1" + b"\xff" * (size - 3 - len(tail)) + b"\0" + tail
    return hmac.compare_digest(pow(int.from_bytes(signed, "big"), e, n).to_bytes(size, "big"), expected)
