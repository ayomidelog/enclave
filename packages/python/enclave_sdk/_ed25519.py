"""Ed25519 signature verification, verify path only.

A compact port of the reference Edwards-curve arithmetic, just enough to check
the signatures minisign produces. Kept dependency-free on purpose: the runtime
installer must verify downloads on a bare interpreter.
"""

from __future__ import annotations

import hashlib

_Q = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493


def _inv(x: int) -> int:
    return pow(x, _Q - 2, _Q)


_D = (-121665 * _inv(121666)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * _inv(_D * y * y + 1) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    return x if x % 2 == 0 else _Q - x


_BASE_Y = (4 * _inv(5)) % _Q
_BASE_X = _xrecover(_BASE_Y)
_BASE = (_BASE_X % _Q, _BASE_Y % _Q, 1, (_BASE_X * _BASE_Y) % _Q)


def _edwards(
    p: tuple[int, int, int, int], q: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = (y1 - x1) * (y2 - x2) % _Q
    b = (y1 + x1) * (y2 + x2) % _Q
    c = t1 * 2 * _D * t2 % _Q
    d = z1 * 2 * z2 % _Q
    e = b - a
    f = d - c
    g = d + c
    h = b + a
    return (e * f % _Q, g * h % _Q, f * g % _Q, e * h % _Q)


def _scalarmult(p: tuple[int, int, int, int], e: int) -> tuple[int, int, int, int]:
    q = (0, 1, 1, 0)
    while e:
        if e & 1:
            q = _edwards(q, p)
        p = _edwards(p, p)
        e >>= 1
    return q


def _encodepoint(p: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = p
    inv_z = _inv(z)
    x = x * inv_z % _Q
    y = y * inv_z % _Q
    bits = (y & ((1 << 255) - 1)) | ((x & 1) << 255)
    return bits.to_bytes(32, "little")


def _decodepoint(data: bytes) -> tuple[int, int, int, int] | None:
    if len(data) != 32:
        return None
    y = int.from_bytes(data, "little") & ((1 << 255) - 1)
    if y >= _Q:
        return None
    x = _xrecover(y)
    if x & 1 != (data[31] >> 7):
        x = _Q - x
    return (x, y, 1, (x * y) % _Q)


def check(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Return True when the 64-byte signature is valid for the message."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    a = _decodepoint(public_key)
    r = _decodepoint(signature[:32])
    if a is None or r is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    h = int.from_bytes(hashlib.sha512(signature[:32] + public_key + message).digest(), "little") % _L
    left = _scalarmult(_BASE, s)
    right = _edwards(r, _scalarmult(a, h))
    return _encodepoint(left) == _encodepoint(right)
