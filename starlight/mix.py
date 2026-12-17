"""HKDF (RFC 5869) + the star/secret mix. (§7 step 5, §6.2 [11])

`K = HKDF(star_bits || S)` — the pre-shared secret S covers what the sky
cannot: even a full recording of the star stream never suffices, and the
stream stretches a small secret into endless pad material (§8).

Stdlib HMAC-SHA256.
"""

from __future__ import annotations

import hmac
import hashlib

_HASH = hashlib.sha256
_HASH_LEN = 32


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    """PRK = HMAC-Hash(salt, IKM). Empty salt means a block of HashLen zeros
    per RFC 5869 §2.2."""
    if not salt:
        salt = b"\x00" * _HASH_LEN
    return hmac.new(salt, ikm, _HASH).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    if length > 255 * _HASH_LEN:
        raise ValueError("HKDF length cap is 255*HashLen")
    okm, t, counter = b"", b"", 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), _HASH).digest()
        okm += t
        counter += 1
    return okm[:length]


def hkdf(ikm: bytes, salt: bytes = b"", info: bytes = b"",
         length: int = _HASH_LEN) -> bytes:
    return hkdf_expand(hkdf_extract(salt, ikm), info, length)


def mix_star_secret(star_bits: bytes, secret: bytes,
                    info: bytes = b"starlight/mix",
                    length: int = _HASH_LEN) -> bytes:
    """K = HKDF(star_bits || S) (§6.2 hardening stack)."""
    if not secret:
        raise ValueError("S must be non-empty: the sky alone cannot be the "
                         "whole secret (§8)")
    return hkdf(ikm=star_bits + secret, info=info, length=length)
