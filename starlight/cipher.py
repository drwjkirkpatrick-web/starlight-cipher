"""Ciphers: Vernam one-time pad, ChaCha20-Poly1305 fallback. (§7 step 7)

`C = M XOR K` carries the provable layer: perfect secrecy while the key is
uniform, as long as the message, used once, and secret — four conditions
from §2.1 [1][2][3]. The ratchet guarantees "once": one message key, one
pad, never again.

When the min-entropy budget cannot cover the message (long file, short
window), fall back to ChaCha20-Poly1305 (RFC 8439) under the derived message
key — computational security with authentication, clearly labeled as the
fallback it is in §7.
"""

from __future__ import annotations

import hmac
import struct


# ---------------------------------------------------------------------------
# Vernam (one-time pad)
# ---------------------------------------------------------------------------

def vernam_xor(message: bytes, pad: bytes) -> bytes:
    """C = M XOR K. Raises rather than truncate: reusing or stretching a pad
    is the fatal misuse this scheme exists to avoid (§2.1)."""
    if len(pad) < len(message):
        raise ValueError(
            f"pad {len(pad)}B shorter than message {len(message)}B — "
            f"never stretch or reuse key material")
    return bytes(m ^ k for m, k in zip(message, pad))


# ---------------------------------------------------------------------------
# ChaCha20 (RFC 8439 §2.3/2.4)
# ---------------------------------------------------------------------------

def _rotl32(v: int, n: int) -> int:
    return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF


def _quarter(st: list[int], a: int, b: int, c: int, d: int) -> None:
    st[a] = (st[a] + st[b]) & 0xFFFFFFFF; st[d] = _rotl32(st[d] ^ st[a], 16)
    st[c] = (st[c] + st[d]) & 0xFFFFFFFF; st[b] = _rotl32(st[b] ^ st[c], 12)
    st[a] = (st[a] + st[b]) & 0xFFFFFFFF; st[d] = _rotl32(st[d] ^ st[a], 8)
    st[c] = (st[c] + st[d]) & 0xFFFFFFFF; st[b] = _rotl32(st[b] ^ st[c], 7)


def _block(key: bytes, counter: int, nonce: bytes) -> bytes:
    const = struct.unpack("<4I", b"expand 32-byte k")
    st = list(const + struct.unpack("<8I", key)
              + (counter,) + struct.unpack("<3I", nonce))
    work = st.copy()
    for _ in range(10):
        _quarter(work, 0, 4, 8, 12); _quarter(work, 1, 5, 9, 13)
        _quarter(work, 2, 6, 10, 14); _quarter(work, 3, 7, 11, 15)
        _quarter(work, 0, 5, 10, 15); _quarter(work, 1, 6, 11, 12)
        _quarter(work, 2, 7, 8, 13); _quarter(work, 3, 4, 9, 14)
    out = [(w + s) & 0xFFFFFFFF for w, s in zip(work, st)]
    return struct.pack("<16I", *out)


def chacha20_xor(key: bytes, nonce: bytes, data: bytes,
                 counter: int = 1) -> bytes:
    """Same function encrypts and decrypts (keystream XOR)."""
    if len(key) != 32 or len(nonce) != 12:
        raise ValueError("ChaCha20 needs a 32B key and 12B nonce")
    out = bytearray()
    for off in range(0, len(data), 64):
        ks = _block(key, counter, nonce)
        counter = (counter + 1) & 0xFFFFFFFF
        chunk = data[off:off + 64]
        out += bytes(d ^ k for d, k in zip(chunk, ks))
    return bytes(out)


# ---------------------------------------------------------------------------
# Poly1305 (RFC 8439 §2.5)
# ---------------------------------------------------------------------------

def poly1305_mac(msg: bytes, key: bytes) -> bytes:
    if len(key) != 32:
        raise ValueError("Poly1305 one-time key is 32B")
    r = int.from_bytes(key[:16], "little") & 0x0ffffffc0ffffffc0ffffffc0fffffff
    s = int.from_bytes(key[16:], "little")
    p = (1 << 130) - 5
    acc = 0
    for off in range(0, len(msg), 16):
        chunk = msg[off:off + 16]
        n = int.from_bytes(chunk, "little") | (1 << (8 * len(chunk)))
        acc = (acc + n) % p
        acc = (acc * r) % p
    tag = (acc + s) & ((1 << 128) - 1)
    return tag.to_bytes(16, "little")


def _pad16(b: bytes) -> bytes:
    return b"" if len(b) % 16 == 0 else b"\x00" * (16 - len(b) % 16)


# ---------------------------------------------------------------------------
# AEAD (RFC 8439 §2.8)
# ---------------------------------------------------------------------------

def _aead_mac_data(aad: bytes, ct: bytes) -> bytes:
    return (aad + _pad16(aad) + ct + _pad16(ct)
            + struct.pack("<QQ", len(aad), len(ct)))


def aead_encrypt(key: bytes, nonce: bytes, plaintext: bytes,
                 aad: bytes = b"") -> tuple[bytes, bytes]:
    """(ciphertext, 16B tag). Poly1305 one-time key from counter-0 block."""
    otk = _block(key, 0, nonce)[:32]
    ct = chacha20_xor(key, nonce, plaintext, counter=1)
    tag = poly1305_mac(_aead_mac_data(aad, ct), otk)
    return ct, tag


def aead_decrypt(key: bytes, nonce: bytes, ct: bytes, tag: bytes,
                 aad: bytes = b"") -> bytes:
    """Raises on tag mismatch — authentication failure, not plaintext."""
    otk = _block(key, 0, nonce)[:32]
    want = poly1305_mac(_aead_mac_data(aad, ct), otk)
    if not hmac.compare_digest(want, tag):
        raise ValueError("AEAD tag mismatch: forged or corrupted ciphertext")
    return chacha20_xor(key, nonce, ct, counter=1)
