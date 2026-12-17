"""RSW time-lock puzzles: "send a message to the future". (§3.1 [12])

Puzzle = (N, x, T), N = p*q an RSA modulus whose factorization the sealer
destroys. The answer y = x^(2^T) mod N.

* Solver without phi(N): T sequential squarings — inherently serial; no
  parallelism helps [12].
* Sealer with phi(N): the shortcut y = x^(2^T mod phi(N)) mod N in two
  exponentiations [12].
* Hidden order is essential: an attacker given the group order completely
  breaks sequentiality [15] — so `seal()` keeps p, q in locals only.

The star scheme's stronger clock is physical — future bits do not exist yet
(§3.2) — but RSW seals are a "not before T" release for recipients without
a telescope at the release moment (§3.2, analysis). Small moduli here are
for the reference demo; production wants >=2048-bit.
"""

from __future__ import annotations

import random
import secrets
import hashlib
import json
from dataclasses import dataclass

from .cipher import aead_encrypt, aead_decrypt
from .mix import hkdf


# ---------------------------------------------------------------------------
# primes (Miller-Rabin, stdlib)
# ---------------------------------------------------------------------------

def _is_probable_prime(n: int, rounds: int = 16) -> bool:
    if n < 4:
        return n in (2, 3)
    if n % 2 == 0:
        return False
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = random.SystemRandom().randrange(2, n - 1)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _gen_prime(bits: int) -> int:
    while True:  # pragma: no cover - expected iterations O(bits)
        c = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if _is_probable_prime(c):
            return c


# ---------------------------------------------------------------------------
# puzzle core
# ---------------------------------------------------------------------------

@dataclass
class Puzzle:
    n: int
    x: int
    t: int

    def solve(self, step_cb=None) -> int:
        """The slow path: T sequential squarings (§3.1)."""
        y = self.x % self.n
        for i in range(self.t):
            y = pow(y, 2, self.n)
            if step_cb and i % 1024 == 0:
                step_cb(i, self.t)
        return y


def _fast(x: int, t: int, p: int, q: int) -> int:
    """The sealer's shortcut with phi(N) known (§3.1)."""
    phi = (p - 1) * (q - 1)
    e = pow(2, t, phi)
    return pow(x, e, p * q)


def key_from_answer(y: int, salt: bytes = b"starlight/timelock") -> bytes:
    return hkdf(y.to_bytes((y.bit_length() + 7) // 8 or 1, "little"),
                salt=salt, length=32)


# ---------------------------------------------------------------------------
# seal / open
# ---------------------------------------------------------------------------

def seal(message: bytes, t: int, prime_bits: int = 512,
         aad: bytes = b"") -> bytes:
    """Encrypt `message` under a key hidden behind an RSW puzzle. Returns a
    JSON capsule. p, q exist only in this frame's locals and die with it."""
    p, q = _gen_prime(prime_bits), _gen_prime(prime_bits)
    while (p * q).bit_length() != 2 * prime_bits:
        q = _gen_prime(prime_bits)          # full-size modulus, not 2b-1
    n = p * q
    x = secrets.randbelow(n - 2) + 2
    y = _fast(x, t, p, q)
    del p, q                                   # the factorization is gone
    key = key_from_answer(y)
    nonce = secrets.token_bytes(12)
    ct, tag = aead_encrypt(key, nonce, message, aad)
    capsule = {
        "n": n, "x": x, "t": t, "nonce": nonce.hex(),
        "ct": ct.hex(), "tag": tag.hex(),
        "hint_seconds": t,                      # squarings, not wall time
    }
    return json.dumps(capsule).encode()


def open_capsule(capsule_bytes: bytes, aad: bytes = b"",
                 step_cb=None) -> bytes:
    """Solve the puzzle the slow way, then decrypt. Nothing else works."""
    c = json.loads(capsule_bytes.decode())
    y = Puzzle(c["n"], c["x"], c["t"]).solve(step_cb=step_cb)
    key = key_from_answer(y)
    return aead_decrypt(key, bytes.fromhex(c["nonce"]),
                        bytes.fromhex(c["ct"]), bytes.fromhex(c["tag"]), aad)


def capsule_info(capsule_bytes: bytes) -> dict:
    c = json.loads(capsule_bytes.decode())
    n_bits = c["n"].bit_length()
    sha = hashlib.sha256(capsule_bytes).hexdigest()[:16]
    return {"t": c["t"], "modulus_bits": n_bits, "capsule_sha256": sha}
