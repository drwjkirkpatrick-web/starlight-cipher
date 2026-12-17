"""Extractors: noisy star bits -> uniform key bits. (RESEARCH.md §2.3)

Three pieces plus the design calculator:

* Von Neumann decimation — pairs map 01->0, 10->1, discard 00/11. Removes
  any constant bias delta at the cost of ~1/(2*d*(1-d)) input pairs per
  output bit [7].
* Toeplitz hashing — n-bit raw block multiplied by a binary Toeplitz matrix
  seeded from a SHAKE-256 stream. The Toeplitz family is 2-universal, so
  the Leftover Hash Lemma applies [5][7].
* Leftover Hash Lemma — m = k - 2*log2(1/epsilon) output bits are
  epsilon-close to uniform for a source with min-entropy k [7]. This is
  the sizing calculator for the whole scheme.

All bit streams are python ints with a bit-length companion (LSB-first or
MSB-first does not matter as long as both sides agree; we carry ints and
explicit lengths so nothing is implicit).
"""

from __future__ import annotations

import hashlib
import math


# ---------------------------------------------------------------------------
# Bit helpers
# ---------------------------------------------------------------------------

def bytes_to_bits(data: bytes) -> tuple[int, int]:
    """Pack bytes into (bit-int, n_bits), bit i = LSB-first order within stream."""
    return int.from_bytes(data, "little"), len(data) * 8


def bits_to_bytes(bits: int, n_bits: int) -> bytes:
    return (bits & ((1 << n_bits) - 1)).to_bytes((n_bits + 7) // 8, "little")


# ---------------------------------------------------------------------------
# Min-entropy estimation (NIST SP 800-90B most-common-value estimator)
# ---------------------------------------------------------------------------

def min_entropy_per_bit(bits: int, n_bits: int) -> float:
    """H_infinity = -log2(p_max) of the bit stream, treating bits as i.i.d.

    Research-grade estimate only — the dossier (§9) calls for per-source
    measurement campaigns with the full 90B suite before trusting a source.
    """
    if n_bits <= 0:
        return 0.0
    ones = bits.bit_count()
    p_max = max(ones, n_bits - ones) / n_bits
    if p_max >= 1.0:
        return 0.0
    return -math.log2(p_max)


# ---------------------------------------------------------------------------
# Leftover Hash Lemma calculator (RESEARCH.md §2.3, [7])
# ---------------------------------------------------------------------------

def lhl_output_len(min_entropy_bits: float, epsilon: float = 2 ** -64) -> int:
    """m = k - 2*log2(1/epsilon): uniform bits extractable at distance epsilon.

    min_entropy_bits: total min-entropy k of the raw block (not per-bit rate).
    epsilon: statistical distance from uniform (default 2^-64).
    Returns 0 when the budget cannot cover the security slack.
    """
    if not (0 < epsilon < 1):
        raise ValueError("epsilon must be in (0, 1)")
    m = math.floor(min_entropy_bits - 2 * math.log2(1 / epsilon))
    return max(0, m)


# ---------------------------------------------------------------------------
# Von Neumann extractor [7]
# ---------------------------------------------------------------------------

def von_neumann(bits: int, n_bits: int) -> tuple[int, int]:
    """Debias: 01->0, 10->1, drop 00/11. Returns (out_bits, out_len)."""
    out = 0
    out_len = 0
    for i in range(0, n_bits - 1, 2):
        a = (bits >> i) & 1
        b = (bits >> (i + 1)) & 1
        if a == b:
            continue
        out |= (a & 1) << out_len  # 0,1 -> 0 ; 1,0 -> 1
        out_len += 1
    return out, out_len


# ---------------------------------------------------------------------------
# Toeplitz hashing (2-universal; seed via SHAKE-256 as in [5])
# ---------------------------------------------------------------------------

class ToeplitzExtractor:
    """Binary Toeplitz matrix T (m x n) defined by m+n-1 seed bits.

    Row 0 = first n seed bits; column 0 = seed bits n..n+m-1; the matrix is
    constant on diagonals. Output = T * x over GF(2). Implemented as int
    bit-fiddling: O(m * n/wordsize) — fine for reference sizes.
    """

    def __init__(self, n_in: int, m_out: int, seed: bytes = b""):
        if n_in <= 0 or m_out <= 0:
            raise ValueError("n_in and m_out must be positive")
        self.n_in = n_in
        self.m_out = m_out
        # Deterministic seed from SHAKE-256 when none is given [5]; an explicit
        # seed lets both parties reproduce the same matrix from the dossier.
        shake = hashlib.shake_256(seed or b"starlight-toeplitz-default")
        seed_bytes = shake.digest((n_in + m_out - 1 + 7) // 8)
        self._seed, _ = bytes_to_bits(seed_bytes)
        self._rows = self._build_rows()

    def _build_rows(self) -> list[int]:
        # T[i][j] = seed[(n-1 - j) + i]; row i as int of n bits.
        n, m, s = self.n_in, self.m_out, self._seed
        rows = []
        for i in range(m):
            row = 0
            for j in range(n):
                bit = (s >> ((n - 1 - j) + i)) & 1
                row |= bit << j
            rows.append(row)
        return rows

    def extract(self, bits: int) -> int:
        """Multiply the n-bit block by T over GF(2)."""
        out = 0
        for i, row in enumerate(self._rows):
            out |= ((row & bits).bit_count() & 1) << i
        return out

    def extract_int(self, bits: int, n_bits: int) -> tuple[int, int]:
        if n_bits > self.n_in:
            # chunk: every n_in-bit chunk yields m_out bits (lossy tail drop)
            raise ValueError(f"block larger than n_in={self.n_in}; chunk it")
        return self.extract(bits), self.m_out


def extract_key(raw: int, n_raw: int, k_min_entropy: float,
                epsilon: float = 2 ** -64, seed: bytes = b"") -> bytes:
    """One-call pipeline: LHL size the output, Toeplitz-compress, return bytes.

    raw:        raw reconciled star bits (int)
    n_raw:      how many raw bits
    k_min_entropy: measured min-entropy of those bits (per-source campaign, §9)
    epsilon:    target distance from uniform
    seed:       Toeplitz seed (carried in the dossier so both parties match)
    """
    m = lhl_output_len(k_min_entropy, epsilon)
    if m <= 0:
        raise ValueError(
            f"min-entropy budget {k_min_entropy:.1f} bits too small for "
            f"epsilon={epsilon:g}")
    ex = ToeplitzExtractor(n_raw, m, seed)
    out, m_out = ex.extract_int(raw, n_raw)
    return bits_to_bytes(out, m_out)
