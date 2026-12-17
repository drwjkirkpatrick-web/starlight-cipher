"""Cascade-style reconciliation: Bob's noisy copy -> Alice's bits. (§7 step 3)

Two receivers of the same pulsar mismatch ~1% of bits (§2.2/§6.3 [4]). As in
QKD, the parties run *public-discussion* error correction and then subtract
the leaked parity bits in the privacy-amplification (extraction) stage —
`reconcile()` therefore returns the leak count alongside the corrected copy,
and the caller must deduct it from the min-entropy budget before LHL sizing.

Protocol (simplified Cascade [6.3]):
    pass 1..P: permute positions (fresh RNG each pass, shared seed), cut into
    blocks; for blocks with mismatched parity, binary-search the single bad
    bit and flip it on Bob's side. Blocks with matching parity are assumed
    clean (even-error blocks survive and later passes catch them).

Reconciliation corrects toward ALICE. Both parties then feed Alice's stream
through extraction — extraction is deterministic, so agreement on her bits
is agreement on the key.
"""

from __future__ import annotations

import random
from dataclasses import dataclass


@dataclass
class ReconcileResult:
    bits: list[int]          # Bob's corrected copy
    leaked_bits: int         # parity bits spoken aloud — subtract in LHL
    flips: int               # errors found and corrected
    passes: int

    @property
    def credit_bits(self) -> float:
        """Min-entropy that survives the leak, worst case: one parity bit
        reveals at most one bit of information about its block."""
        return float(self.leaked_bits)


def _parity(bits: list[int], idx: list[int]) -> int:
    p = 0
    for i in idx:
        p ^= bits[i]
    return p


def _find_and_fix(alice: list[int], bob: list[int], idx: list[int]) -> int:
    """Binary-search one mismatched bit within idx; flip on Bob. Returns
    number of parity statements exchanged (the leak)."""
    leak = 1  # the block-level parity that got us here
    lo = idx
    while len(lo) > 1:
        half = lo[: len(lo) // 2]
        leak += 1
        if _parity(alice, half) != _parity(bob, half):
            lo = half
        else:
            lo = lo[len(lo) // 2:]
    bob[lo[0]] ^= 1
    return leak


def reconcile(a_bits: list[int], b_bits: list[int],
              block_size: int = 37, passes: int = 4,
              seed: bytes | int = b"") -> ReconcileResult:
    """Correct b_bits toward a_bits. block_size ~ 1/(3*BER) is a good start;
    Cascade doubles it per pass — we double here too."""
    if len(a_bits) != len(b_bits):
        raise ValueError("streams must be the same length")
    n = len(a_bits)
    bob = list(b_bits)                      # never mutate caller's copy
    leaked = flips = 0
    rng = random.Random(seed)               # same seed both sides: same perm

    for p in range(passes):
        order = list(range(n))
        rng.shuffle(order)
        k = block_size << p                 # 37, 74, 148, 296...
        for start in range(0, n, k):
            idx = order[start:start + k]
            leaked += 1
            if _parity(a_bits, idx) != _parity(bob, idx):
                leaked += _find_and_fix(a_bits, bob, idx) - 1
                flips += 1
                # re-check blocks in later passes; a fixed bit may rejoin
                # blocks split under a different permutation
    return ReconcileResult(bits=bob, leaked_bits=leaked, flips=flips,
                           passes=passes)
