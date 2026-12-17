"""Signal sources: turn an agreed observation window into raw bits. (§7 step 2)

A `SignalSource` yields, for a given :class:`Window`, *two* receiver views of
the same underlying stream — the legitimate parties at different sites.
Inter-receiver mismatch from independent radiometer noise is ~1% BER in the
Parkes/FAST measurement (42 of 3844 pulses; §2.2 [4]); the simulator exposes
that as a parameter so the reconciliation stage downstream has to earn it.

`SimulatedPulsar` models pulse-to-pulse correlation the dossier way: the
latent sky bit persists, so decimation before extraction is the caller's job
(correlations die over ~5-20 pulses; §2.2 [4]). Set `correlation=0` for
memoryless output.

`FileSource` replays a recorded capture (one bit per line or raw bytes) for
real SDR windows — the hardware side of that is an open question (§9 [17]).
"""

from __future__ import annotations

import random
from dataclasses import dataclass


@dataclass(frozen=True)
class Window:
    """One observation window. `never reuse a window` (§6.2 [2]) — the
    windows module tracks that for scheduled windows."""
    source_id: str          # e.g. "PSR J0953+0755" — key material (§6.2)
    epoch: int              # window index on the ratchet's time axis
    start_utc: int          # unix seconds; both parties must agree exactly
    n_pulses: int           # pulses recorded in the window
    decimate: int = 16      # keep every k-th pulse bit (correlation control)

    def canon(self) -> bytes:
        """Canonical encoding — this is part of what the dossier seals."""
        return (f"{self.source_id}|{self.epoch}|{self.start_utc}|"
                f"{self.n_pulses}|{self.decimate}").encode()


class SimulatedPulsar:
    """Twin-receiver pulsar simulator.

    Latent sky stream s_t: first bit uniform; each later bit repeats the
    previous with probability `correlation` (0 = memoryless), else flips a
    fresh biased coin with bias `bias` = P(1).   Receiver i sees s_t flipped
    with probability `ber_i` — independent radiometer noise.

    Tuned to the dossier's reference numbers: `mismatch=0.0109` reproduces
    the 42/3844 Parkes–FAST inter-receiver rate (§2.2 [4]); each receiver's
    radiometer noise flips half that share of bits independently.
    """

    def __init__(self, seed: bytes | int, mismatch: float = 0.0109,
                 bias: float = 0.5, correlation: float = 0.6):
        if not (0 <= bias <= 1):
            raise ValueError("bias in [0,1]")
        self.p = dict(ber_a=mismatch / 2, ber_b=mismatch / 2, bias=bias,
                      correlation=correlation)
        self._rng = random.Random(seed)

    def _sky(self, n: int) -> list[int]:
        p, rng = self.p, self._rng
        bits = [1 if rng.random() < p["bias"] else 0]
        for _ in range(1, n):
            if rng.random() < p["correlation"]:
                bits.append(bits[-1])
            else:
                bits.append(1 if rng.random() < p["bias"] else 0)
        return bits

    def observe(self, window: Window) -> tuple[list[int], list[int]]:
        """(alice_bits, bob_bits): each n_pulses long, ~ber apart.

        Alice and Bob run *separate* instances seeded from their own
        simulated receivers; the sky stream must be identical for both, so
        the caller seeds instances identically — see `twin()`.
        """
        sky = self._sky(window.n_pulses)
        rng, p = self._rng, self.p

        def receive(ber: float) -> list[int]:
            return [b ^ (1 if rng.random() < ber else 0) for b in sky]

        return receive(p["ber_a"]), receive(p["ber_b"])

    @classmethod
    def twin(cls, seed: bytes | int, **kw) -> tuple["SimulatedPulsar", ...]:
        """Two receivers sees the SAME sky: one instance is enough to draw
        both views; this helper just documents intent at call sites."""
        inst = cls(seed, **kw)
        return (inst, inst)


def median_extract(pulses: list[int]) -> tuple[int, int]:
    """Simple median method, one bit per pulse: 1 = above median (§2.2 [4]).

    Input here is already 0/1 (above/below), so this is the pack step: pulse
    bits -> (int, n_bits), LSB-first, after decimation if the window set it.
    """
    return sum(b << i for i, b in enumerate(pulses)), len(pulses)


def decimate(bits: list[int], k: int) -> list[int]:
    """Keep every k-th bit (correlations die over ~5-20 pulses; §2.2 [4])."""
    if k < 1:
        raise ValueError("decimate factor must be >= 1")
    return bits[::k]


class FileSource:
    """Replay a recorded window: text file of '0'/'1' lines, or raw bytes."""

    def __init__(self, path: str):
        self.path = path

    def observe(self, window: Window) -> tuple[int, int]:
        with open(self.path, "rb") as f:
            data = f.read(window.n_pulses // 8 + 1)
        try:
            text = data.decode()
            bits = [int(c) for c in text.strip()][:window.n_pulses]
            return median_extract(bits)
        except (UnicodeDecodeError, ValueError):
            n = window.n_pulses
            return int.from_bytes(data, "little") & ((1 << n) - 1), n
