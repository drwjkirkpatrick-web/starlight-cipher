# Starlight Cipher

*Cipher research: key material read from a natural radio source — a
"secret star" — at an agreed observation window.*

**What it is.** A research dossier plus a tested reference implementation
(`starlight/`, stdlib-only) for an encryption scheme whose key bits come
from ongoing natural emission — a pulsar, say — rather than from an
algorithm. The bits
for a future epoch do not exist until the star produces them: there is no
key function to invert, and an attacker must physically watch the right
patch of sky at exactly the right moment. Fresh, never-reused key material
that survives even a total compromise of stored state.

`RESEARCH.md` is the whole project — nine sections, seventeen inline-cited
sources, with analysis claims labeled separately. Highlights:

- **Provable core.** Vernam/one-time-pad under Shannon's bound — and the
  feasibility is demonstrated, not hypothetical: pulsar bits recovered
  simultaneously at Parkes (Australia) and FAST (China) matched and passed
  the NIST randomness suite.
- **Extractor machinery.** Von Neumann decimation and Toeplitz hashing
  (Leftover Hash Lemma) turn the roughly 1%-error inter-receiver bit
  stream into uniform key material at a chosen security level.
- **Time encoding.** RSW time-lock puzzles and VDFs handle
  not-before-time release; pulsar timing anchors the scheme's clock.
- **Hybrid layers.** ML-KEM (lattice) bootstraps the one small secret —
  the observation dossier — while Wyner's wiretap channel is the closest
  theoretical cousin: knowing where to look is the channel advantage.
- **Adversarial honesty.** The Rule 30 lesson (statistical randomness is
  not cryptographic security), the "source identity is key material"
  problem — that asymmetry is knowledge-based, not physics-based, so it is
  treated as obscurity entropy, never trusted alone — and the honest
  bottom line: the sky cannot be the whole secret. A small pre-shared key
  mixed via HKDF, ratchet-rotated per epoch, covers what the star cannot.

**Status.** Research-grade. `RESEARCH.md` is a design proposal grounded in
citation-verified sources, not a security guarantee — and `starlight/` is
its reference implementation, likewise research code: the math is real and
tested, but the entropy source is a simulator and the ML-KEM bootstrap is
an audit-slot (`MLKEMChannel` raises loudly rather than fake a lattice).
The open engineering questions — SDR hardware budget, reconciliation
codes, per-source min-entropy measurement, window scheduling — live in
`RESEARCH.md` §9.

## Reference implementation

Stdlib-only Python, one module per layer of the §7 stack:

- `extract.py` — von Neumann debiasing, SHAKE-seeded Toeplitz hashing,
  the Leftover Hash Lemma sizing calculator (`m = k - 2·log2(1/ε)`), and a
  SP 800-90B-style min-entropy estimator.
- `source.py` — `SignalSource` interface; `SimulatedPulsar` twin receivers
  (tunable inter-receiver BER, bias, pulse-to-pulse correlation, ~1.09% to
  match the Parkes/FAST numbers); `FileSource` to replay real captures.
- `reconcile.py` — simplified Cascade: permuted block parity + binary
  search, and it *counts the leaked parity bits* so the extraction stage
  deducts them from the min-entropy budget, QKD-style.
- `mix.py` — HKDF (RFC 5869) and `K = HKDF(star_bits ‖ S)`.
- `ratchet.py` — epoch-reseeded KDF chain: `CK_(i+1) = HKDF(CK_i ‖ b_i)`,
  one declared message key per advance.
- `cipher.py` — Vernam XOR (raises rather than stretch a pad),
  pure-Python ChaCha20-Poly1305 (RFC 8439 vectors verified) as the
  computational fallback.
- `timelock.py` — RSW puzzles: seal with the φ(N) shortcut, open only by
  T sequential squarings; factorization never leaves the stack frame.
- `dossier.py` — the observation dossier, sealed over a `DossierChannel`;
  `PreSharedChannel` dev backend and a loud, honest `MLKEMChannel` slot.
- `windows.py` — window scheduling plus an atomic spend-ledger:
  re-observing a used window raises, because that is fatal key reuse.
- `cli.py` — `python3 -m starlight.cli demo` runs all eight stages
  Alice↔Bob and prints the security accounting; `timelock` and `dossier`
  subcommands for the capsule/dossier files.

Tests: `python3 -m unittest discover -s tests` — 30 tests including the
RFC 5869 and RFC 8439 official vectors, simulator BER against the
dossier's 42/3844 reference, zero-residual reconciliation, and the
window-reuse guardrail.

**Read next.** Start at §7 (the recommended stack, end to end), then §8
(security accounting) and §6 (attack analysis) for why the naive version
fails.
