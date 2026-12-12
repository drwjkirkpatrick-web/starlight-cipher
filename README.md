# Starlight Cipher

*Cipher research: key material read from a natural radio source — a
"secret star" — at an agreed observation window.*

**What it is.** A compiled research dossier (no code, no reference
implementation) for an encryption scheme whose key bits come from ongoing
natural emission — a pulsar, say — rather than from an algorithm. The bits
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

**Status.** Research only. This is a design proposal grounded in
citation-verified sources, not working code and not a security guarantee.
The open engineering questions — SDR hardware budget, reconciliation
codes, per-source min-entropy measurement, window scheduling — live in
`RESEARCH.md` §9.

**Read next.** Start at §7 (the recommended stack, end to end), then §8
(security accounting) and §6 (attack analysis) for why the naive version
fails.
