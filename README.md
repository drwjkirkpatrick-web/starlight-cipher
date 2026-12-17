# Starlight Cipher 🔭

*Key material read from the sky: an encryption scheme whose pad comes from
an ongoing natural radio source — a "secret star" — at an agreed
observation window.*

![Python](https://img.shields.io/badge/python-3.10+-blue.svg)
![Dependencies](https://img.shields.io/badge/dependencies-stdlib%20only-brightgreen.svg)
![Tests](https://img.shields.io/badge/tests-30%20passing-brightgreen.svg)
![Modules](https://img.shields.io/badge/modules-11-blue.svg)
![Status](https://img.shields.io/badge/status-research%20reference-orange.svg)
![Stack](https://img.shields.io/badge/stack-Vernam%20·%20Cascade%20·%20Toeplitz%20·%20HKDF%20·%20ChaCha20--Poly1305%20·%20RSW-blueviolet.svg)

## What it is

Two parties agree on a star and a time. Everything else follows.

The key bits come from ongoing natural emission — a pulsar, say — rather
than from an algorithm, so there is nothing to invert. The bits for a
future epoch do not exist until the star produces them: an attacker must
physically watch the right patch of sky at exactly the right moment. The
pad is fresh for every window, never reused, and survives even a total
compromise of stored state.

This repo holds a research dossier (`RESEARCH.md`, nine sections,
seventeen inline-cited sources) **and** its tested reference
implementation (`starlight/`, stdlib-only Python): the whole §7 stack of
the dossier, runnable end to end today against a physics-faithful pulsar
simulator.

## The stack, end to end

`python3 -m starlight.cli demo` runs the full Alice ↔ Bob pass and prints
the security accounting as it goes:

1. **Bootstrap** — the observation dossier (source, windows, parameters)
   is sealed; the one small secret everything hangs on.
2. **Observe** — twin receivers record the window; the simulator reproduces
   the measured ~1.09% inter-receiver bit-error rate from the
   Parkes (Australia) / FAST (China) pulsar experiment.
3. **Reconcile** — simplified Cascade corrects the receiver mismatch and
   counts every leaked parity bit, QKD-style.
4. **Extract** — von Neumann debiasing and SHAKE-256-seeded Toeplitz
   hashing; the Leftover Hash Lemma (`m = k − 2·log2(1/ε)`) is the sizing
   calculator, and the reconciliation leak is deducted from the budget
   before sizing. The demo watches 4096 raw bits become 3331 uniform bits
   at ε = 2⁻⁶⁴.
5. **Mix** — `K = HKDF(star_bits ‖ S)` with a small pre-shared secret,
   because the sky alone cannot be the whole secret.
6. **Ratchet** — the chain re-seeds per epoch (`CKᵢ₊₁ = HKDF(CKᵢ ‖ bᵢ)`):
   forward secrecy from the ratchet, post-compromise security from the star.
7. **Encrypt** — Vernam XOR when the entropy budget holds (perfect
   secrecy), ChaCha20-Poly1305 as the clearly-labeled computational
   fallback when it doesn't.
8. **Hygiene** — windows are claimed in an atomic ledger before use;
   re-observing a spent window raises, because that is fatal key reuse.

## Reference implementation

One module per layer, zero dependencies beyond the standard library:

- `extract.py` — von Neumann, Toeplitz, LHL calculator,
  SP 800-90B-style min-entropy estimator
- `source.py` — `SimulatedPulsar` twin receivers (tunable BER, bias,
  correlation); `FileSource` to replay real SDR captures
- `reconcile.py` — simplified Cascade with leak accounting
- `mix.py` — HKDF (RFC 5869)
- `ratchet.py` — epoch-reseeded KDF chain, one message key per advance
- `cipher.py` — Vernam (raises rather than stretch a pad), pure-Python
  ChaCha20-Poly1305 (RFC 8439 vectors verified)
- `timelock.py` — RSW puzzles: seal with the φ(N) shortcut, open only by
  T sequential squarings
- `dossier.py` — sealed observation dossier; `PreSharedChannel` dev
  backend, `MLKEMChannel` audit-slot for the lattice bootstrap
- `windows.py` — window scheduling + atomic no-reuse ledger
- `cli.py` — `demo`, `timelock` (seal/open files through the future), and
  `dossier` subcommands

## Quickstart

```bash
python3 -m unittest discover -s tests   # 30 tests: RFC 5869 + RFC 8439
                                        # vectors, simulator BER vs the
                                        # 42/3844 reference, guardrails
python3 -m starlight.cli demo           # the whole stack, both cipher modes
python3 -m starlight.cli timelock seal msg.txt cap.json -t 1000000
python3 -m starlight.cli timelock open  cap.json back.txt   # only the slow way in
```

## Why it's not crazy

Pulsar bits recovered simultaneously at Parkes and FAST matched and passed
the NIST randomness suite; a 2025 paper measured min-entropy (~0.798
bits/bit) on real pulsar data and instantiated its extractor with
SHAKE-256 — the same machinery used here. Vernam's perfect secrecy is
Shannon's theorem, not a hope. The dossier labels every borrowed claim
with its source and every analysis claim as *(analysis)* — including the
hard ones: statistical randomness is not cryptographic security (the
Rule 30 lesson), and source identity is only obscurity entropy, never
trusted alone.

## Status

Research-grade. The math is real and tested; the entropy is a simulator
until SDR captures arrive; the ML-KEM bootstrap is an explicit
`NotImplementedError` slot rather than a hand-rolled lattice. Not a
security guarantee. The open engineering questions — hardware budget,
reconciliation codes, per-source min-entropy campaigns, window
scheduling — live in `RESEARCH.md` §9.

**Read next.** `RESEARCH.md` §7 (the recommended stack), then §8
(security accounting) and §6 (attack analysis) for why the naive version
fails.
