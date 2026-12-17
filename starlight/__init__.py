"""Starlight Cipher — reference implementation of the RESEARCH.md §7 stack.

Encryption whose key material is read from an ongoing natural radio signal
("secret star") at an agreed observation window.

Stages (RESEARCH.md §7):
    1. bootstrap  — dossier.py   (observation dossier, sealed; ML-KEM slot)
    2. observe    — source.py    (signal sources; simulator + file replay)
    3. reconcile  — reconcile.py (inter-receiver bit-error correction)
    4. extract    — extract.py   (von Neumann / Toeplitz, Leftover Hash Lemma)
    5. mix        — mix.py       (HKDF with pre-shared secret)
    6. ratchet    — ratchet.py   (epoch re-seeded KDF chain)
    7. encrypt    — cipher.py    (Vernam XOR; ChaCha20-Poly1305 fallback)
    8. seal       — timelock.py  (RSW time-lock puzzles)

Stdlib only. Research reference code — not a security guarantee; see README.
"""

__version__ = "0.1.0"
