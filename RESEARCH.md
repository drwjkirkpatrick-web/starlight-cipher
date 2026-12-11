# Starlight Cipher — Research Dossier

**Concept under study:** an encryption method whose key material is an ongoing natural radio signal (a "secret star"), time-encoded so that decryption requires both knowledge of the source and knowledge of the time of observation.

Compiled 2026-12-10 by Hermes Agent for Walker, from citation-verified web research.
Every claim restating an outside source carries an inline numbered citation; the Sources section is generated mechanically from the retrieval ledger.
Claims from analysis rather than sources are marked *(analysis)*.

## 1. The target concept, and why it is not crazy

The idea: two parties agree on a natural signal source and observation windows; the ongoing, unpredictable data stream becomes shared key material that no algorithm generates, so there is nothing for an attacker to invert mathematically.
The research found this idea has already been partially demonstrated by radio astronomers: bit sequences extracted from pulsar observations at two telescopes on opposite sides of the world can match and pass standardized randomness tests.[4]
A 2025 paper built a random number generator from pulsar timing residuals and analyzed it with the tools a cryptographer would use — min-entropy, extractors, the Leftover Hash Lemma.[5]
The same paper lists the growing astrophysical-entropy landscape: hot pixels in astronomical imaging, radio-astronomy signal noise, cosmic microwave background spectra, and cosmic photon arrival times.[5]
There is also a strategic motivation: randomness infrastructure built on number theory may become vulnerable to quantum computers, which motivates natural-phenomena sources in the first place.[4]

## 2. Foundation layer — the provably unbreakable core

### 2.1 Vernam cipher / one-time pad

`C = M XOR K` — bitwise exclusive-or of message and key.

Perfect secrecy, formally Pr[m|c] = Pr[m] — the ciphertext leaks zero information about the plaintext — was proven by Shannon to require key entropy at least equal to message entropy, H(K) >= H(M) (equivalently |K| >= |X|).[1][3]
The Vernam cipher achieves perfect secrecy when the key is uniformly distributed, aligned with the message, and used only once.[1][3]
In practice four conditions must hold: the key must be at least as long as the plaintext, truly random, never reused, and kept completely secret.[2]
The main drawback is the key itself: it must be as long as the message and can be used only once.[3]
An ongoing natural stream is exactly a machine for producing that commodity.

### 2.2 Demonstrated feasibility from pulsar work

Simultaneous observations of PSR J0953+0755 at Parkes (Australia) and FAST (China) recovered the same bit sequence from flux-density data, and the bits pass the NIST randomness suite.[4]
Bit-extraction was quantified for three methods; the simple median method (one bit per pulse, 1 = above median) produced a ~1% bit error rate between the two telescopes (42 mismatches in 3844 pulses), with block-based methods trading extraction rate for lower error (~0.3% in simulation).[4]
Pulse-to-pulse correlations die out over ~5 pulses (PSR J0437-4715) to ~20 pulses (PSR J0953+0755), so decimation is required before bits are approximately independent.[4]
The timing-residual approach measured min-entropy of e.g. 0.798 bits per bit on real data (PSR J1012+5307, NANOGrav).[5]
Physical randomness sources tend to be slightly biased and non-uniform, which is why extraction is a mandatory stage, not optional polish.[4]

### 2.3 Extractor math — turning noisy star data into clean key bits

**Von Neumann extractor:** take bits in pairs; output 0 for 01, 1 for 10, discard 00 and 11; this yields unbiased bits at an average cost of 1/(2*delta*(1-delta)) pairs per output bit for bias delta.[7]

**Toeplitz hashing:** multiply each raw n-bit block by a binary Toeplitz matrix; the Toeplitz family is 2-universal, so the Leftover Hash Lemma applies.

**Leftover Hash Lemma:** a 2-universal hash family applied to a source with min-entropy k yields m = k - 2*log2(1/epsilon) bits that are epsilon-close to uniform.[7]
This lemma is the design calculator: it says how many clean key bits N pulses of the chosen source are worth, at a chosen security level.
The pulsar-RNG paper instantiates the hash with SHAKE-256 (SHA-3) and verifies the source satisfies strong-extractor conditions.[5]

## 3. Time-encoding math

### 3.1 RSW time-lock puzzles and VDFs

Puzzle = (N, x, T) where N = p*q is an RSA modulus; the solution is `y = x^(2^T) mod N`.[12]
Without the factorization of N the solver must perform T sequential squarings — inherently serial, no parallelism helps; with the group order phi(N) known, the generator shortcuts it with two exponentiations.[12]
This "sends a message to the future": nobody can open it before T squarings elapse on any hardware.[12]
Verifiable Delay Functions extend the construction with a publicly checkable proof that y was computed correctly.[12]
The construction requires a hidden-order group: it is proven that an attacker given the group order completely breaks the sequentiality, so unfactored RSA-type moduli are essentially the only substrate.[15]

### 3.2 The star as an information-theoretic clock

A time-lock puzzle is still computational — it assumes repeated squaring is hard.
The natural-stream version is stronger: key bits for a future epoch literally do not exist yet, because they are functions of the star's future emission; no computation can recover them before the star emits.
Pulsars are precise clocks: their rotational periods are measurable to extreme precision, which anchors the scheme's time axis.[4]
*(analysis)* RSW seals still have a role: a "not before T" release that does not require the recipient to operate a telescope at the release moment.

### 3.3 KDF chains and ratchets

`K_(i+1) = HKDF(K_i, input)` — HMAC-based key derivation, instantiated with SHA-256 or SHA-512.[11]
The Double Ratchet derives a fresh key for every message so earlier keys cannot be calculated from later ones; Diffie-Hellman results are mixed into derived keys so later keys cannot be calculated from earlier ones; and forward security means past output keys still look random to an adversary who learns the current KDF key.[11]

### 3.4 Synthesis: epoch re-seeding (design proposal building on [11])

- Epoch i: record the agreed star window; extract k uniform bits b_i (Section 2.3).
- Re-seed the chain: `CK_(i+1) = HKDF(CK_i || b_i)`.
- Per message: `(CK_(i+1), MK_i) = HKDF(CK_i, "msg", i)`; encrypt under MK_i.
Forward secrecy comes from the ratchet; post-compromise security comes from the star — even a total leak of today's state cannot compute tomorrow's key, which does not exist yet.

## 4. Hybrid hardness layers

### 4.1 Learning With Errors (lattice, post-quantum)

`b = A*s + e mod q` — A a random matrix over Z_q, s the secret vector, e a vector of small random errors.[10]
Without e the system is ordinary linear algebra, solved by Gaussian elimination; the small noise is what makes it hard.[10]
Regev (2005) proved solving LWE is at least as hard as worst-case lattice problems (SVP/CVP), whose exact forms are NP-hard; LWE is the foundation of NIST's post-quantum standards ML-KEM (FIPS 203) and ML-DSA (FIPS 204), with resistance to known quantum attacks.[10]
*(analysis)* The mirror with this project: LWE injects synthetic noise to make algebra intractable; the star scheme harvests natural noise as key material — two philosophies of the same resource, one computational, one information-theoretic.

### 4.2 The bootstrap role

The weak link of any shared-natural-stream scheme is the initial agreement: which source, which windows, which reconciliation parameters.
*(design proposal grounded in [10])* Encrypt that one small "observation dossier" with ML-KEM, and only the intended party ever learns where to point the dish.
The quantum resistance of the bootstrap matters because the number-theoretic alternatives fall to Shor's algorithm — the same motivation the pulsar paper gives for natural-phenomena randomness.[4]

### 4.3 Wyner's wiretap channel — the closest theoretical cousin

The model: Bob receives the signal through a noisy main channel; Eve receives Z, a noisier version of the very same signal; no shared key exists.[8]
Wyner's secrecy condition is in conditional-entropy rates: Eve's equivocation (1/n)*H(M|Z) must stay close to (1/n)*H(M) as codeword length grows; wiretap codes achieve reliable reception at Bob and secrecy against Eve simultaneously.[8]
Positive secrecy capacity requires Bob's channel to be less noisy than Eve's: I(V;Y) > I(V;Z).[8]
In the Gaussian case the secrecy capacity equals the main channel's capacity minus the eavesdropper's: C_s = C_main - C_eve — secure communication is possible iff Bob's SNR exceeds Eve's.[8]
The trick that makes it work is randomization: part of the resources carry dummy transmissions unknown to Bob and Eve.[8]
*(analysis)* Relation to this concept: "secret star + time window" manufactures exactly the asymmetry Wyner requires — the legitimate parties' channel to the randomness is clean, while an attacker without the coordinates listens to the wrong patch of sky, an effectively infinite-noise channel.
*(analysis)* Wyner's formula prices the advantage of knowing where to look; the caveat is that the asymmetry is knowledge-based, not physics-based — Eve can buy a telescope — so the search space itself becomes a security parameter (Section 6.2).

## 5. Other math families and sources surveyed

### 5.1 Chaos-based cryptography

Logistic map: `x_(n+1) = r*x_n*(1-x_n)`; at r = 3.99 the system exhibits fully developed chaos with a positive Lyapunov exponent.[16]
Lorenz system: the standard chaotic flow with sigma = 10, rho = 28, beta = 8/3, producing the fractal strange attractor; cascaded configurations use Lorenz for substitution, Henon for permutation, and a logistic map for bit-level diffusion.[16]
Baptista's method uses logistic-map iterates for chaotic encryption, and the idea extends to Lorenz dynamics: parameters act as keys and trajectories perform the encryption.[9]
Caution *(analysis)*: chaos on finite-precision hardware is a deterministic finite-state machine; a recent hybrid-chaos framework bounds its chaotic key space at 2^312-2^568 in practice, reflecting the entropy limit imposed by 64-bit double-precision arithmetic.[16]
Chaos maps are convenient keystream generators but should pass through extractor post-processing and never carry the security alone.

### 5.2 Cosmic microwave background as pad source

The CMB power spectrum has been shown capable of functioning as a random bit generator — an "effectively infinite supply of truly random one-time pad values of arbitrary length" — with an argument for FIPS 140-2 conformance and an application to generating an n x n key matrix for a Vernam cipher.[6]
*(analysis)* Why it does not fit this concept: the CMB is public, isotropic, and already mapped — anyone can download it, so it fails secrecy on its own — and it is essentially static, so it lacks the ongoing time-encoding property a live signal provides.
It is better read as a public randomness beacon than a private key source.

### 5.3 Cellular automata: the Rule 30 story

Wolfram's Rule 30 (`f(p,q,r) = p XOR (q OR r)`) produces center-column bits that pass many standard randomness tests; it shipped as Mathematica's PRNG and was proposed as a stream cipher.[13]
It was broken by a known-plaintext attack exploiting its algebraic structure; a decade-review paper calls it "entirely useless" for cryptographic purposes despite passing statistical tests and being genuinely chaotic.[14]

## 6. Attack analysis

### 6.1 The Rule 30 lesson

Statistical randomness is not cryptographic security: NIST-style tests can be passed even by weak PRNGs, as the pulsar-RNG paper itself notes.[5]
Consequence for this design: never accept star bits just for passing NIST; argue min-entropy bounds and run provable extraction (Section 2.3).[5]

### 6.2 The "secret star is part of the key" problem

Anything one telescope can see, another can eventually see.
The pulsar paper frames its randomness as publicly verifiable — availability, unpredictability, non-malleability, public-verifiability, no-trusted-server; this scheme deliberately inverts public-verifiability, and that tension is fundamental.[4]
*(analysis)* The source identity and time windows are key material worth roughly log2(#candidate sources x #windows) bits of obscurity entropy.
Hardening stack:
- *(analysis, building on [2] and [11])* Mix a small pre-shared secret: `K = HKDF(star_bits || S)`; then even a full recording of the star never suffices, and the stream stretches a small secret into endless pad material.
- Keep the observation dossier ML-KEM-encrypted (Section 4.2).
- Rotate windows via the ratchet (Section 3.4).
- Never re-observe an already-used time window: that is key reuse, fatal to one-time pads.[2]

### 6.3 Reconciliation — the engineering Achilles heel

Two receivers of the same pulsar mismatch ~1% of bits from independent radiometer noise (42 of 3844, Parkes vs FAST); block methods trade extraction rate for error rate (~0.3% in simulation).[4]
*(analysis)* Both sides need an error-correcting reconciliation stage — the same reconciliation + privacy-amplification architecture quantum key distribution uses — before extraction.

## 7. The recommended stack, end to end

1. Bootstrap: ML-KEM (LWE) encrypts the observation dossier.[10]
2. Observe: agreed source + window -> raw stream.[4]
3. Reconcile: correct inter-receiver bit errors.[4]
4. Extract: Toeplitz/SHAKE-256, m = k - 2*log2(1/epsilon).[5][7]
5. Mix: `K = HKDF(bits || S)` with pre-shared secret S.[11]
6. Ratchet: `CK_(i+1) = HKDF(CK_i || b_i)`.[11]
7. Encrypt: `C = M XOR K` (Vernam) where budget allows; otherwise AES-256/ChaCha20 under the message key.[2]
8. Optional seal: RSW `y = x^(2^T) mod N` for not-before-T releases.[12]

## 8. Security accounting

- Information-theoretic layer: fresh, never-reused key material from the stream, satisfying Shannon's bound while the min-entropy budget holds.[2]
- Physical layer: the attacker needs simultaneous sky observation — Wyner's asymmetry at work.[8]
- *(analysis)* Obscurity layer: log2(#sources x #windows) — treat as key entropy, never rely on it alone.
- Computational layer: LWE bootstrap and RSW seals — quantum-resistant as far as known.[10][12]

Honest bottom line: the sky alone cannot be the whole secret.
Star stream + small pre-shared secret + provable extraction + ratchet gives perpetual, fresh, never-reused one-time-pad material with forward and post-compromise security — an attacker who steals every file must still watch the sky at the right moment.

## 9. Open engineering questions

- Hardware: what antenna/SDR budget achieves usable min-entropy from a chosen source class?
  Distributed SDR sky-noise collection is already practiced: the Galactropy project gathers microwave sky noise, cosmic radiation, and thermal noise from independent nodes, extracts from ADC least-significant bits via multi-bit XOR-folding, and binds node streams with SHA-512.[17]
- Reconciliation codes: BCH/LDPC/fountain coding over extracted blocks; how much length must privacy amplification sacrifice at ~1% inter-receiver BER?
- Min-entropy estimation: per-source measurement campaigns with standard statistical suites before trusting any source, complemented by extractor proofs rather than tests alone.[5]
- Window scheduling: choose windows so key supply matches message volume without ever reusing a window.
- Key hygiene: erase extracted bits after use; the ratchet deletes by construction.

## Sources

[1] https://www.princeton.edu/~cuff/ele538/files/Secure_Source_Coding.pdf — Information Theoretic Security and Privacy of Information Systems (Cuff, Princeton)
[2] https://en.wikipedia.org/wiki/One-time_pad — One-time pad (Wikipedia)
[3] https://wwwmayr.in.tum.de/konferenzen/Jass05/courses/1/papers/gruber_paper.pdf — Information-theoretic Cryptography (Gruber, TUM)
[4] https://arxiv.org/html/2201.05763v1 — Physical Publicly Verifiable Randomness from Pulsars (Dawson et al.)
[5] https://arxiv.org/html/2502.18430v2 — Random Number Generation from Pulsars
[6] https://arxiv.org/pdf/1511.02511 — CMB Radiation Power Spectrum as a Random Bit Generator for Cryptography (Lee & Cleaver)
[7] https://people.seas.harvard.edu/~salil/pseudorandomness/extractors.pdf — Randomness Extractors (Vadhan, Harvard)
[8] https://www.pnas.org/doi/full/10.1073/pnas.1618130114 — Wireless physical layer security (PNAS)
[9] https://www.barc.gov.in/barc_nl/2005/200507.pdf — Chaos Based Cryptography (BARC Newsletter)
[10] https://mohoushmand.com/quantum_book/foundations/pqc/lattice_crypto.html — Lattice-Based Cryptography (ML-KEM/ML-DSA foundations)
[11] https://signal.org/docs/specifications/doubleratchet — The Double Ratchet Algorithm (Signal spec)
[12] https://eprint.iacr.org/2018/627.pdf — Simple Verifiable Delay Functions (Boneh et al.)
[13] https://en.wikipedia.org/wiki/Rule_30 — Rule 30 (Wikipedia)
[14] https://ar5iv.labs.arxiv.org/html/2405.02875 — Insights Gained after a Decade of Cellular Automata-based Cryptography
[15] https://dl.acm.org/doi/10.1007/978-3-030-45727-3_6 — Generic-Group Delay Functions Require Hidden-Order Groups (EUROCRYPT 2020)
[16] https://link.springer.com/content/pdf/10.1007/s44443-026-01159-7.pdf — ChaoticMine: hybrid chaotic map framework for secure image encryption (Springer)
[17] https://galactropy.com/en/about — Galactropy: SDR sky-noise entropy generation (about)
