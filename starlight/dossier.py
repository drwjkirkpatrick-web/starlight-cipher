"""The observation dossier: the one small secret everything hangs on. (§4.2)

Which source, which windows, which reconciliation and extraction parameters.
Leak it and the scheme's space advantage is gone — an attacker learns where
to point the dish. The dossier paper design seals it under ML-KEM (§4.2
[10]); this reference implementation defines the `DossierChannel` interface
and ships an honest dev backend (pre-shared passphrase -> HKDF ->
ChaCha20-Poly1305). The ML-KEM slot raises loudly instead of pretending.

Everything in the dossier is ALSO committed into the ratchet as AAD, so the
encrypted stream authenticates the observation agreement itself.
"""

from __future__ import annotations

import json
import hmac
import hashlib
import secrets
from dataclasses import dataclass, field, asdict

from .cipher import aead_encrypt, aead_decrypt
from .mix import hkdf
from .source import Window


@dataclass
class ObservationDossier:
    source_id: str                 # "PSR J0953+0755" — obscurity entropy (§6.2)
    n_pulses: int                  # pulses per window
    decimate: int = 16             # correlation control (§2.2 [4])
    reconcile_block: int = 37      # ~1/(3*BER) for the reference BER
    epsilon_exp: int = 64          # LHL security level: epsilon = 2^-64
    toeplitz_seed_hex: str = ""    # extractor matrix seed (public-ish, in dossier)

    def canon(self) -> bytes:
        return json.dumps(asdict(self), sort_keys=True).encode()

    def fingerprint(self) -> str:
        return hashlib.sha256(self.canon()).hexdigest()[:16]

    @staticmethod
    def from_canon(b: bytes) -> "ObservationDossier":
        return ObservationDossier(**json.loads(b.decode()))


class DossierChannel:
    """Bootstrap channel interface. Real design: ML-KEM keypair per party;
    seal to recipient's public key (§4.2)."""

    def seal(self, payload: bytes) -> bytes:
        raise NotImplementedError

    def open(self, blob: bytes) -> bytes:
        raise NotImplementedError


class MLKEMChannel(DossierChannel):
    """The §4.2 substrate. Not implemented: no audited pure-stdlib ML-KEM
    exists, and shipping a sloppy lattice KEM is worse than admitting the
    gap. Wire an audited backend (e.g. liboqs) here."""

    def seal(self, payload: bytes) -> bytes:
        raise NotImplementedError(
            "ML-KEM bootstrap needs an audited backend — see dossier docstring")

    def open(self, blob: bytes) -> bytes:
        raise NotImplementedError(
            "ML-KEM bootstrap needs an audited backend — see dossier docstring")


class PreSharedChannel(DossierChannel):
    """Dev/reference bootstrap: passphrase -> HKDF -> AEAD. Honest standing
    in for ML-KEM until an audited backend lands; the interface is the point."""

    def __init__(self, passphrase: bytes):
        if len(passphrase) < 16:
            raise ValueError("bootstrap passphrase must be >= 16 bytes")
        self._pass = passphrase

    def _key(self, salt: bytes) -> bytes:
        return hkdf(self._pass, salt=salt, info=b"starlight/dossier", length=32)

    def seal(self, payload: bytes) -> bytes:
        salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
        ct, tag = aead_encrypt(self._key(salt), nonce, payload,
                               aad=b"starlight-dossier-v1")
        return json.dumps({"salt": salt.hex(), "nonce": nonce.hex(),
                           "ct": ct.hex(), "tag": tag.hex()}).encode()

    def open(self, blob: bytes) -> bytes:
        c = json.loads(blob.decode())
        return aead_decrypt(self._key(bytes.fromhex(c["salt"])),
                            bytes.fromhex(c["nonce"]),
                            bytes.fromhex(c["ct"]), bytes.fromhex(c["tag"]),
                            aad=b"starlight-dossier-v1")


def seal_dossier(d: ObservationDossier, ch: DossierChannel) -> bytes:
    return ch.seal(d.canon())


def open_dossier(blob: bytes, ch: DossierChannel) -> ObservationDossier:
    return ObservationDossier.from_canon(ch.open(blob))
