"""KDF chain + epoch re-seeding ratchet. (§3.3/§3.4 [11])

Symmetric ratchet (no DH): the star stream is the entropy injection, so this
is the Double Ratchet minus its asymmetric half.

* Epoch re-seed (§3.4, design proposal): CK_(i+1) = HKDF(CK_i || b_i) —
  fresh star bits b_i enter the chain. Even a total leak of today's state
  cannot compute tomorrow's key, which does not exist yet: post-compromise
  security comes from the star.
* Per message: (CK_(i+1), MK_i) = HKDF(CK_i, "msg", i) — every message key
  derives from a chain value that is then destroyed: forward secrecy comes
  from the ratchet.

Chain keys are heartbeats — erase extracted bits after use (§9 hygiene).
"""

from __future__ import annotations

from .mix import hkdf

_INFO_CHAIN = b"starlight/ratchet/chain"
_INFO_MSG = b"starlight/ratchet/msg"
_INFO_EPOCH = b"starlight/ratchet/epoch"


class Chain:
    """Epoch-indexed KDF chain. Both parties mirror the same sequence of
    calls (reseed at each window, next_message_key per message)."""

    def __init__(self, root_key: bytes, epoch: int = 0):
        if len(root_key) < 16:
            raise ValueError("root key too short (want >= 128 bits)")
        self._ck = root_key
        self.epoch = epoch
        self.msg_index = 0

    def epoch_reseed(self, star_bits: bytes, epoch: int | None = None) -> None:
        """CK_(i+1) = HKDF(CK_i || b_i); b_i = this window's extracted bits."""
        if not star_bits:
            raise ValueError("epoch reseed needs star bits")
        ep = self.epoch + 1 if epoch is None else epoch
        self._ck = hkdf(ikm=self._ck + star_bits,
                        salt=ep.to_bytes(8, "little"),
                        info=_INFO_EPOCH)
        self.epoch, self.msg_index = ep, 0

    def next_message_key(self, length: int = 32) -> bytes:
        """Derive MK_i and advance the chain; the old CK is gone (overwrite).

        (CK_(i+1), MK_i) = HKDF(CK_i, "msg", i)  (§3.4)
        """
        i = self.msg_index
        mk = hkdf(self._ck, info=_INFO_MSG + i.to_bytes(4, "little"),
                  length=length)
        self._ck = hkdf(self._ck, info=_INFO_CHAIN + i.to_bytes(4, "little"))
        self.msg_index += 1
        return mk

    def message_keys(self, count: int, length: int = 32) -> list[bytes]:
        return [self.next_message_key(length) for _ in range(count)]

    def __repr__(self) -> str:  # never leak the chain key itself
        return f"<Chain epoch={self.epoch} msg_index={self.msg_index}>"
