"""Window scheduling: match key supply to message volume, never reuse. (§9)

Re-observing an already-used window is key reuse — fatal to one-time pads
(§6.2 [2]). The ledger is the guardrail: every window consumed by either
party checks in here before observation, and `next_window` hands out fresh
time. Keep the ledger with the same hygiene as a private key.
"""

from __future__ import annotations

import json
import os
import time

from .source import Window


class WindowLedger:
    def __init__(self, path: str):
        self.path = path
        self._used: list[str] = []
        if os.path.exists(path):
            with open(path) as f:
                self._used = json.load(f).get("used", [])

    def _save(self) -> None:
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"used": self._used}, f)
        os.replace(tmp, self.path)          # atomic: a torn write must not
                                            # resurrect a spent window

    def is_used(self, w: Window) -> bool:
        return w.canon().hex() in self._used

    def claim(self, w: Window) -> None:
        """Atomically reserve the window. Raises on reuse — no second use."""
        if self.is_used(w):
            raise ValueError(
                f"window {w.source_id}@{w.epoch}:{w.start_utc} already spent")
        self._used.append(w.canon().hex())
        self._save()

    def used_count(self) -> int:
        return len(self._used)


def next_window(source_id: str, epoch: int, n_pulses: int,
                spacing_s: int = 3600, decimate: int = 16,
                start_utc: int | None = None) -> Window:
    """The first future window for this epoch. `now` by default, so the two
    parties must call within `spacing_s` of each other — or better, carry the
    start_utc in a sealed schedule."""
    t0 = int(time.time()) if start_utc is None else start_utc
    return Window(source_id=source_id, epoch=epoch,
                  start_utc=t0 + spacing_s * epoch,
                  n_pulses=n_pulses, decimate=decimate)


def schedule(source_id: str, epochs: range, n_pulses: int,
             start_utc: int, spacing_s: int = 3600,
             decimate: int = 16) -> list[Window]:
    """A whole observing campaign (e.g. epochs 0..31, one window/hour)."""
    return [Window(source_id, e, start_utc + spacing_s * e, n_pulses,
                   decimate) for e in epochs]
