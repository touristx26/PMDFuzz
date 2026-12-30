"""Anomaly signatures: which kinds of anomaly have been seen, and how often."""

from __future__ import annotations

import re

_MAC = re.compile(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}")
_HEX = re.compile(r"0x[0-9a-fA-F]+")
# decimal numbers and two-digit byte values alike: a value that changes
# from run to run must not change the signature, whatever its notation
_NUM = re.compile(r"\b(?:[0-9a-fA-F]{2}|\d+)\b")
_MAX_TEXT = 160


def normalize_text(text: str) -> str:
    """Replace values that vary from run to run, so equal bugs look equal.

    MAC addresses, hex numbers, byte values and decimal numbers all become
    the same placeholder and whitespace is collapsed. The first ``_MAX_TEXT`` characters are kept.
    """
    t = _MAC.sub("<mac>", str(text))
    t = _HEX.sub("<hex>", t)
    t = _NUM.sub("<n>", t)
    return " ".join(t.split())[:_MAX_TEXT]


def signature(code: int, text: str) -> str:
    """Stable identity of an anomaly: its code plus its normalized text."""
    return f"{int(code)}:{normalize_text(text)}"


class AnomalyTracker:
    """Counts anomaly signatures; reports the ones seen for the first time."""

    def __init__(self):
        self._counts: dict[str, int] = {}

    def observe(self, anomalies) -> list[str]:
        """Record anomalies (objects with ``code`` and ``text``).

        Returns the signatures that were not seen before, in order.
        """
        new: list[str] = []
        for anomaly in anomalies:
            sig = signature(anomaly.code, anomaly.text)
            if sig not in self._counts:
                new.append(sig)
            self._counts[sig] = self._counts.get(sig, 0) + 1
        return new

    def count(self, sig: str) -> int:
        return self._counts.get(sig, 0)

    def signatures(self) -> list[str]:
        return list(self._counts)

    def __len__(self) -> int:
        return len(self._counts)
