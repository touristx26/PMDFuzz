"""A corpus directory: cases appended as JSON lines with a little metadata.

``cases.jsonl`` holds one object per line: the case in the lossless form of
``pmdfuzz.store.caseio`` plus ``reason``, ``added`` and ``energy``. Appending
never rewrites the file, so a campaign can add to a corpus while another
process reads it.
"""

from __future__ import annotations

import json
import os
import threading
import time

from ..model import Case
from . import caseio

FILE_NAME = "cases.jsonl"


class Corpus:
    def __init__(self, directory):
        self.directory = os.path.abspath(str(directory))
        os.makedirs(self.directory, exist_ok=True)
        self.path = os.path.join(self.directory, FILE_NAME)
        self._lock = threading.Lock()
        self._entries: dict[int, dict] | None = None

    def _load(self) -> dict[int, dict]:
        entries: dict[int, dict] = {}
        if not os.path.exists(self.path):
            return entries
        with open(self.path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    continue            # a torn last line from a killed writer
                if isinstance(entry, dict) and "case" in entry:
                    entries[int(entry.get("case_id", -1))] = entry
        return entries

    def _ensure(self) -> dict[int, dict]:
        if self._entries is None:
            self._entries = self._load()
        return self._entries

    def add(self, case: Case, reason: str) -> str:
        """Append a case unless its id is already there; returns the id."""
        with self._lock:
            entries = self._ensure()
            if case.case_id in entries:
                return str(case.case_id)
            entry = {
                "case_id": case.case_id,
                "reason": reason,
                "added": time.time(),
                "energy": 1.0,
                "case": caseio.to_dict(case),
            }
            needs_newline = False
            if os.path.exists(self.path) and os.path.getsize(self.path) > 0:
                with open(self.path, "rb") as fh:
                    fh.seek(-1, os.SEEK_END)
                    needs_newline = fh.read(1) != b"\n"
            with open(self.path, "a", encoding="utf-8") as fh:
                if needs_newline:       # the previous writer died mid-line
                    fh.write("\n")
                fh.write(json.dumps(entry, sort_keys=True, default=str) + "\n")
            entries[case.case_id] = entry
            return str(case.case_id)

    def load_all(self) -> list[Case]:
        with self._lock:
            entries = list(self._ensure().values())
        return [caseio.from_dict(e["case"]) for e in entries]

    def sample(self, rng, n: int) -> list[Case]:
        """Up to ``n`` distinct cases, chosen with probability ∝ energy.

        Weighted sampling without replacement (Efraimidis and Spirakis): each
        case gets the key ``u ** (1 / energy)`` and the largest keys win, so
        the result never repeats a case and never returns fewer than asked
        for while the corpus is large enough.
        """
        with self._lock:
            entries = list(self._ensure().values())
        if not entries or n <= 0:
            return []
        keyed = []
        for entry in entries:
            energy = max(float(entry.get("energy", 1.0)), 1e-9)
            keyed.append((rng.random() ** (1.0 / energy), entry))
        keyed.sort(key=lambda pair: pair[0], reverse=True)
        return [caseio.from_dict(entry["case"]) for _key, entry in keyed[:n]]

    def set_energy(self, case_id: int, energy: float) -> None:
        """Change how often a case is sampled (in memory; not written back)."""
        with self._lock:
            entry = self._ensure().get(int(case_id))
            if entry is not None:
                entry["energy"] = float(energy)

    def entries(self) -> list[dict]:
        """Metadata of every case, without decoding the cases themselves."""
        with self._lock:
            return [{"case_id": int(e["case_id"]), "reason": e.get("reason", ""),
                     "added": e.get("added", 0.0), "energy": e.get("energy", 1.0)}
                    for e in self._ensure().values()]

    def stats(self) -> dict:
        with self._lock:
            entries = list(self._ensure().values())
        by_reason: dict[str, int] = {}
        for entry in entries:
            reason = str(entry.get("reason", ""))
            by_reason[reason] = by_reason.get(reason, 0) + 1
        return {"cases": len(entries), "by_reason": by_reason}

    def __len__(self) -> int:
        with self._lock:
            return len(self._ensure())
