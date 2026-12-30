"""Which cases to mutate next."""

from __future__ import annotations


class SeedSelector:
    """Energy based choice among the cases worth mutating.

    A case enters with an energy equal to its novelty (how much new it
    revealed). Every time a case is picked its weight drops, so cases that
    stop producing anything new fade out while fresh ones get used.
    """

    def __init__(self, max_size: int = 4096):
        self.max_size = max(1, int(max_size))
        self._cases: dict[int, object] = {}
        self._energy: dict[int, float] = {}
        self._picked: dict[int, int] = {}

    def add(self, case, novelty: float) -> None:
        """Offer a case. ``novelty <= 0`` means "nothing new", and is ignored."""
        novelty = float(novelty)
        if novelty <= 0:
            return
        cid = case.case_id
        self._cases[cid] = case
        self._energy[cid] = novelty
        self._picked.setdefault(cid, 0)
        while len(self._cases) > self.max_size:
            oldest = next(iter(self._cases))
            self._forget(oldest)

    def pick(self, rng):
        """Choose a case at random, weighted by energy / (1 + times picked)."""
        if not self._cases:
            return None
        ids = list(self._cases)
        weights = [self._energy[i] / (1.0 + self._picked[i]) for i in ids]
        chosen = rng.choices(ids, weights=weights, k=1)[0]
        self._picked[chosen] += 1
        return self._cases[chosen]

    def energy(self, case_id: int) -> float:
        return self._energy.get(case_id, 0.0)

    def times_picked(self, case_id: int) -> int:
        return self._picked.get(case_id, 0)

    def cases(self) -> list:
        return list(self._cases.values())

    def _forget(self, case_id: int) -> None:
        self._cases.pop(case_id, None)
        self._energy.pop(case_id, None)
        self._picked.pop(case_id, None)

    def __len__(self) -> int:
        return len(self._cases)

    def __contains__(self, case_id: int) -> bool:
        return case_id in self._cases
