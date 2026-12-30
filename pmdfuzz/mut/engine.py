"""The mutation engine: stack a few mutators on a case, reproducibly.

The engine owns the random generator. Everything a mutator does goes through
``ctx.rng``, so the same seed and the same sequence of calls always produce
the same cases. The case that comes out carries a new id and a provenance
record naming its parent, the mutators that changed something and what they
did.
"""

from __future__ import annotations

import random

from ..model import Case, next_case_id
from .base import MutContext
from .bytes import BYTES_MUTATORS
from .config import CONFIG_MUTATORS
from .meta import META_MUTATORS
from .profiles import get_profile
from .seq import SEQ_MUTATORS
from .topo import TOPO_MUTATORS

#: how many provenance steps a case keeps
MAX_STEPS = 32

#: the mutators that change packets: they have nothing to do on a case that
#: only carries hardware descriptors (an injected receive)
_PACKET_MUTATORS = tuple(META_MUTATORS) + tuple(TOPO_MUTATORS) + tuple(BYTES_MUTATORS)


def default_mutators() -> list:
    """Every mutator, metadata first: most findings start in the metadata."""
    return (list(META_MUTATORS) + list(TOPO_MUTATORS) + list(BYTES_MUTATORS)
            + list(CONFIG_MUTATORS) + list(SEQ_MUTATORS))


def mock_mutators() -> list:
    """Every mutator plus those for the hardware descriptors of a mock port."""
    from .hw import HW_MUTATORS
    return default_mutators() + list(HW_MUTATORS)


def _needs(mutator) -> str:
    needs = getattr(mutator, "needs", None)
    if needs is None:
        return "packets" if any(mutator is m for m in _PACKET_MUTATORS) else "any"
    return needs


def applicable(mutator, case: Case) -> bool:
    """True when ``mutator`` has something to work on in ``case``."""
    needs = _needs(mutator)
    if needs == "packets":
        return bool(case.pkts)
    if needs == "hw":
        return bool(case.hw)
    return True


class MutationEngine:
    """Weighted, reproducible stacking of mutators."""

    def __init__(self, seed: int, profile=None, mutators: list | None = None):
        self.seed = int(seed)
        self.rng = random.Random(self.seed)
        self.profile = profile if profile is not None else get_profile(None)
        self.mutators = list(mutators) if mutators is not None else default_mutators()
        if not self.mutators:
            raise ValueError("the engine needs at least one mutator")
        weights = [max(0.0, float(getattr(m, "weight", 1.0))) for m in self.mutators]
        self._weights = weights if any(weights) else [1.0] * len(self.mutators)
        self.generation = 0

    def pick(self, k: int, case: Case | None = None) -> list:
        """``k`` distinct mutators, chosen by weight.

        With ``case`` only the mutators that apply to it are considered: a
        case without packets gets no packet mutator, a case without hardware
        descriptors no descriptor mutator. For a case with packets and no
        descriptors this is every mutator, as before.
        """
        pool = [(m, w) for m, w in zip(self.mutators, self._weights)
                if case is None or applicable(m, case)]
        chosen = []
        for _ in range(min(k, len(pool))):
            r = self.rng.uniform(0, sum(w for _m, w in pool))
            idx = len(pool) - 1
            for i, (_m, w) in enumerate(pool):
                r -= w
                if r <= 0:
                    idx = i
                    break
            chosen.append(pool.pop(idx)[0])
        return chosen

    def mutate(self, case: Case, caps=None, k: int | None = None,
               form: str | None = None) -> Case:
        """A new case derived from ``case`` by 1 to 3 mutators.

        ``k`` fixes the number of mutators; without it the engine picks 1, 2
        or 3 with probabilities 0.5, 0.3 and 0.2. ``form`` names the layout
        of the completion entries of a mock port. ``case`` itself is not
        changed.
        """
        if k is None:
            r = self.rng.random()
            k = 1 if r < 0.5 else 2 if r < 0.8 else 3
        k = max(1, min(int(k), len(self.mutators)))
        ctx = MutContext(rng=self.rng, caps=caps, profile=self.profile, form=form)
        out = case
        applied = []
        for mutator in self.pick(k, out):
            before = len(out.provenance.get("steps", ()))
            out = mutator.mutate(out, ctx)
            if len(out.provenance.get("steps", ())) > before:
                applied.append(mutator.name)
        prov = dict(out.provenance)
        prov["origin"] = "mutation"
        prov["parent"] = case.case_id
        prov["seed"] = self.seed
        prov["mutators"] = applied
        prov["generation"] = self.generation + 1
        prov["steps"] = list(prov.get("steps", ()))[-MAX_STEPS:]
        self.generation += 1
        return out.with_(case_id=next_case_id(), provenance=prov)
