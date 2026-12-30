"""Feedback: what the console learns from each executed case.

Four independent trackers, plus :class:`Feedback`, which bundles them and
turns one executed case into an :class:`Observation` with a novelty score:

- :class:`CoverageMap` — coverage ids (edges) seen so far, one per port
- :class:`AnomalyTracker` — anomaly signatures seen so far
- :class:`ShapeTracker` — shapes of received mbufs seen so far
- :class:`SeedSelector` — which cases to mutate next (energy based)

None of this knows about the wire protocol beyond ``COV_MAP_SIZE``.
"""

from .anomaly import AnomalyTracker, normalize_text
from .base import Feedback, Observation
from .coverage import CoverageMap
from .selection import SeedSelector
from .shape import ShapeTracker, shape_of

__all__ = [
    "AnomalyTracker", "normalize_text",
    "Feedback", "Observation",
    "CoverageMap",
    "SeedSelector",
    "ShapeTracker", "shape_of",
]
