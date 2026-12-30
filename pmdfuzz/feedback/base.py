"""Feedback facade: one executed case in, one Observation out."""

from __future__ import annotations

from dataclasses import dataclass, field

from .. import proto as P
from ..abi import Abi
from .anomaly import AnomalyTracker
from .coverage import CoverageMap
from .selection import SeedSelector
from .shape import ShapeTracker

# How much each kind of news contributes to the novelty score.
W_COVERAGE = 1.0
W_ANOMALY = 3.0
W_SHAPE = 0.5


@dataclass
class Observation:
    """What one executed case revealed that the console had not seen before."""

    new_cov: dict[str, list[int]] = field(default_factory=dict)   # port -> new ids
    new_anomalies: list[str] = field(default_factory=list)        # new signatures
    new_shapes: int = 0
    #: (coverage, anomaly, shape) weights used by :attr:`novelty`
    weights: tuple = (W_COVERAGE, W_ANOMALY, W_SHAPE)

    @property
    def new_cov_count(self) -> int:
        return sum(len(ids) for ids in self.new_cov.values())

    @property
    def novelty(self) -> float:
        w_cov, w_anomaly, w_shape = self.weights
        return (w_cov * self.new_cov_count + w_anomaly * len(self.new_anomalies)
                + w_shape * self.new_shapes)

    @property
    def interesting(self) -> bool:
        return self.novelty > 0


class Feedback:
    """The four trackers plus the bookkeeping to keep them per port.

    ``observe`` takes an object shaped like ``pmdfuzz.sched.session.Outcome``
    (``tx`` result, ``rx`` mapping of port name to result) and updates every
    tracker with what the results carry.
    """

    def __init__(self, cov_size: int = P.COV_MAP_SIZE, abi: Abi | None = None,
                 weights: tuple | None = None):
        self.cov_size = cov_size
        self.abi = abi or Abi()
        #: how much each kind of news counts; None keeps the defaults above
        self.weights = tuple(weights) if weights else (W_COVERAGE, W_ANOMALY, W_SHAPE)
        self.coverage: dict[str, CoverageMap] = {}
        self.anomalies = AnomalyTracker()
        self.shapes = ShapeTracker(self.abi)
        self.selector = SeedSelector()

    def coverage_for(self, port: str) -> CoverageMap:
        cmap = self.coverage.get(port)
        if cmap is None:
            cmap = CoverageMap(self.cov_size)
            self.coverage[port] = cmap
        return cmap

    def results_of(self, outcome) -> dict[str, object]:
        """(port name -> result) for every result an outcome carries."""
        out: dict[str, object] = {}
        tx = getattr(outcome, "tx", None)
        if tx is not None:
            out[getattr(outcome, "tx_port", None) or "tx"] = tx
        for name, result in (getattr(outcome, "rx", None) or {}).items():
            out[name] = result
        return out

    def observe(self, outcome) -> Observation:
        obs = Observation(weights=self.weights)
        for port, result in self.results_of(outcome).items():
            if result is None:
                continue
            ids = list(getattr(result, "cov", None) or ())
            if ids:
                new = self.coverage_for(port).update(ids)
                if new:
                    obs.new_cov.setdefault(port, []).extend(new)
            anomalies = getattr(result, "anomalies", None) or ()
            if anomalies:
                obs.new_anomalies.extend(self.anomalies.observe(anomalies))
            for snap in getattr(result, "rx", None) or ():
                if self.shapes.observe(snap):
                    obs.new_shapes += 1
        return obs

    def total_edges(self) -> int:
        return sum(len(cmap) for cmap in self.coverage.values())

    def sync_bitmaps(self) -> dict[str, bytes]:
        """Per-port bitmaps to push to the workers with COV_SYNC."""
        return {port: cmap.to_bytes() for port, cmap in self.coverage.items()}
