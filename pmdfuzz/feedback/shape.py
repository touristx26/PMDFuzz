"""Shapes of received mbufs: a coarse fingerprint of what the RX path produced."""

from __future__ import annotations

from ..abi import Abi


def _bucket(value: int, edges) -> int:
    """Index of the first edge greater than ``value`` (0 when value < edges[0])."""
    for i, edge in enumerate(edges):
        if value < edge:
            return i
    return len(edges)


def shape_of(snap, abi: Abi | None = None) -> tuple:
    """Fingerprint of one RX snapshot.

    Offload flags by name, the segment count in classes, and the declared
    header and packet lengths in buckets. Two snapshots with the same shape
    exercised the same code paths in the RX function.
    """
    abi = abi or Abi()
    meta = snap.meta
    n_segs = len(getattr(snap, "segs", ()) or ()) or int(getattr(meta, "nb_segs", 1) or 1)
    return (
        tuple(sorted(abi.names("mbuf_rx", int(getattr(meta, "ol_flags", 0))))),
        _bucket(n_segs, (2, 5, 17, 38)),
        _bucket(int(getattr(meta, "l2_len", 0)), (1, 15, 19, 23)),
        _bucket(int(getattr(meta, "l3_len", 0)), (1, 21, 41, 61)),
        _bucket(int(getattr(meta, "l4_len", 0)), (1, 9, 13, 21)),
        _bucket(int(getattr(meta, "pkt_len", 0)), (1, 61, 65, 128, 1501, 9001, 65536)),
        int(getattr(meta, "vlan_tci", 0)) != 0,
    )


class ShapeTracker:
    """Remembers RX mbuf shapes; says whether a snapshot's shape is new."""

    def __init__(self, abi: Abi | None = None):
        self.abi = abi or Abi()
        self._seen: dict[tuple, int] = {}

    def observe(self, snap) -> bool:
        """Record the snapshot's shape; True when it was not seen before."""
        shape = shape_of(snap, self.abi)
        if shape in self._seen:
            self._seen[shape] += 1
            return False
        self._seen[shape] = 1
        return True

    def count(self, shape: tuple) -> int:
        return self._seen.get(shape, 0)

    def shapes(self) -> list[tuple]:
        return list(self._seen)

    def __len__(self) -> int:
        return len(self._seen)
