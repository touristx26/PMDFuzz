"""Coverage bookkeeping: the set of edges (ids) seen so far."""

from __future__ import annotations

from .. import proto as P


class CoverageMap:
    """A set of coverage ids stored as one byte per id.

    The worker reports new ids per case; the console keeps, per port, every id
    it has ever seen so that it can tell the worker which ids are new and so
    that a restarted worker starts from the same knowledge. Ids outside
    ``0..size-1`` are kept in a side set instead of being dropped.
    """

    def __init__(self, size: int = P.COV_MAP_SIZE):
        size = int(size)
        if size <= 0:
            raise ValueError("coverage map size must be positive")
        self.size = size
        self._map = bytearray(size)
        self._count = 0
        self._overflow: set[int] = set()

    def update(self, ids) -> list[int]:
        """Add ids; return those that were not present before."""
        new: list[int] = []
        for raw in ids:
            i = int(raw)
            if 0 <= i < self.size:
                if not self._map[i]:
                    self._map[i] = 1
                    self._count += 1
                    new.append(i)
            elif i not in self._overflow:
                self._overflow.add(i)
                new.append(i)
        return new

    def merge(self, bitmap: bytes) -> list[int]:
        """Add every id whose byte in ``bitmap`` is non-zero; return the new ones."""
        new: list[int] = []
        for i, value in enumerate(bitmap[:self.size]):
            if value and not self._map[i]:
                self._map[i] = 1
                self._count += 1
                new.append(i)
        return new

    def to_bytes(self) -> bytes:
        return bytes(self._map)

    @classmethod
    def from_bytes(cls, data: bytes) -> "CoverageMap":
        cmap = cls(max(len(data), 1))
        cmap.merge(data)
        return cmap

    def edges(self) -> set[int]:
        return {i for i, v in enumerate(self._map) if v} | set(self._overflow)

    def __contains__(self, i: int) -> bool:
        i = int(i)
        if 0 <= i < self.size:
            return bool(self._map[i])
        return i in self._overflow

    def __len__(self) -> int:
        return self._count + len(self._overflow)

    def clear(self) -> None:
        self._map = bytearray(self.size)
        self._count = 0
        self._overflow.clear()

    @property
    def density(self) -> float:
        return len(self) / self.size
