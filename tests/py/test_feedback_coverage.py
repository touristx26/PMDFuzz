"""Coverage bookkeeping."""

from __future__ import annotations

import pytest

from pmdfuzz import proto as P
from pmdfuzz.feedback import CoverageMap


def test_update_returns_only_new_ids():
    cmap = CoverageMap(64)
    assert cmap.update([1, 2, 3]) == [1, 2, 3]
    assert cmap.update([2, 3, 4]) == [4]
    assert cmap.update([]) == []
    assert len(cmap) == 4
    assert 1 in cmap and 4 in cmap and 5 not in cmap


def test_ids_outside_the_map_are_kept():
    cmap = CoverageMap(8)
    assert cmap.update([3, 8, 100, -1]) == [3, 8, 100, -1]
    assert cmap.update([100, -1, 8]) == []
    assert len(cmap) == 4
    assert 100 in cmap and -1 in cmap
    assert cmap.edges() == {3, 8, 100, -1}


def test_merge_bitmap():
    cmap = CoverageMap(16)
    cmap.update([1])
    bitmap = bytearray(16)
    bitmap[1] = 1          # already known
    bitmap[5] = 7          # any non-zero value counts
    bitmap[9] = 1
    assert cmap.merge(bytes(bitmap)) == [5, 9]
    assert cmap.merge(bytes(bitmap)) == []
    assert len(cmap) == 3


def test_merge_ignores_bytes_past_the_map_size():
    cmap = CoverageMap(4)
    assert cmap.merge(b"\x01\x01\x01\x01\x01\x01") == [0, 1, 2, 3]
    assert len(cmap) == 4


def test_bytes_round_trip():
    cmap = CoverageMap(32)
    cmap.update([0, 7, 31])
    data = cmap.to_bytes()
    assert len(data) == 32
    assert data[0] == 1 and data[7] == 1 and data[31] == 1 and data[1] == 0
    again = CoverageMap.from_bytes(data)
    assert again.edges() == {0, 7, 31} and len(again) == 3
    assert len(CoverageMap.from_bytes(b"")) == 0


def test_clear_and_density():
    cmap = CoverageMap(10)
    cmap.update(range(5))
    assert cmap.density == pytest.approx(0.5)
    cmap.clear()
    assert len(cmap) == 0 and cmap.edges() == set() and 0 not in cmap


def test_size_must_be_positive():
    with pytest.raises(ValueError):
        CoverageMap(0)
    with pytest.raises(ValueError):
        CoverageMap(-1)


def test_default_size_is_the_protocol_map():
    assert CoverageMap().size == P.COV_MAP_SIZE
