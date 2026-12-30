"""Lossless JSON form of a case, for the corpus, the database and bundles.

This is the storage spelling of ``pmdfuzz.model.serialize``: the same
name-based form, with unnamed flag bits written as ``bitN`` so that any case,
including a fuzzed one, round-trips exactly. Kept as its own module because
the store, the corpus and the crash bundles all speak it; the functions are
the serialize ones.
"""

from __future__ import annotations

import json

from ..model import serialize


def to_dict(case) -> dict:
    """A JSON-serializable dict that ``from_dict`` turns back into ``case``."""
    return serialize.case_to_dict(case)


def from_dict(d: dict):
    return serialize.case_from_dict(d)


def dumps(case, indent: int | None = None) -> str:
    return json.dumps(to_dict(case), sort_keys=True, indent=indent, default=str)


def loads(text: str):
    return from_dict(json.loads(text))


def save(path, case) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(dumps(case, indent=1))


def load(path):
    with open(path, encoding="utf-8") as fh:
        return loads(fh.read())
