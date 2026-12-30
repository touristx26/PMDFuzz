"""Seed corpus: valid cases a campaign starts from.

Every seed is a single template laid out in one of several segment shapes,
with a port configuration that makes it a legitimate thing to send. The
mutators take it from there.
"""

from __future__ import annotations

import os
import random

from .. import proto as P
from ..model import Case, PortCaps, TxSpec, next_case_id, serialize
from . import templates as T

#: segment layouts, most useful first
SHAPES = ("single", "split", "many", "zero", "tail-zero", "tiny-first")

_DESC_VARIANTS = (1024, 512, 256, 2048)


def _shapes_for(index: int) -> tuple:
    """Every template gets the common shapes; the others rotate so that the
    corpus stays a reasonable size."""
    shapes = ["single", "split", "many"]
    if index % 2 == 0:
        shapes.append("zero")
    if index % 3 == 0:
        shapes.append("tail-zero")
    if index % 5 == 0:
        shapes.append("tiny-first")
    return tuple(shapes)


def _case(pkts, cfg, name: str, **prov) -> Case:
    provenance = {"origin": "seed"}
    provenance.update(prov)
    return Case(case_id=next_case_id(), cfg=cfg, pkts=tuple(pkts),
                role=P.Role.TX, tx=TxSpec(), name=name, provenance=provenance)


def build_seed_corpus(caps: PortCaps | None = None, profile=None,
                      seed: int = 1, shapes=SHAPES) -> list:
    """Valid single-packet cases across templates and segment shapes.

    ``caps`` and ``profile`` restrict the templates to what a PMD supports
    (see :func:`pmdfuzz.gen.templates.templates_for`). The corpus is
    deterministic for a given ``seed``.
    """
    rng = random.Random(seed)
    templates = T.templates_for(caps, profile)
    wanted = set(shapes) if shapes else set(SHAPES)
    cases = []
    for index, t in enumerate(templates):
        for shape in _shapes_for(index):
            if shape not in wanted:
                continue
            pkt = T.build_pkt(t, rng, caps=caps, profile=profile, segs=shape)
            cases.append(_case((pkt,), T.port_cfg_for(pkt, caps),
                               f"{t.name}/{shape}", template=t.name, shape=shape,
                               seed=seed))
    # descriptor-count variants: same packet, a different queue geometry
    for index, t in enumerate(templates):
        if index % 4:
            continue
        pkt = T.build_pkt(t, rng, caps=caps, profile=profile, segs="split")
        desc = _DESC_VARIANTS[index % len(_DESC_VARIANTS)]
        cfg = T.port_cfg_for(pkt, caps).with_(
            nb_rx_desc=desc, nb_tx_desc=desc,
            rx_free_thresh=min(32, desc - 2), tx_free_thresh=min(32, desc - 2),
            tx_rs_thresh=min(32, desc - 2))
        cases.append(_case((pkt,), cfg, f"{t.name}/split/desc{desc}",
                           template=t.name, shape="split", variant="desc",
                           desc=desc, seed=seed))
    # bursts: several packets of one template in a single case
    for index, t in enumerate(templates):
        if index % 6:
            continue
        pkts = tuple(T.build_pkt(t, rng, caps=caps, profile=profile, segs="single")
                     for _ in range(4))
        cases.append(_case(pkts, T.port_cfg_for(pkts[0], caps), f"{t.name}/burst4",
                           template=t.name, shape="single", variant="burst",
                           seed=seed))
    return cases


def write_seeds(directory, cases) -> list:
    """Write cases as JSON files named after the case; returns the paths."""
    os.makedirs(directory, exist_ok=True)
    paths = []
    for case in cases:
        name = (case.name or f"case-{case.case_id}").replace("/", "_")
        path = os.path.join(directory, f"{name}.json")
        serialize.save(path, case)
        paths.append(path)
    return paths
