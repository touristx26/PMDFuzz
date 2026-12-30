"""INJECT cases for the mock backend: completion entries wrapped in a case.

The mock worker has no wire. Its receive path is exercised by ``INJECT``
cases, which carry the completion entries the device would have written
(``pmdfuzz.mock.gen``) as ``case.hw``. This module turns those entries into
cases a campaign can start from.
"""

from __future__ import annotations

import random

from .. import proto as P
from ..abi import Abi
from ..model import Case, PortCaps, PortCfg, next_case_id
from . import cqe as C
from . import gen as G

#: entries per case; a short list keeps a finding readable
MAX_ENTRIES = 64

#: checksum-status entries per seed case (the ring layout has 1032 of them)
CHECKSUM_PER_CASE = 16


def rx_buf_len(caps: PortCaps | None) -> int:
    """What the receive function may put into one buffer: data room minus headroom."""
    if caps is not None:
        room = int(getattr(caps, "data_room_size", 0) or 0)
        headroom = int(getattr(caps, "headroom", 0) or 0)
        if room > headroom > 0:
            return room - headroom
    return G.DEFAULT_BUF_LEN


def inject_case(entries, *, fill=None, cfg: PortCfg | None = None, name: str = "inject",
                hw_flags: int = 0) -> Case:
    """One INJECT case holding ``entries`` (and an optional buffer fill pattern)."""
    hw = tuple(entries)[:MAX_ENTRIES]
    if fill is not None:
        hw = hw + (fill,)
    return Case(case_id=next_case_id(), cfg=cfg or PortCfg(), pkts=(), hw=hw,
                role=P.Role.INJECT, hw_flags=hw_flags, name=name,
                provenance={"origin": "seed", "kind": "inject"})


def inject_seeds(form: str = C.FORM_SEPARATE, caps: PortCaps | None = None,
                 seed: int = 1) -> list:
    """Seed cases for the receive path of a mock port in one entry layout.

    Well-formed entries, every named edge entry of the layout on its own (with
    the port configuration its category needs: scatter for the entries that
    span several buffers, LRO for the coalesced ones), entries without the
    owner bit, and a few edge entries written verbatim.
    """
    rng = random.Random(seed)
    abi = caps.abi if caps is not None else Abi()
    scatter = abi.rx_offload.get("SCATTER", 0)
    lro = abi.rx_offload.get("TCP_LRO", 0)
    if caps is not None:
        scatter &= caps.rx_offload_capa
        lro &= caps.rx_offload_capa
    buf_len = rx_buf_len(caps)
    lro_cfg = PortCfg(rx_offloads=scatter | lro, max_lro_pkt_size=65536)
    cases = []

    for i in range(4):
        cases.append(inject_case(G.random_valid(form, 4, rng), fill=G.fill(),
                                 name=f"inject/valid{i}"))

    table = G.boundary_table(form, buf_len, rng)
    checksum: list = []
    for name, hw in table:
        if name.startswith("csum_"):
            # one entry per checksum status; a thousand of them in the ring
            # layout, so they share cases of sixteen
            checksum.append(hw)
            if len(checksum) == CHECKSUM_PER_CASE:
                cases.append(inject_case(checksum, fill=G.fill(),
                                         name=f"inject/csum{len(cases)}"))
                checksum = []
            continue
        cfg = PortCfg()
        if name.startswith("scatter_"):
            cfg = cfg.with_(rx_offloads=scatter)
        elif name.startswith("lro_"):
            cfg = lro_cfg
        cases.append(inject_case([hw], fill=G.fill(), cfg=cfg, name=f"inject/{name}"))
    if checksum:
        cases.append(inject_case(checksum, fill=G.fill(), name=f"inject/csum{len(cases)}"))

    cases.append(inject_case(G.not_done(form, 3), name="inject/not_done"))

    for name, hw in rng.sample(table, min(8, len(table))):
        cases.append(inject_case([hw], fill=G.fill(), name=f"inject/verbatim/{name}",
                                 hw_flags=P.HW_F_VERBATIM))
    return cases
