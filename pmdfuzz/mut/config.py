"""Mutators for the port configuration.

Queue depth, MTU and free thresholds are pushed to the limits the PMD
checks (hinic3: depth 128..16384 as powers of two, MTU 256..9600, free
thresholds below depth - 1), and offload sets are toggled between supported,
unsupported and empty. Configuration changes are what makes a campaign
exercise the reconfiguration paths, not only the fast path.
"""

from __future__ import annotations

from .. import proto as P
from ..model import Case
from .base import MutContext, Mutator, boundary, pick, with_cfg


def _single_bit_names(table: dict) -> list:
    return [n for n, v in table.items() if v and v & (v - 1) == 0]


def _tx_names(ctx: MutContext) -> list:
    if ctx.caps is not None and ctx.caps.tx_offload_capa:
        return [n for n in ctx.abi.names("tx_offload", ctx.caps.tx_offload_capa)
                if not n.startswith("bit")]
    return _single_bit_names(ctx.abi.tx_offload)


def _rx_names(ctx: MutContext) -> list:
    if ctx.caps is not None and ctx.caps.rx_offload_capa:
        return [n for n in ctx.abi.names("rx_offload", ctx.caps.rx_offload_capa)
                if not n.startswith("bit")]
    return _single_bit_names(ctx.abi.rx_offload)


class OffloadToggle(Mutator):
    """Switch one TX or RX offload, or replace the whole set."""

    name = "offload_toggle"
    weight = 2.0

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        cfg = case.cfg
        mode = ctx.rng.choice(("tx_one", "tx_one", "rx_one", "tx_clear", "tx_random",
                               "rx_random", "tx_unsupported"))
        if mode == "tx_one":
            names = _tx_names(ctx)
            if not names:
                return case
            name = ctx.rng.choice(names)
            bit = ctx.abi.tx_offload[name]
            cfg = cfg.with_(tx_offloads=cfg.tx_offloads ^ bit)
            what = f"tx offload {name} toggled"
        elif mode == "rx_one":
            names = _rx_names(ctx)
            if not names:
                return case
            name = ctx.rng.choice(names)
            bit = ctx.abi.rx_offload[name]
            cfg = cfg.with_(rx_offloads=cfg.rx_offloads ^ bit)
            what = f"rx offload {name} toggled"
        elif mode == "tx_clear":
            cfg = cfg.with_(tx_offloads=0)
            what = "all tx offloads off"
        elif mode == "tx_random":
            names = _tx_names(ctx)
            chosen = [n for n in names if ctx.rng.random() < 0.5]
            cfg = cfg.with_(tx_offloads=ctx.abi.mask("tx_offload", chosen))
            what = f"tx offloads: {' '.join(chosen) or 'none'}"
        elif mode == "rx_random":
            names = _rx_names(ctx)
            chosen = [n for n in names if ctx.rng.random() < 0.5]
            cfg = cfg.with_(rx_offloads=ctx.abi.mask("rx_offload", chosen))
            what = f"rx offloads: {' '.join(chosen) or 'none'}"
        else:
            if ctx.caps is None or not ctx.caps.tx_offload_capa:
                return case
            missing = [n for n in _single_bit_names(ctx.abi.tx_offload)
                       if not (ctx.caps.tx_offload_capa & ctx.abi.tx_offload[n])]
            if not missing:
                return case
            name = ctx.rng.choice(missing)
            cfg = cfg.with_(tx_offloads=cfg.tx_offloads | ctx.abi.tx_offload[name])
            what = f"unsupported tx offload {name} requested"
        return self.done(case.with_(cfg=cfg), what)


class Mtu(Mutator):
    """Move the MTU to a limit or just beyond it."""

    name = "mtu"
    weight = 1.5

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        value = max(0, boundary(ctx, ctx.profile.mtu, case.cfg.mtu, 10000))
        return self.done(with_cfg(case, mtu=value), f"mtu {case.cfg.mtu}->{value}")


class QueueDepth(Mutator):
    """Change the RX and/or TX descriptor count."""

    name = "queue_depth"
    weight = 1.5

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        which = ctx.rng.choice(("nb_rx_desc", "nb_tx_desc", "both"))
        value = pick(ctx, ctx.profile.desc, 1024)
        if ctx.rng.random() < 0.2:
            value += ctx.rng.choice((-1, 1))
        value = max(0, value) & 0xFFFF
        cfg = case.cfg
        if which in ("nb_rx_desc", "both"):
            cfg = cfg.with_(nb_rx_desc=value)
        if which in ("nb_tx_desc", "both"):
            cfg = cfg.with_(nb_tx_desc=value)
        return self.done(case.with_(cfg=cfg), f"{which} {value}")


class Threshold(Mutator):
    """Move a free threshold, often to depth - 1 or depth."""

    name = "threshold"
    weight = 1.5

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        field = ctx.rng.choice(("rx_free_thresh", "tx_free_thresh", "tx_rs_thresh"))
        depth = case.cfg.nb_rx_desc if field == "rx_free_thresh" else case.cfg.nb_tx_desc
        r = ctx.rng.random()
        if r < 0.5:
            value = pick(ctx, ctx.profile.thresh, 32)
        elif r < 0.85:
            value = depth + ctx.rng.choice((-2, -1, 0, 1, 2))
        else:
            value = ctx.rng.randrange(0, 65536)
        value = max(0, value) & 0xFFFF
        return self.done(with_cfg(case, **{field: value}),
                         f"{field} {getattr(case.cfg, field)}->{value}")


class QueueCount(Mutator):
    """Change the number of RX or TX queues."""

    name = "queue_count"
    weight = 1.0

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        field = ctx.rng.choice(("nb_rx_q", "nb_tx_q"))
        cap = 8
        if ctx.caps is not None:
            cap = max(1, ctx.caps.max_rx_queues if field == "nb_rx_q"
                      else ctx.caps.max_tx_queues)
        value = ctx.rng.choice((0, 1, 1, 2, 4, cap, cap + 1, 65535)) & 0xFFFF
        return self.done(with_cfg(case, **{field: value}),
                         f"{field} {getattr(case.cfg, field)}->{value}")


class RxOffloadSet(Mutator):
    """Replace the RX offload set with a random subset."""

    name = "rx_offloads"
    weight = 1.0

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        names = _rx_names(ctx)
        if not names:
            return case
        chosen = [n for n in names if ctx.rng.random() < 0.5]
        return self.done(with_cfg(case, rx_offloads=ctx.abi.mask("rx_offload", chosen)),
                         f"rx offloads: {' '.join(chosen) or 'none'}")


class RssHf(Mutator):
    """Change the RSS hash types."""

    name = "rss_hf"
    weight = 0.7

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if ctx.caps is not None and ctx.caps.rss_offload_capa:
            base = ctx.caps.rss_offload_capa
        else:
            base = ctx.abi.mask("rss", getattr(ctx.profile, "rss_types", ()))
        mask = 0
        for bit in range(64):
            if base & (1 << bit) and ctx.rng.random() < 0.5:
                mask |= 1 << bit
        if ctx.rng.random() < 0.2:
            mask |= 1 << ctx.rng.randrange(64)       # a bit the PMD does not have
        return self.done(with_cfg(case, rss_hf=mask & 0xFFFFFFFF), f"rss_hf {mask:#x}")


class LroSize(Mutator):
    """Change ``max_lro_pkt_size``; with LRO on and scatter off the PMD
    compares it against the first receive buffer."""

    name = "lro_size"
    weight = 0.7

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        cap = ctx.caps.max_lro_pkt_size if ctx.caps else 65536
        value = ctx.rng.choice((0, 1, 60, 61, 1024, 1025, 2048, 4096, cap, cap + 1,
                                0xFFFFFFFF))
        return self.done(with_cfg(case, max_lro_pkt_size=value & 0xFFFFFFFF),
                         f"max_lro_pkt_size {value}")


class Lpbk(Mutator):
    """Change the loopback mode field."""

    name = "lpbk"
    weight = 0.3

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        value = ctx.rng.choice((0, 1, 2, 3, 255))
        return self.done(with_cfg(case, lpbk_mode=value), f"lpbk_mode {value}")


class VlanConf(Mutator):
    """Change the port VLAN id and inner TPID."""

    name = "vlan_conf"
    weight = 0.5

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        if ctx.rng.random() < 0.5:
            value = ctx.rng.choice((0, 1, 100, 4094, 4095, 65535))
            return self.done(with_cfg(case, pvid=value), f"pvid {value}")
        value = ctx.rng.choice((0x8100, 0x88A8, 0x9100, 0x0000, 0xFFFF))
        return self.done(with_cfg(case, inner_vlan_tpid=value),
                         f"inner_vlan_tpid {value:#x}")


class Reconfig(Mutator):
    """Ask for a forced reconfigure, a fresh mbuf pool, or both."""

    name = "reconfig"
    weight = 0.5

    def mutate(self, case: Case, ctx: MutContext) -> Case:
        flags = ctx.rng.choice((P.CFG_F_FORCE, P.CFG_F_NEW_POOL,
                                P.CFG_F_FORCE | P.CFG_F_NEW_POOL))
        return self.done(with_cfg(case, flags=case.cfg.flags | flags),
                         f"cfg flags {flags:#x}")


CONFIG_MUTATORS = [OffloadToggle(), Mtu(), QueueDepth(), Threshold(), QueueCount(),
                   RxOffloadSet(), RssHf(), LroSize(), Lpbk(), VlanConf(), Reconfig()]
