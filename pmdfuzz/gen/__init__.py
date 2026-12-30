"""Packet generators: header builders, templates, seed corpora, pcap I/O.

The mbuf lengths a template declares follow the hinic3 PMD's conventions;
see :mod:`pmdfuzz.gen.templates` for what ``l2_len`` means for tunnels.
"""

from . import packet
from .packet import FrameInfo, parse_frame, prepare_offload, verify_frame
from .pcap import pkt_from_frame, read_pcap, write_pcap
from .seeds import build_seed_corpus, write_seeds
from .templates import (TEMPLATES, Template, UnsupportedTemplate, build_pkt,
                        port_cfg_for, set_eth_addresses, templates_for)

__all__ = [
    "packet", "FrameInfo", "parse_frame", "prepare_offload", "verify_frame",
    "read_pcap", "write_pcap", "pkt_from_frame",
    "build_seed_corpus", "write_seeds",
    "TEMPLATES", "Template", "UnsupportedTemplate", "build_pkt", "port_cfg_for",
    "set_eth_addresses", "templates_for",
]
