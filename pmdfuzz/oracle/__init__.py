"""Oracles: deciding whether what happened is a bug.

- :mod:`wire` — reference model of the frames an mbuf should produce
- :mod:`diff` — comparison of sent against received, and receiver against receiver
- :mod:`rules` — anomalies to findings, and the metadata a receiver should report

Everything here is pure: no I/O, no agent connection. The campaign feeds it
results and gets :class:`Finding` objects back.
"""

from .diff import compare_rx_pair, compare_tx_rx
from .rules import (Finding, SEVERITIES, case_is_invalid, classify, crash_finding,
                    expected_rx_meta, findings_for_result, max_severity)
from .wire import (WireFrame, WirePrediction, crc32c, ipv4_checksum, l4_checksum,
                   parse_packet, predict_wire, predict_wire_ex, sctp_checksum)

__all__ = [
    "compare_rx_pair", "compare_tx_rx",
    "Finding", "SEVERITIES", "case_is_invalid", "classify", "crash_finding",
    "expected_rx_meta", "findings_for_result", "max_severity",
    "WireFrame", "WirePrediction", "crc32c", "ipv4_checksum", "l4_checksum",
    "parse_packet", "predict_wire", "predict_wire_ex", "sctp_checksum",
]
