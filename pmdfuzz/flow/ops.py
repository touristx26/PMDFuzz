"""Turning flow rules into case operations, and reading the results back."""

from __future__ import annotations

import struct

from .. import proto as P
from ..model import Op
from .model import FlowRule, to_blob


def to_ops(rule: FlowRule) -> list[Op]:
    """Operations that validate a rule and then create it.

    The create returns the flow handle as a little-endian u64 in its result;
    see :func:`handles_from`.
    """
    blob = to_blob(rule)
    return [Op(P.Opcode.FLOW_VALIDATE, blob), Op(P.Opcode.FLOW_CREATE, blob)]


def destroy_op(handle: int) -> Op:
    return Op(P.Opcode.FLOW_DESTROY, struct.pack("<Q", int(handle) & 0xFFFFFFFFFFFFFFFF))


def flush_op() -> Op:
    return Op(P.Opcode.FLOW_FLUSH)


def query_op(handle: int, action_type: int = 0) -> Op:
    return Op(P.Opcode.FLOW_QUERY, struct.pack("<QI", int(handle) & 0xFFFFFFFFFFFFFFFF,
                                              int(action_type)))


def handles_from(result) -> list[int]:
    """Flow handles created by a case result, in order.

    ``result`` is a worker result (``pmdfuzz.agent.client.CaseResult``): every
    op result with opcode FLOW_CREATE and status 0 carries a u64 handle.
    """
    out = []
    for op in getattr(result, "ops", None) or ():
        if int(op.opcode) == P.Opcode.FLOW_CREATE and int(op.status) == 0 \
                and len(op.data) >= 8:
            out.append(struct.unpack_from("<Q", op.data)[0])
    return out
