"""Control-plane and mbuf-library operations carried by a case."""

from __future__ import annotations

import struct
from dataclasses import dataclass

from .. import proto as P

OPCODE_NAMES = {name: int(member) for name, member in P.Opcode.__members__.items()}
NAME_BY_OPCODE = {int(member): name for name, member in P.Opcode.__members__.items()}

#: how many bytes each scalar format writes
_FMT = {"u8": "<B", "u16": "<H", "u32": "<I", "u64": "<Q", "i32": "<i"}


@dataclass(frozen=True)
class Op:
    """One operation: an opcode plus its packed arguments."""

    opcode: int
    args: bytes = b""
    flags: int = 0

    @property
    def name(self) -> str:
        return NAME_BY_OPCODE.get(self.opcode, f"OP_{self.opcode}")


def op_code(opcode) -> int:
    """Accept either a short name ('MTU_SET') or a numeric opcode."""
    if isinstance(opcode, str):
        try:
            return OPCODE_NAMES[opcode]
        except KeyError:
            raise KeyError(f"unknown opcode {opcode!r}") from None
    return int(opcode)


def pack_args(*parts) -> bytes:
    """Pack positional arguments.

    Each part is an int (written as u32 unless it does not fit, then u64), a
    ``(fmt, value)`` pair with fmt in u8/u16/u32/u64/i32, ``bytes``, or a
    list of ints written as u16 (used for the RETA table).
    """
    out = []
    for part in parts:
        if isinstance(part, (bytes, bytearray)):
            out.append(bytes(part))
        elif isinstance(part, (list, tuple)) and not (len(part) == 2 and isinstance(part[0], str)):
            out.append(struct.pack(f"<{len(part)}H", *part))
        elif isinstance(part, tuple) and len(part) == 2 and isinstance(part[0], str):
            fmt, value = part
            if fmt == "bytes":
                out.append(bytes(value))
            else:
                out.append(struct.pack(_FMT[fmt], value))
        elif isinstance(part, int):
            out.append(struct.pack("<I" if part <= 0xFFFFFFFF else "<Q", part))
        else:
            raise TypeError(f"cannot pack argument {part!r}")
    return b"".join(out)


def make(opcode, *parts, flags: int = 0) -> Op:
    """Build an Op from an opcode and positional arguments (see pack_args)."""
    return Op(op_code(opcode), pack_args(*parts), flags)


def parse_result(op: Op, data: bytes):
    """Interpret the bytes a worker returned for ``op``.

    Returns an int, a tuple of ints, bytes or text depending on the opcode;
    ``None`` when the opcode has no defined result layout.
    """
    code = op.opcode
    def u(fmt):
        return struct.unpack(fmt, data)[0] if len(data) >= struct.calcsize(fmt) else None
    if code in (P.Opcode.FLOW_CREATE, P.Opcode.READ_CLOCK, P.Opcode.MBUF_ALLOC,
                P.Opcode.MBUF_CLONE, P.Opcode.MBUF_COPY, P.Opcode.MBUF_DYNFIELD_GET):
        return u("<Q")
    if code == P.Opcode.LINK_GET:
        return struct.unpack("<BIB", data[:6]) if len(data) >= 6 else None
    if code in (P.Opcode.QUEUE_STATE, P.Opcode.MBUF_CONTIGUOUS, P.Opcode.MBUF_PREPEND,
                P.Opcode.MBUF_APPEND, P.Opcode.MBUF_ADJ, P.Opcode.MBUF_TRIM):
        return u("<B")
    if code == P.Opcode.MBUF_DYNFIELD_REGISTER:
        return u("<H")
    if code in (P.Opcode.EEPROM_READ, P.Opcode.MBUF_READ):
        return data
    if code in (P.Opcode.RX_BURST_MODE_GET, P.Opcode.TX_BURST_MODE_GET,
                P.Opcode.STATS_GET, P.Opcode.MBUF_SANITY, P.Opcode.MBUF_DUMP):
        return data.decode("utf-8", "replace")
    return None
