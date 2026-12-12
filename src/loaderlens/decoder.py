"""Pickle opcode decoder: bytes to an opcode stream, without executing anything."""

import io
import pickletools
from dataclasses import dataclass


@dataclass(frozen=True)
class Op:
    name: str
    arg: object
    pos: int


@dataclass(frozen=True)
class DecodeResult:
    ops: tuple[Op, ...]
    complete: bool
    error: str | None


def decode(data: bytes, *, max_ops: int = 1_000_000) -> DecodeResult:
    """Decode one pickle stream (up to and including its first STOP).

    Uses pickletools.genops, which parses opcodes and arguments but never imports or calls anything.
    """
    ops: list[Op] = []
    try:
        for opcode, arg, pos in pickletools.genops(io.BytesIO(data)):
            if len(ops) >= max_ops:
                return DecodeResult(tuple(ops), False, f"op budget exceeded ({max_ops})")
            ops.append(Op(opcode.name, arg, pos if pos is not None else -1))
            if opcode.name == "STOP":
                return DecodeResult(tuple(ops), True, None)
    except Exception as e:  # untrusted input: pickletools raises assorted types on malformed data
        return DecodeResult(tuple(ops), False, f"{type(e).__name__}: {e}")
    return DecodeResult(tuple(ops), False, "stream ended before STOP")
