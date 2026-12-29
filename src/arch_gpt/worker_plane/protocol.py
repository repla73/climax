"""Public M13 worker protocol facade and M06-shaped pipe framing."""
from __future__ import annotations
import struct
from typing import Any, BinaryIO, Mapping
from ._canonical import *  # noqa: F401,F403
from ._request import *  # noqa: F401,F403
from ._response import *  # noqa: F401,F403

def encode_message(value: Mapping[str, Any]) -> bytes:
    return canonical_bytes(dict(value))

def read_frame(stream: BinaryIO) -> bytes | None:
    prefix = stream.read(4)
    if prefix == b"":
        return None
    require(len(prefix) == 4, "frame_truncated", "worker frame prefix is truncated")
    length = struct.unpack(">I", prefix)[0]
    require(0 < length <= MAX_FRAME_BYTES, "frame_bounds", "worker frame length is out of bounds")
    raw = stream.read(length)
    require(len(raw) == length, "frame_truncated", "worker frame body is truncated")
    return raw

def write_frame(stream: BinaryIO, value: Mapping[str, Any]) -> None:
    raw = encode_message(value)
    require(0 < len(raw) <= MAX_FRAME_BYTES, "frame_bounds", "worker frame length is out of bounds")
    stream.write(struct.pack(">I", len(raw)))
    stream.write(raw)
    stream.flush()
