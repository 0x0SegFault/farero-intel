# SPDX-License-Identifier: EUPL-1.2
"""The string table of a DEX file. Format: https://source.android.com/docs/core/runtime/dex-format"""
from __future__ import annotations

import struct

MAX_STRINGS = 2_000_000


class DexError(ValueError):
    pass


def _uleb128(b: bytes, p: int) -> tuple[int, int]:
    v = shift = 0
    while True:
        x = b[p]
        p += 1
        v |= (x & 0x7F) << shift
        if not x & 0x80:
            return v, p
        shift += 7
        if shift > 28:
            raise DexError("bad uleb128")


def strings(b: bytes) -> list[str]:
    """All strings of the dex. MUTF-8 is read as UTF-8 (the same for all text but NUL and
    characters outside the BMP, which become U+FFFD)."""
    if len(b) < 0x70 or not b.startswith(b"dex\n"):
        raise DexError("not a dex file")
    count, off = struct.unpack_from("<II", b, 56)
    if count > MAX_STRINGS or off + 4 * count > len(b):
        raise DexError("bad string table")
    out = []
    for (data_off,) in struct.iter_unpack("<I", b[off:off + 4 * count]):
        try:
            _n, p = _uleb128(b, data_off)
            end = b.index(b"\x00", p)
            out.append(b[p:end].decode("utf-8", "replace"))
        except (IndexError, ValueError, DexError):
            out.append("")
    return out
