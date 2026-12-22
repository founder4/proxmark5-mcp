# SPDX-License-Identifier: GPL-3.0-or-later
"""The little we need to know about ELF files: what goes where in the flash."""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Any, NamedTuple

from .errors import PM5Error

FLASH_BASE = 0x08000000
ELF_32_BITS = b"\x7fELF\x01"
LOADABLE = 1


class Segment(NamedTuple):
    flash_address: int
    run_address: int  # differs for code that is copied to RAM before running
    data: bytes


def segments(path: Path) -> list[Segment]:
    elf = path.read_bytes()
    if not elf.startswith(ELF_32_BITS):
        raise PM5Error(f"{path.name} is not a 32-bit ELF")
    (table,) = struct.unpack_from("<I", elf, 28)
    entry_size, entries = struct.unpack_from("<HH", elf, 42)
    found = []
    for i in range(entries):
        kind, offset, run_address, flash_address, size = struct.unpack_from(
            "<5I", elf, table + i * entry_size
        )
        if kind == LOADABLE and size:
            found.append(Segment(flash_address, run_address, elf[offset : offset + size]))
    return found


def compare(dump: bytes, elf: Path) -> dict[str, Any]:
    """Compares a dump of the internal flash with the image it should hold."""
    different = total = 0
    for segment in segments(elf):
        start = segment.flash_address - FLASH_BASE
        found = dump[start : start + len(segment.data)]
        missing = len(segment.data) - len(found)
        changed = sum(a != b for a, b in zip(found, segment.data, strict=False))
        total += len(segment.data)
        different += missing + changed
    return {
        "image": elf.name,
        "bytes": total,
        "different_bytes": different,
        "identical": different == 0,
    }
