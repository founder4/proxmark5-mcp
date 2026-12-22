# SPDX-License-Identifier: GPL-3.0-or-later
"""Turns a raw PM5 flash dump into two ELF files that Ghidra (and so REA) can analyse.

As it is, a dump is of little use there:
- the bootrom is copied from 0x08000200 to RAM and runs at 0x20000000, so that is where it has to
  be mapped;
- the code is Thumb and has no symbols: unless function starts are marked, Ghidra finds almost none.
"""

from __future__ import annotations

import struct
import subprocess
import tempfile
from pathlib import Path
from typing import Any, NamedTuple

from . import config
from .elf import FLASH_BASE
from .errors import PM5Error
from .firmware import OS_START, looks_like_firmware

RAM_BASE = 0x20000000
VECTORS_END = 0x200  # up to here the bootrom stays in flash; the rest is copied to RAM
ERASED = b"\xff"


class Block(NamedTuple):
    data: bytes
    address: int

    def holds(self, address: int) -> bool:
        return self.address <= address < self.address + len(self.data)


def prepare(dump: Path, folder: Path) -> dict[str, Any]:
    flash = dump.read_bytes()
    if not looks_like_firmware(flash):
        raise PM5Error(f"{dump.name} does not look like a dump of the PM5 internal flash")
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    (reset,) = struct.unpack_from("<I", flash, 4)
    bootrom, system = folder / "bootrom.elf", folder / "os.elf"
    bootrom_blocks = [
        Block(flash[:VECTORS_END], FLASH_BASE),
        Block(flash[VECTORS_END:OS_START].rstrip(ERASED), RAM_BASE),
    ]
    system_block = Block(flash[OS_START:].rstrip(ERASED), FLASH_BASE + OS_START)
    return {
        "bootrom": {
            "elf": str(bootrom),
            "functions_marked": build_elf(bootrom, bootrom_blocks, reset),
        },
        "os": {
            "elf": str(system),
            "functions_marked": build_elf(system, [system_block], system_block.address | 1),
            "note": "initialised data lives in RAM and is not mapped",
        },
        "next": "open them in REA with open_binary (ELF format, no other options)",
    }


def build_elf(output: Path, blocks: list[Block], entry: int) -> int:
    """Links the blocks into an ELF. Returns the number of functions marked.

    As in the vector table, `entry` has its lowest bit set because the code is Thumb.
    """
    marked = 0
    with tempfile.TemporaryDirectory(prefix="pm5re-") as folder:
        objects = []
        for number, block in enumerate(blocks):
            starts = function_starts(block.data)
            if block.holds(entry & ~1):
                starts.add((entry & ~1) - block.address)
            marked += len(starts)
            objects.append(_make_object(Path(folder), number, block, starts))
        sections = [f"--section-start=.s{n}={b.address:#x}" for n, b in enumerate(blocks)]
        _binutils("ld", "-e", hex(entry), "-o", str(output), *sections, *objects)
    return marked


def _make_object(folder: Path, number: int, block: Block, starts: set[int]) -> str:
    """An object file with the block in section `.s<number>` and a symbol on each function."""
    raw, plain, labelled = (folder / f"{number}{suffix}" for suffix in (".bin", ".o", "_f.o"))
    raw.write_bytes(block.data)
    section = f".s{number}"
    _binutils(
        "objcopy",
        *("-I", "binary", "-O", "elf32-littlearm", "-B", "armv7e-m"),
        *("--rename-section", f".data={section},alloc,load,readonly,code,contents"),
        *(str(raw), str(plain)),
    )
    # `$t` is the mark that ARM tools use for "Thumb code from here on"
    symbols = [f"--add-symbol=$t.{number}={section}:0x0,local"] + [
        f"--add-symbol=f_{block.address + start:08x}={section}:{start | 1:#x},function,global"
        for start in sorted(starts)
    ]
    # Through a file, as there are thousands of them
    arguments = folder / f"{number}.args"
    arguments.write_text("\n".join(symbols))
    _binutils("objcopy", f"@{arguments}", str(plain), str(labelled))
    return str(labelled)


def _binutils(program: str, *args: str) -> None:
    path = config.tool(f"arm-none-eabi-{program}", "install the ARM bare-metal binutils")
    result = subprocess.run([path, *args], capture_output=True, text=True, check=False)
    if result.returncode:
        raise PM5Error(f"{program} could not prepare the ELF: {result.stderr[-500:]}")


def function_starts(code: bytes) -> set[int]:
    """Offsets that are the target of a BL, that is, function starts.

    Measured against the symbols of a real build: 99 % are right and they cover about 80 % of the
    functions; Ghidra then finds part of the rest. Looking for PUSH {…, lr} was right less often
    (84-90 %).
    """
    starts = set()
    for position in range(0, len(code) - 3, 2):
        distance = _call_distance(*struct.unpack_from("<HH", code, position))
        if distance is not None and 0 <= position + distance < len(code):
            starts.add(position + distance)
    return starts


def _call_distance(first: int, second: int) -> int | None:
    """How far a Thumb-2 BL jumps, or None if these two halfwords are something else.

    Encoding T1 of the ARMv7-M manual: 11110 S imm10, 11 J1 1 J2 imm11.
    """
    if first & 0xF800 != 0xF000 or second & 0xD000 != 0xD000:
        return None
    sign = first >> 10 & 1
    i1 = 1 ^ (second >> 13 & 1) ^ sign
    i2 = 1 ^ (second >> 11 & 1) ^ sign
    magnitude = i1 << 23 | i2 << 22 | (first & 0x3FF) << 12 | (second & 0x7FF) << 1
    return 4 + magnitude - (sign << 24)  # counted from the next instruction
