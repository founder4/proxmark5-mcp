# SPDX-License-Identifier: GPL-3.0-or-later
"""Draws the whole memory of a card from a saved file: what was read, what is missing and what
each part asks for. It only reads files, so it does not need the Proxmark.

The client fills what it could not read with zeros, and the keys it does not know with FF or, in
some dumps, with zeros. Here they become unknown again whenever the rest of the file gives them
away; otherwise they are marked as doubtful instead of taken for good.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, NamedTuple

from .errors import PM5Error

Bytes = list[int | None]  # None is a byte that was not read

BLOCK, PAGE, KEY = 16, 4, 6
CLASSIC_SIZES = frozenset({320, 1024, 1152, 2048, 4096})  # 1152: EV1 1K with its signature
KEY_FILE_SIZES = frozenset({60, 192, 216, 384, 480})
MFU_HEADER = 56
SUPPORTED = (
    "MIFARE Classic, NTAG203, NTAG21x and Ultralight (EV1 and C): "
    ".bin and .json of the client, Flipper .nfc"
)


@dataclass
class Memory:
    units: list[Bytes]  # blocks of 16 bytes, or pages of 4
    classic: bool = False
    version: bytes = b""
    total: int = 0  # pages of the card, if the file says so
    # Filler that may stand for a key that is not known, and how such a key is called
    doubtful_keys: dict[int, str] = field(default_factory=dict)
    only_keys: bool = False


class Row(NamedTuple):
    number: int
    cells: tuple[str, ...]


FF_DOUBT, ZEROS_DOUBT = {0xFF: "default?"}, {0x00: "zeros?"}


def draw(path: Path, *, show_keys: bool = False) -> dict[str, Any]:
    memory = _check(_load(path))
    draw_memory = _classic if memory.classic else _ultralight
    return {"file": str(path)} | draw_memory(memory, show_keys=show_keys)


# --- Files ---


def _load(path: Path) -> Memory:
    try:
        if path.suffix.lower() == ".nfc":
            return _from_flipper(path.read_text(encoding="utf-8"))
        if path.suffix.lower() == ".json":
            return _from_json(json.loads(path.read_text(encoding="utf-8")))
    except (ValueError, KeyError, TypeError, AttributeError):
        raise PM5Error(f"{path.name} is damaged or is not a card dump") from None
    return _from_binary(path.read_bytes())


def _check(memory: Memory) -> Memory:
    size = BLOCK if memory.classic else PAGE
    complete = len(memory.units) * BLOCK in CLASSIC_SIZES or not memory.classic
    if not complete or any(len(unit) != size for unit in memory.units):
        raise PM5Error("The file is cut short or damaged")
    return memory


def _from_flipper(text: str) -> Memory:
    rows = re.findall(r"^(Block|Page) \d+: (.+)$", text, re.M)
    if not rows:
        raise PM5Error("That file has no blocks or pages", f"it draws {SUPPORTED}")
    units: list[Bytes] = [
        [None if byte == "??" else int(byte, 16) for byte in data.split()] for _, data in rows
    ]
    version = re.search(r"^Mifare version: (.+)$", text, re.M)
    memory = Memory(units, rows[0][0] == "Block", bytes.fromhex(version[1]) if version else b"")
    read = re.search(r"^Pages read: (\d+)$", text, re.M)
    if read and not memory.classic:
        memory.total = len(memory.units)
        memory.units = memory.units[: int(read[1])]
    return memory


def _from_json(content: dict[str, Any]) -> Memory:
    kind = content["FileType"]
    if not kind.startswith(("mfc", "mfu")):
        raise PM5Error(f"A dump of type {kind} cannot be drawn", f"it draws {SUPPORTED}")
    blocks = sorted(content["blocks"].items(), key=lambda block: int(block[0]))
    data = b"".join(bytes.fromhex(block) for _, block in blocks)
    if kind.startswith("mfc"):
        return _classic_memory(data)
    return _mfu_memory(data, bytes.fromhex(content["Card"].get("Version", "")))


def _from_binary(data: bytes) -> Memory:
    size = len(data)
    if size in CLASSIC_SIZES:
        return _classic_memory(data)
    if size in KEY_FILE_SIZES:
        return _key_file(data)
    if size > MFU_HEADER and size % PAGE == 0:
        return _mfu_memory(data[MFU_HEADER:], data[:8])
    raise PM5Error("That file is not a known dump", f"it draws {SUPPORTED}")


def _mfu_memory(data: bytes, version: bytes) -> Memory:
    units = _split(data, PAGE)
    for page in overwritten_pages(len(units), version):
        units[page] = [None] * PAGE
    return Memory(units, version=version)


def _split(data: bytes, size: int) -> list[Bytes]:
    return [list(data[i : i + size]) for i in range(0, len(data), size)]


def _classic_memory(data: bytes) -> Memory:
    """The client's dump, with what it filled in turned back into unknown."""
    units = _split(data, BLOCK)
    for blocks in _sectors(len(units)):
        trailer = units[blocks[-1]]
        access = Access.of(trailer)
        for number in blocks[:-1]:
            readers = access.data(number - blocks[0], len(blocks))[0] if access else "-"
            if readers == "-" and not any(units[number]):
                units[number] = [None] * BLOCK
        if any(trailer[KEY : KEY + 4]):
            continue  # it was read, so zeros may be a real key
        trailer[KEY : KEY + 4] = [None] * 4
        for start in (0, BLOCK - KEY):
            if not any(trailer[start : start + KEY]):
                trailer[start : start + KEY] = [None] * KEY
    return Memory(units, classic=True, doubtful_keys=FF_DOUBT | ZEROS_DOUBT)


def _key_file(data: bytes) -> Memory:
    keys = _split(data, KEY)
    half = len(keys) // 2
    count = {5: 20, 16: 64, 18: 72, 32: 128, 40: 256}[half]
    units: list[Bytes] = [[None] * BLOCK for _ in range(count)]
    for sector, blocks in enumerate(_sectors(count)):
        units[blocks[-1]] = [*keys[sector], *[None] * 4, *keys[half + sector]]
    return Memory(units, classic=True, doubtful_keys=FF_DOUBT, only_keys=True)


# --- MIFARE Classic ---

NO_ACCESS = 7
# By access condition: which keys can read a data block and which can write it
DATA_ACCESS = {
    0: ("AB", "AB"),
    1: ("AB", "-"),
    2: ("AB", "-"),
    3: ("B", "B"),
    4: ("AB", "B"),
    5: ("B", "-"),
    6: ("AB", "B"),
    NO_ACCESS: ("-", "-"),
}
TRAILER_ACCESS = {
    0: ("A", "A"),
    1: ("A", "A"),
    2: ("A", "-"),
    3: ("AB", "B"),
    4: ("AB", "B"),
    5: ("AB", "B"),
    6: ("AB", "-"),
    7: ("AB", "-"),
}
KEY_B_IS_READABLE = frozenset({0, 1, 2})  # and then the card does not accept it as a key


class Access(NamedTuple):
    """The access bits of a sector."""

    c1: int
    c2: int
    c3: int

    @classmethod
    def of(cls, trailer: Bytes) -> Access | None:
        """None if they were not read. They come twice, once inverted, so zeros are invalid."""
        b6, b7, b8 = trailer[KEY : KEY + 3]
        if b6 is None or b7 is None or b8 is None:
            return None
        access = cls(b7 >> 4, b8 & 0xF, b8 >> 4)
        inverted = (b6 & 0xF, b6 >> 4, b7 & 0xF)
        return access if all(a ^ b == 0xF for a, b in zip(access, inverted, strict=True)) else None

    def condition(self, area: int) -> int:
        c1, c2, c3 = (bits >> area & 1 for bits in self)
        return c1 << 2 | c2 << 1 | c3

    def block(self, position: int, sector_size: int) -> int:
        return self.condition(position if sector_size == 4 else position // 5)

    @property
    def key_b_is_readable(self) -> bool:
        return self.condition(3) in KEY_B_IS_READABLE

    def data(self, position: int, sector_size: int) -> tuple[str, str]:
        read, write = DATA_ACCESS[self.block(position, sector_size)]
        if self.key_b_is_readable:
            return read.replace("B", "") or "-", write.replace("B", "") or "-"
        return read, write


def is_trailer(block: int) -> bool:
    """The last block of each sector, with its keys. From block 128 on, sectors have 16 blocks."""
    return block % 4 == 3 if block < 128 else block % 16 == 15


def _sectors(count: int) -> list[range]:
    """Sectors of 4 blocks, and from block 128 on, of 16."""
    small = [range(i, i + 4) for i in range(0, min(count, 128), 4)]
    return small + [range(i, i + 16) for i in range(128, count, 16)]


def _classic(memory: Memory, *, show_keys: bool) -> dict[str, Any]:
    table = Table(("sec", "blk", "data", "read", "write", "notes"))
    keys: Counter[str] = Counter()
    doubtful = 0
    for sector, blocks in enumerate(_sectors(len(memory.units))):
        trailer = memory.units[blocks[-1]]
        access = Access.of(trailer)
        doubts = memory.doubtful_keys
        # In a dump FF is certain for key A, and any key B that the card itself shows
        doubts_a = doubts if memory.only_keys else {k: v for k, v in doubts.items() if k != 0xFF}
        doubts_b = {} if access and access.key_b_is_readable else doubts
        states = (
            _key_state(trailer[:KEY], doubts_a),
            _key_state(trailer[-KEY:], doubts_b),
        )
        keys.update(states)
        rows = []
        for number in blocks[:-1]:
            position = number - blocks[0]
            read, write = access.data(position, len(blocks)) if access else ("?", "?")
            data = memory.units[number]
            note = _block_note(number, data, read)
            if read == "B" and states[1] in doubts.values() and not any(data):
                doubtful += 1
                note = "empty, or not read: it asks for key B, which may be missing"
            rows.append(Row(number, (_hex(data), read, write, note)))
        table.add(rows, sector)

        cells = (
            _trailer(trailer, show_keys=show_keys),
            *(TRAILER_ACCESS[access.condition(3)] if access else ("?", "?")),
            f"key A {states[0]}, key B {states[1]}",
        )
        table.add([Row(blocks[-1], cells)], sector)

    legend = ["read/write: the key each block asks for", "??: not read"]
    if keys["default?"]:
        legend.append(
            "default?: FFFFFFFFFFFF, which is also what the client writes for a missing key"
        )
    if keys["zeros?"]:
        legend.append(
            "zeros?: 000000000000, which some dumps also have for a missing key. In the key file "
            "of the client it is certain"
        )
    if not show_keys:
        legend.append("**: hidden key")
    return {
        "card": "MIFARE Classic",
        "blocks": _count(memory.units, doubtful),
        "keys": dict(keys),
        "legend": legend,
        "table": table.text(),
    }


def _key_state(key: Bytes, doubts: dict[int, str]) -> str:
    if None in key:
        return "missing"
    repeated = key[0] if len(set(key)) == 1 else None
    if repeated in doubts:
        return doubts[repeated]
    return "default" if repeated == 0xFF else "known"


def _trailer(trailer: Bytes, *, show_keys: bool) -> str:
    key_a, access, key_b = trailer[:KEY], trailer[KEY:-KEY], trailer[-KEY:]
    parts = (_hex(key_a, hide=not show_keys), _hex(access), _hex(key_b, hide=not show_keys))
    return " ".join(parts)


def _block_note(number: int, data: Bytes, read: str) -> str:
    if None in data:
        return "no key can read it" if read == "-" else ""
    if number == 0:
        return "manufacturer"
    known = bytes(byte for byte in data if byte is not None)
    value, inverted, again = known[:4], known[4:8], known[8:12]
    if value == again and all(a ^ b == 0xFF for a, b in zip(value, inverted, strict=True)):
        return f"value {int.from_bytes(value, 'little', signed=True)}"
    return "" if any(known) else "empty"


# --- NTAG and Ultralight ---

# Ultralight C and NTAG203: which bit of their page 40 locks each group of pages. The bits that
# are missing here lock the lock bits themselves
EARLY_LOCKS, EARLY_COUNTER = 40, 41
EARLY_LOCK_BITS = {
    range(16, 20): 1,
    range(20, 24): 2,
    range(24, 28): 3,
    range(28, 32): 5,
    range(32, 36): 6,
    range(36, 40): 7,
    range(41, 42): 12,
    range(42, 43): 13,
    range(43, 44): 14,
    range(44, 48): 15,
}


class Layout(NamedTuple):
    name: str
    pages: int
    config: int = 0  # first configuration page; the password and PACK, or the key, come after two
    lock_span: int = 0  # pages behind each dynamic lock bit
    early: bool = False  # from before GET_VERSION and passwords

    @property
    def locks(self) -> int:
        """The page with the dynamic locks, or 0."""
        if self.early:
            return EARLY_LOCKS
        return self.config - 1 if self.lock_span else 0

    @property
    def secrets(self) -> dict[int, int]:
        """The pages with the password and PACK, or the key, and how many bytes they take."""
        if not self.config:
            return {}
        first = self.config + 2
        return (
            dict.fromkeys(range(first, self.pages), PAGE)
            if self.early
            else {first: 4, first + 1: 2}
        )

    def lock_bit(self, page: int) -> int | None:
        """Which bit of the dynamic locks is for that page."""
        if self.early:
            return next((bit for pages, bit in EARLY_LOCK_BITS.items() if page in pages), None)
        return (page - 16) // self.lock_span if 16 <= page < self.locks else None


ULTRALIGHT_C = Layout("Ultralight C", 48, 42, early=True)
LAYOUTS = [
    Layout("Ultralight", 16),
    Layout("NTAG210 / Ultralight EV1 (48 bytes)", 20, 16),
    Layout("NTAG212 / Ultralight EV1 (128 bytes)", 41, 37, 2),
    Layout("NTAG203", 42, early=True),
    Layout("NTAG213", 45, 41, 2),
    ULTRALIGHT_C,
    Layout("NTAG215", 135, 131, 16),
    Layout("NTAG216", 231, 227, 16),
]
# By the storage size that GET_VERSION returns. The vendor is ignored: clones have their own
PAGES_BY_STORAGE = {0x0B: 20, 0x0E: 41, 0x0F: 45, 0x11: 135, 0x13: 231}
LOWEST_AUTH0 = 3  # in an Ultralight C; anything lower is not valid
ASSUMED = (
    "The file does not say the model. It is taken for an Ultralight C, the only one of these that "
    "can be read in part and does not give its version"
)
PAGES_OF_UNKNOWN = 42
STATIC_NOTES = {0: "UID", 1: "UID", 2: "static locks", 3: "capability container"}


@dataclass
class Protection:
    """What locks and configuration say about each page. None if that part was not read."""

    layout: Layout
    units: list[Bytes]
    first_protected: int | None = None
    reads_too: bool = False
    notes: dict[int, str] = field(default_factory=lambda: dict(STATIC_NOTES))

    def __post_init__(self) -> None:
        config = self.layout.config
        if self.layout.locks:
            self.notes[self.layout.locks] = "dynamic locks"
        if self.layout.early:
            self.notes[EARLY_COUNTER] = "counter"
        if not config:
            self.first_protected = 0xFF
            return
        self.notes |= {config: "configuration", config + 1: "access"}
        if self.layout.early:
            self._read_key_settings(config)
        else:
            self._read_password_settings(config)

    def _read_key_settings(self, config: int) -> None:
        self.notes |= dict.fromkeys(self.layout.secrets, "3DES key")
        auth0, auth1 = self.units[config][0], self.units[config + 1][0]
        if auth0 is None or auth1 is None or auth0 < LOWEST_AUTH0:
            return
        self.first_protected = auth0
        self.reads_too = not auth1 & 1
        asks = f"key from page {auth0}" if auth0 < self.layout.pages else "no page asks for the key"
        self.notes[config] = f"configuration: {asks}"

    def _read_password_settings(self, config: int) -> None:
        self.notes |= {config + 2: "password", config + 3: "PACK"}
        auth0, access = self.units[config][3], self.units[config + 1][0]
        if auth0 is None or access is None:
            return
        self.first_protected = auth0
        self.reads_too = bool(access & 0x80)
        tries = access & 0x07
        self.notes[config] = f"configuration: password from page {auth0}"
        self.notes[config + 1] = f"access: {tries or 'unlimited'} password attempts"

    def password(self, page: int) -> str:
        if self.first_protected is None:
            return "?"
        if page < self.first_protected:
            return "-"
        return "read+write" if self.reads_too else "write"

    def locked(self, page: int) -> str:
        if page < 3:
            return "yes" if page < 2 else "-"
        if page < 16:
            return self._bit(2, 16 + page)  # the static ones are the last two bytes of page 2
        bit = self.layout.lock_bit(page)
        return "-" if bit is None else self._bit(self.layout.locks, bit)

    def _bit(self, page: int, bit: int) -> str:
        value = self.units[page][bit // 8]
        if value is None:
            return "?"
        return "yes" if value >> bit % 8 & 1 else "-"


def _ultralight(memory: Memory, *, show_keys: bool) -> dict[str, Any]:
    layout, is_certain = _layout(memory)
    missing: list[Bytes] = [[None] * PAGE for _ in range(layout.pages - len(memory.units))]
    units = memory.units + missing
    protection = Protection(layout, units)
    rows = []
    for page, data in enumerate(units):
        note = protection.notes.get(page, "")
        size = layout.secrets.get(page, 0)
        in_file = any(data[:size])
        if size and not in_file:
            note += ": the tag never shows it, and it is not in the file"
        elif not note and None not in data and not any(data):
            note = "empty"
        text = _hex(data[:size], hide=in_file and not show_keys) + " " + _hex(data[size:])
        rows.append(
            Row(page, (text.strip(), protection.locked(page), protection.password(page), note))
        )
    table = Table(("page", "data", "locked", "password", "notes"))
    table.add(rows)
    return {
        "card": layout.name,
        "pages": _count(units),
        "legend": [
            "locked: it can never be written again",
            f"password: what asks for {'the 3DES key' if layout.early else 'it'}",
            "??: not read",
            *([] if is_certain else [ASSUMED]),
            *([] if show_keys else ["**: hidden key"]),
        ],
        "table": table.text(),
    }


def layout_of(version: bytes) -> Layout | None:
    """The model that gives that answer to GET_VERSION."""
    pages = PAGES_BY_STORAGE.get(version[6]) if len(version) == 8 else None
    return next((layout for layout in LAYOUTS if layout.pages == pages), None)


def overwritten_pages(read: int, version: bytes) -> set[int]:
    """Those that the client spoils in the dump of a tag from a maker it does not know.

    It only reads its first 42 pages, and writes the password and the PACK over the last two.
    """
    layout = layout_of(version)
    if layout and read == PAGES_OF_UNKNOWN < layout.pages:
        return {read - 2, read - 1}
    return set()


def _layout(memory: Memory) -> tuple[Layout, bool]:
    """The model, and whether it is certain."""
    read = len(memory.units)
    size = memory.total or read
    by_size = next((layout for layout in LAYOUTS if layout.pages == size), None)
    layout = layout_of(memory.version) or by_size
    if layout and read <= layout.pages:
        return layout, True
    if read < ULTRALIGHT_C.pages and not any(memory.version):
        return ULTRALIGHT_C, False
    raise PM5Error(f"Unknown model, with {read} pages", "see it with `hf mfu view -f <file>`")


# --- Table ---


def _hex(data: Bytes, *, hide: bool = False) -> str:
    return " ".join("??" if byte is None else "**" if hide else f"{byte:02X}" for byte in data)


def _count(units: list[Bytes], doubtful: int = 0) -> dict[str, int]:
    """Trailers count as read when their access bits were, whatever is known of the keys."""
    read = sum(None not in (unit[KEY:-KEY] if len(unit) == BLOCK else unit) for unit in units)
    count = {"total": len(units), "read": read - doubtful, "missing": len(units) - read}
    return count | ({"doubtful": doubtful} if doubtful else {})


class Table:
    """Rows in a row that say the same are drawn once, with their range."""

    def __init__(self, header: tuple[str, ...]) -> None:
        self.lines = [header]
        self._has_sectors = header[0] == "sec"

    def add(self, rows: list[Row], sector: int = 0) -> None:
        start = 0
        for i, row in enumerate(rows):
            if i + 1 < len(rows) and rows[i + 1].cells == row.cells:
                continue
            first = rows[start].number
            numbers = f"{first}-{row.number}" if row.number > first else str(first)
            self.lines.append((*([str(sector)] if self._has_sectors else []), numbers, *row.cells))
            start = i + 1

    def text(self) -> str:
        widths = [max(map(len, column)) for column in zip(*self.lines, strict=True)]

        def drawn(line: tuple[str, ...]) -> str:
            cells = (cell.ljust(width) for cell, width in zip(line, widths, strict=True))
            return " | ".join(cells).rstrip()

        header, *rows = self.lines
        return "\n".join(
            [drawn(header), "-+-".join("-" * width for width in widths), *map(drawn, rows)]
        )
