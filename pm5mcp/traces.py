# SPDX-License-Identifier: GPL-3.0-or-later
"""Reads `.trace` files and summarises conversations with NTAG/Ultralight tags."""

from __future__ import annotations

import math
import struct
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass
from itertools import zip_longest
from pathlib import Path
from typing import Any

from .cardmap import LAYOUTS, layout_of
from .errors import PM5Error
from .ntag import PWD_AUTH, WRITE
from .redact import MASK, ULTRALIGHT_C_KEY

HEADER = struct.Struct("<IHH")  # start, duration, and size with the direction in the top bit
READ, FAST_READ = 0x30, 0x3A
SELECT_CASCADE_1, SELECT_CASCADE_2, SELECT_NVB = 0x93, 0x95, 0x70
CASCADE_TAG = 0x88  # the UID continues in the next cascade level
PAGE = 4  # bytes
GET_VERSION = 0x60
COMMANDS = {
    READ: "READ",
    FAST_READ: "FAST_READ",
    WRITE: "WRITE",
    0xA0: "COMPAT_WRITE",
    GET_VERSION: "GET_VERSION",
    PWD_AUTH: "PWD_AUTH",
    0x39: "READ_CNT",
    0x3C: "READ_SIG",
    0x50: "HALT",
    0xA5: "INCR_CNT",
}


@dataclass(frozen=True)
class Frame:
    start: int
    duration: int
    from_tag: bool
    data: bytes

    @property
    def payload(self) -> bytes | None:
        """The data without its CRC, or None if the CRC is wrong or missing."""
        payload, crc = self.data[:-2], self.data[-2:]
        return payload if payload and crc_a(payload) == crc else None


def read(path: Path) -> list[Frame]:
    trace = path.read_bytes()
    frames = []
    position = 0
    while position + HEADER.size <= len(trace):
        start, duration, size = HEADER.unpack_from(trace, position)
        from_tag, size = bool(size >> 15), size & 0x7FFF
        position += HEADER.size
        if position + size > len(trace):
            raise PM5Error(f"{path.name} is truncated or is not a trace")
        frames.append(Frame(start, duration, from_tag, trace[position : position + size]))
        position += size + math.ceil(size / 8)  # one parity bit per byte follows the data
    return frames


def crc_a(data: bytes) -> bytes:
    """ISO 14443-A checksum."""
    crc = 0x6363
    for byte in data:
        mixed = byte ^ (crc & 0xFF)
        mixed ^= (mixed << 4) & 0xFF
        crc = (crc >> 8) ^ (mixed << 8) ^ (mixed << 3) ^ (mixed >> 4)
    return struct.pack("<H", crc & 0xFFFF)


def summarize_ntag(
    frames: list[Frame], pwd: bytes | None = None, pack: bytes | None = None
) -> dict[str, Any]:
    """What the reader does to the tag.

    PWD and PACK are never returned, only whether they match the given ones.
    """
    summary = _NtagSummary(pwd, pack, secret_pages(frames))
    for sent, reply in _exchanges(frames):
        summary.add(sent, reply)
    return {"frames": len(frames), **summary.as_dict()}


def secret_pages(frames: list[Frame]) -> set[int]:
    """Where the tag of the conversation keeps its password and PACK, or its key.

    They can be written like any other page. Unless the tag says its model, those of every model
    that has all the pages in use count.
    """
    highest = 0
    for sent, reply in _exchanges(frames):
        if sent[0] == GET_VERSION and reply and (layout := layout_of(reply.payload or b"")):
            return {layout.config + 2, layout.config + 3}
        if sent[0] in (READ, FAST_READ, WRITE):
            highest = max(highest, sent[1])
    pages = {
        layout.config + extra
        for layout in LAYOUTS
        for extra in (2, 3)
        if layout.config and highest < layout.pages
    }
    return pages | (set(ULTRALIGHT_C_KEY) if highest < ULTRALIGHT_C_KEY.stop else set())


def _exchanges(frames: list[Frame]) -> Iterator[tuple[bytes, Frame | None]]:
    """Each valid command from the reader, with the answer of the tag if there was one."""
    for frame, following in zip_longest(frames, frames[1:]):
        if not frame.from_tag and frame.payload:
            yield frame.payload, following if following and following.from_tag else None


class _NtagSummary:
    def __init__(self, pwd: bytes | None, pack: bytes | None, secret_pages: set[int]) -> None:
        self._pwd, self._pack = pwd, pack
        self._secret_pages = secret_pages
        self._first_half_of_uid = b""
        self._uids: list[str] = []
        self._commands: Counter[str] = Counter()
        self._pages: dict[int, str] = {}
        self._writes: list[dict[str, Any]] = []
        self._authentications: list[dict[str, bool]] = []

    def add(self, sent: bytes, reply: Frame | None) -> None:
        code = sent[0]
        if code in (SELECT_CASCADE_1, SELECT_CASCADE_2) and sent[1:2] == bytes([SELECT_NVB]):
            self._add_select(code, sent[2:6])
            return
        if code not in COMMANDS:
            return
        self._commands[COMMANDS[code]] += 1
        answer = reply.payload if reply else None
        if code in (READ, FAST_READ) and answer:
            self._add_pages(sent[1], answer)
        elif code == WRITE:
            self._add_write(sent[1], sent[2:6], reply)
        elif code == PWD_AUTH:
            self._add_authentication(sent[1:5], answer)

    def _add_select(self, code: int, uid: bytes) -> None:
        if code == SELECT_CASCADE_1 and uid[0] == CASCADE_TAG:
            self._first_half_of_uid = uid[1:]
            return
        complete = (self._first_half_of_uid + uid).hex().upper()
        self._first_half_of_uid = b""
        if complete not in self._uids:
            self._uids.append(complete)

    def _add_pages(self, first: int, answer: bytes) -> None:
        for offset in range(len(answer) // PAGE):
            data = answer[offset * PAGE : (offset + 1) * PAGE]
            self._pages[first + offset] = data.hex().upper()

    def _add_write(self, page: int, data: bytes, reply: Frame | None) -> None:
        acknowledged = reply is not None and len(reply.data) == 1 and reply.data[0] & 0x0F == 0x0A
        self._writes.append(
            {
                "page": page,
                "data": MASK if page in self._secret_pages else data.hex().upper(),
                "accepted": acknowledged,
            }
        )

    def _add_authentication(self, pwd: bytes, pack: bytes | None) -> None:
        accepted = pack is not None and len(pack) == 2
        result = {"accepted": accepted}
        if self._pwd is not None:
            result["pwd_matches"] = pwd == self._pwd
        if self._pack is not None and accepted:
            result["pack_matches"] = pack == self._pack
        self._authentications.append(result)

    def as_dict(self) -> dict[str, Any]:
        return {
            "uid": self._uids,
            "commands": dict(self._commands),
            "authentications": self._authentications,
            "pages_read": {str(page): data for page, data in sorted(self._pages.items())},
            "writes": self._writes,
        }
