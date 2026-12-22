# SPDX-License-Identifier: GPL-3.0-or-later
"""NTAG21x and MIFARE Ultralight tags: which pages are delicate, and writing with verification."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from . import audit
from .errors import PM5Error

if TYPE_CHECKING:
    from .engine import Engine

PWD_AUTH = 0x1B
WRITE = 0xA2
GET_VERSION_COMMAND = "hf 14a raw -sc 60"
NXP = 0x04

# Pages without user data on at least one model: UID and locks, configuration, passwords and keys
SYSTEM_PAGES = frozenset(
    {*range(4), *range(0x10, 0x14), *range(0x24, 0x38), *range(0x82, 0x87), *range(0xE2, 0xEA)}
)
# First page after the user data, by the product type and storage size that GET_VERSION returns
USER_DATA_END = {
    (0x03, 0x0B): 0x10,  # Ultralight EV1, 48 bytes
    (0x03, 0x0E): 0x24,  # Ultralight EV1, 128 bytes
    (0x04, 0x0B): 0x10,  # NTAG210
    (0x04, 0x0C): 0x10,
    (0x04, 0x0E): 0x24,  # NTAG212
    (0x04, 0x0F): 0x28,  # NTAG213
    (0x04, 0x11): 0x82,  # NTAG215
    (0x04, 0x13): 0xE2,  # NTAG216
}


def system_pages(version: bytes | None) -> frozenset[int]:
    """Pages without user data on this model. If it is not recognised, those of every model."""
    if version is None or len(version) != 8 or version[1] != NXP:
        return SYSTEM_PAGES
    end = USER_DATA_END.get((version[2], version[6]))
    return frozenset({*range(4), *range(end, 0x100)}) if end else SYSTEM_PAGES


def delicate_pages(engine: Engine, pages: Iterable[int]) -> list[int]:
    """Which of these pages hold no user data on the tag that is on the antenna right now."""
    wanted = set(pages)
    if not wanted & SYSTEM_PAGES and max(wanted, default=0) < 0x82:
        return []  # user data on every model: no need to look at the tag
    reply = engine.run(GET_VERSION_COMMAND, 10).text
    version = re.search(r"^\[\+\] ((?:[0-9A-F]{2} ){8})", reply, re.M)
    return sorted(wanted & system_pages(bytes.fromhex(version.group(1)) if version else None))


def read_page(engine: Engine, page: int, key: str = "") -> str | None:
    reply = engine.run(_with_key(f"hf mfu rdbl -b {page}", key), 15).text
    row = re.search(rf"^\[=\] 0*{page}/0x[0-9A-F]+ \| ((?:[0-9A-F]{{2}} ){{4}})", reply, re.M)
    return row.group(1).replace(" ", "") if row else None


def read_pages(engine: Engine, pages: Iterable[int], key: str = "") -> dict[int, str]:
    """Reads all the pages or fails: writing without knowing what was there has no way back."""
    contents = {page: read_page(engine, page, key) for page in pages}
    unreadable = [page for page, data in contents.items() if data is None]
    if unreadable:
        raise PM5Error(
            f"Pages {unreadable} cannot be read: nothing was written",
            "check that the tag is on the antenna and whether it asks for a password",
        )
    return {page: data for page, data in contents.items() if data is not None}


def write_pages(
    engine: Engine, new_data: dict[int, str], backup: Path, key: str = ""
) -> dict[str, Any]:
    """Saves the current pages in `backup`, writes and reads back. Stops at the first failure."""
    before = read_pages(engine, sorted(new_data), key)
    backup.write_text(json.dumps(before, indent=1))
    backup.chmod(0o600)
    audit.record(action="write_ntag", pages=sorted(new_data), backup=str(backup))

    results: list[dict[str, Any]] = []
    for page, data in sorted(new_data.items()):
        engine.run(_with_key(f"hf mfu wrbl -b {page} -d {data}", key), 15)
        now = read_page(engine, page, key)
        results.append({"page": page, "before": before[page], "now": now, "verified": now == data})
        if now != data:
            break
    return {
        "ok": len(results) == len(new_data) and all(r["verified"] for r in results),
        "pages": results,
        "not_written": sorted(new_data)[len(results) :],
        "backup": str(backup),
    }


def _with_key(command: str, key: str) -> str:
    return f"{command} -k {key}" if key else command
