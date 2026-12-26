# SPDX-License-Identifier: GPL-3.0-or-later
"""NTAG21x and MIFARE Ultralight tags: which pages are delicate, and writing with verification."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from . import audit
from .cardmap import Layout, layout_of
from .errors import PM5Error
from .files import open_private

if TYPE_CHECKING:
    from .engine import Engine

PWD_AUTH = 0x1B
WRITE = 0xA2
GET_VERSION_COMMAND = "hf 14a raw -sc 60"
NXP = 0x04
# The client takes a tag from another maker for one with 42 pages, and refuses the rest. The tag
# itself refuses those it does not have, and nothing is written unless it could be read before
ANY_PAGE = "--force"
LOCKS = 2  # the page with the static lock bits
SECRET_NOTES = {
    True: "checked by authenticating, as it cannot be read",
    False: "the tag did not take it, or does not answer to it",
    None: "written, but not checked: that takes the password, given as key",
}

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
    if _only_user_data(wanted):
        return []  # no need to look at the tag
    return sorted(wanted & system_pages(_read_version(engine)))


def _only_user_data(pages: set[int]) -> bool:
    """Whether it is so on every model."""
    return not pages & SYSTEM_PAGES and max(pages, default=0) < 0x82


def _read_version(engine: Engine) -> bytes | None:
    reply = engine.run(GET_VERSION_COMMAND, 10).text
    version = re.search(r"^\[\+\] ((?:[0-9A-F]{2} ){8})", reply, re.M)
    return bytes.fromhex(version.group(1)) if version else None


def read_page(engine: Engine, page: int, key: str = "") -> str | None:
    reply = engine.run(_with_key(f"hf mfu rdbl -b {page} {ANY_PAGE}", key), 15).text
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


def read_pack(engine: Engine, password: str) -> str | None:
    """What the tag answers to the password, or None if it does not accept it."""
    reply = engine.run(f"hf 14a raw -sc {PWD_AUTH:02X}{password}", 10).text
    pack = re.search(r"^\[\+\] ([0-9A-F]{2}) ([0-9A-F]{2}) \[", reply, re.M)
    return pack.group(1) + pack.group(2) if pack else None


def writing_order(pages: Iterable[int], layout: Layout | None) -> list[int]:
    """The password before what turns it on, or the tag would be left asking for the old one.

    Locks go last, as they would keep the rest from being written.
    """
    last = [LOCKS]
    if layout and layout.config:
        first = layout.config
        last = [first + 2, first + 3, first, first + 1, first - 1, LOCKS]
    wanted = set(pages)
    return sorted(wanted - set(last)) + [page for page in last if page in wanted]


def write_pages(
    engine: Engine, new_data: dict[int, str], backup: Path, key: str = ""
) -> dict[str, Any]:
    """Saves the current pages in `backup`, writes and checks each one. Stops at the first failure.

    The tag never shows its password and PACK: it always reads them as zeros. They are checked by
    authenticating with them.
    """
    version = None if _only_user_data(set(new_data)) else _read_version(engine)
    layout = layout_of(version or b"")
    password_page = layout.config + 2 if layout and layout.config else None
    secrets = {password_page, password_page + 1} if password_page else set()
    order = writing_order(new_data, layout)

    before = read_pages(engine, sorted(new_data), key)
    known = {p: None if p in secrets and not int(data, 16) else data for p, data in before.items()}
    with open_private(backup, "w") as file:
        json.dump(known, file, indent=1)
    audit.record(action="write_ntag", pages=sorted(new_data), backup=str(backup))

    results: list[dict[str, Any]] = []
    for page in order:
        data = new_data[page]
        written = engine.run(_with_key(f"hf mfu wrbl -b {page} -d {data} {ANY_PAGE}", key), 15)
        if page in secrets:
            pack = data[:4]
            if page == password_page:
                key, pack = data, ""  # the tag asks for the new one from now on
            # If it was not written, no trying: the tag may count the wrong passwords
            verified = False if written.code else _check_secret(engine, key, pack)
            results.append({"page": page, "verified": verified, "note": SECRET_NOTES[verified]})
        else:
            now = read_page(engine, page, key)
            result = {"page": page, "before": before[page], "now": now, "verified": now == data}
            results.append(result)
        if results[-1]["verified"] is False:
            break
    return {
        "ok": len(results) == len(order) and all(r["verified"] is not False for r in results),
        "pages": results,
        "not_written": order[len(results) :],
        "backup": str(backup),
    }


def _check_secret(engine: Engine, key: str, pack: str) -> bool | None:
    """Whether the tag accepts the password and answers that PACK, if one is given.

    None without a password: there is no way to know.
    """
    if not key:
        return None
    answer = read_pack(engine, key)
    return answer is not None and (not pack or answer == pack)


def _with_key(command: str, key: str) -> str:
    return f"{command} -k {key}" if key else command
