# SPDX-License-Identifier: GPL-3.0-or-later
"""Identifying, saving, writing and emulating cards."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import Annotated, Any, Literal, NamedTuple

from mcp.server.mcpserver import Resolve

from .. import audit, cardmap, ntag
from ..app import CHANGES, READS, SAVES, engine, in_thread, tool
from ..errors import PM5Error
from ..files import timestamp
from ..inputs import existing_file, hex_bytes, new_capture
from ..output import present
from ..permission import NOT_ASKED, Permission, Question, ask, require
from ..redact import redact

LONGEST_EMULATION = 6 * 3600  # seconds


@tool(READS)
async def pm5_identify(
    band: Literal["hf", "lf", "both"] = "both", show_keys: bool = False
) -> dict[str, Any]:
    """Identifies the card on the antenna: HF (13.56 MHz), LF (125 kHz) or both."""
    answer: dict[str, Any] = {}
    for name in ("hf", "lf") if band == "both" else (band,):
        text = (await in_thread(engine.run, f"{name} search", 60)).text
        found = re.search(r"Valid (.+?) (?:found|detected)", text)
        kind, note = (found.group(1) if found else None), ""
        if name == "hf" and not kind and (polled := await _poll_hf()):
            kind, text = polled
            note = "hf search missed it, and polling found it: the card may be badly placed"
        answer[name] = {"found": kind} | present(text, show_keys=show_keys)
        if note:
            answer[name]["note"] = note
    return answer


# hf search asks each protocol once, so a card that answers now and then can be missed
POLLS = [
    ("hf 14a reader -@", "hf 14a info", "ISO 14443-A tag"),
    ("hf 14b reader -@", "hf 14b info", "ISO 14443-B tag"),
]
POLL_S = 3
UID = re.compile(r"\bUID\s*:")


async def _poll_hf() -> tuple[str, str] | None:
    """The kind of card and its information, if polling each protocol for a while finds one."""
    for poll, info, kind in POLLS:
        if UID.search((await in_thread(engine.run, poll, POLL_S)).text):
            return kind, (await in_thread(engine.run, info, 30)).text
    return None


class Dump(NamedTuple):
    command: str
    folder: str


DUMPS = {
    "ntag": Dump("hf mfu dump", "nfc_hf"),
    "iso15693": Dump("hf 15 dump -*", "nfc_hf"),
    "mifare_classic": Dump("hf mf dump", "nfc_hf"),
    "iclass": Dump("hf iclass dump --ki 0", "nfc_hf"),
    "t55xx": Dump("lf t55xx dump", "rfid_lf"),
}
# How the client says that some blocks could not be read. It still saves the file
PARTIAL_DUMP = re.compile(r"partial dump|is partial", re.I)


@tool(SAVES)
async def pm5_dump(
    kind: Literal["ntag", "iso15693", "mifare_classic", "iclass", "t55xx"],
    name: str,
    folder: str = "",
    key: str = "",
    show_keys: bool = False,
) -> dict[str, Any]:
    """Saves the content of a card in captures/ (binary and JSON), never overwriting.

    folder groups those of one project; empty, they go to nfc_hf or rfid_lf. ntag includes
    Ultralight; key is its 4-byte password, and a wrong one can lock some tags for good. For a
    MIFARE Classic with unknown keys, run `hf mf autopwn` with pm5_run first.
    """
    dump = DUMPS[kind]
    if key and kind != "ntag":
        raise PM5Error("key is only used with ntag; for the rest, use pm5_run")
    path = new_capture(name, folder or dump.folder)
    command = f'{dump.command} -f "{path}"' + (f" -k {hex_bytes(key)}" if key else "")
    result = await in_thread(engine.run, command, 180)
    # new_capture made sure that there were none with this name
    files = sorted(str(file) for file in path.parent.glob(path.name + ".*"))
    ended_well = not result.code and not result.interrupted
    spoiled = _spoiled_pages(path.with_name(path.name + ".bin")) if kind == "ntag" else []
    answer = {
        "saved": bool(files),
        "complete": bool(files)
        and ended_well
        and not spoiled
        and not PARTIAL_DUMP.search(result.text),
        "files": files,
        "code": result.code,
    }
    if spoiled:
        answer["warning"] = (
            f"The client does not know the maker of this tag: it did not read its last pages, and "
            f"pages {spoiled} of the file are wrong. Do not restore them: read them, and the ones "
            f"that follow, with `hf mfu rdbl -b <page> --force`"
        )
    return answer | present(result.text, show_keys=show_keys)


def _spoiled_pages(path: Path) -> list[int]:
    data = path.read_bytes() if path.is_file() else b""
    pages = (len(data) - cardmap.MFU_HEADER) // cardmap.PAGE
    return sorted(cardmap.overwritten_pages(pages, data[:8]))


@tool(READS)
async def pm5_map(file: str, show_keys: bool = False) -> dict[str, Any]:
    """Draws the whole memory of a card from a saved file, by sectors and blocks or by pages.

    It shows what was read and what is missing (??), which keys are known, and what each part asks
    for. Takes MIFARE Classic, NTAG and Ultralight, C included: dumps (.bin, .json), MIFARE key
    files and Flipper .nfc files. For the card on the antenna, save it first with pm5_dump. Show
    the table to the user as it comes, in a code block.
    """
    return await in_thread(cardmap.draw, existing_file(file), show_keys=show_keys)


async def _ntag_permission(pages: dict[str, str]) -> Question:
    numbers = [int(page) for page in pages if _is_page(page)]
    try:
        delicate = await in_thread(ntag.delicate_pages, engine, numbers)
    except (PM5Error, OSError, subprocess.SubprocessError):
        return NOT_ASKED  # the tool will report the error
    if not delicate:
        return NOT_ASKED
    return ask(
        f"write to pages {delicate} of the tag",
        "Depending on the model they may hold locks, counters, keys or configuration, and that "
        "cannot always be undone.",
    )


@tool(CHANGES)
async def pm5_write_ntag(
    pages: dict[str, str],
    key: str = "",
    *,
    permission: Annotated[Permission, Resolve(_ntag_permission)],
) -> dict[str, Any]:
    """Writes 4-byte pages to an NTAG/Ultralight ({"6": "01020304"}) and reads each one back.

    It first saves what was there, and stops at the first failure. The user confirms lock and
    configuration pages. key is the current password. To protect a tag, send the password, the PACK
    and the configuration together: they are written in a safe order, and the first two checked by
    authenticating, as they cannot be read.
    """
    if not pages or not all(_is_page(page) for page in pages):
        raise PM5Error("Pages go from 0 to 255")
    new_data = {int(page): hex_bytes(data) for page, data in pages.items()}
    password = hex_bytes(key) if key else ""
    # Checked again: the tag may have been swapped while the user was answering
    if delicate := await in_thread(ntag.delicate_pages, engine, new_data):
        require(permission, f"write to pages {delicate}")
    backup = new_capture(f"before_{timestamp()}", "nfc_hf", ".json")
    return await in_thread(ntag.write_pages, engine, new_data, backup, password)


def _is_page(text: str) -> bool:
    return bool(re.fullmatch(r"[0-9]{1,3}", text)) and int(text) <= 0xFF


class Emulation(NamedTuple):
    load: str
    simulate: str


EMULATIONS = {
    "ntag": Emulation("hf mfu eload", "hf mfu sim -t 7"),
    # Without -i it returns at once, and the emulation would end with the session, when idle
    "mifare_classic_1k": Emulation("hf mf eload --1k", "hf mf sim --1k -i"),
}


@tool(CHANGES)
async def pm5_emulate(
    action: Literal["start", "stop"],
    file: str = "",
    kind: Literal["ntag", "mifare_classic_1k"] = "ntag",
) -> dict[str, Any]:
    """Emulates a card from one of your dumps (.bin or .json) until stopped.

    It does not change any card.
    """
    if action == "stop":
        return await _stop_emulation()
    path = existing_file(file)
    emulation = EMULATIONS[kind]
    loaded = await in_thread(engine.run, f'{emulation.load} -f "{path}"', 60)
    if loaded.code:
        raise PM5Error(f"{path.name} could not be loaded: {redact(loaded.text)[0][-400:]}")
    audit.record(action="emulate", kind=kind, file=str(path))
    await in_thread(
        engine.launch,
        emulation.simulate,
        LONGEST_EMULATION,
        kind="emulation",
        then="hw break",  # not every command tells the Proxmark to stop when it is interrupted
    )
    return {"running": True, "next": "bring it to the reader; then pm5_emulate(action='stop')"}


async def _stop_emulation() -> dict[str, Any]:
    task = engine.task
    if not task or task.kind != "emulation":
        raise PM5Error("There is no emulation running")
    await in_thread(engine.finish, task)
    return {"stopped": True, "error": task.error or None} | present(
        task.result.text if task.result else ""
    )
