# SPDX-License-Identifier: GPL-3.0-or-later
"""Listening to a reader and a card, and analysing what was heard."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Literal, NamedTuple

from .. import traces
from ..app import READS, SAVES, engine, in_thread, tool
from ..engine import Task
from ..errors import PM5Error
from ..files import timestamp
from ..inputs import existing_file, hex_bytes, new_capture
from ..output import present
from ..session import run_offline

LONGEST_SNIFF = 6 * 3600  # seconds


class Sniff(NamedTuple):
    command: str
    needs_button: bool = False  # the firmware does not look at USB while it listens


SNIFFS = {
    "14a": Sniff("hf 14a sniff -i"),
    "14b": Sniff("hf 14b sniff"),
    "felica": Sniff("hf felica sniff"),
    "topaz": Sniff("hf topaz sniff"),
    "15": Sniff("hf 15 sniff", needs_button=True),
    "iclass": Sniff("hf iclass sniff", needs_button=True),
}


@tool(SAVES)
async def pm5_sniff(
    action: Literal["start", "stop", "view"],
    protocol: Literal["14a", "14b", "15", "iclass", "felica", "topaz"] = "14a",
    name: str = "",
    folder: str = "nfc_hf",
) -> dict[str, Any]:
    """Listens to the conversation between a reader and a card without taking part in it.

    start: the Proxmark antenna goes between the reader and the card. stop: saves the trace in
    captures/ and summarises it; name and folder are given here. For the detail, pm5_trace.
    15 and iclass are only stopped by one short press of the button: ask the user for it before
    calling stop.
    """
    if action == "start":
        return await _start_sniff(protocol)
    task = engine.task
    if not task or task.kind != "sniff" or task.details.get("collected"):
        raise PM5Error("There is no sniff running")
    if action == "view":
        return _view_sniff(task)
    return await _collect_sniff(task, name, folder)


async def _start_sniff(protocol: str) -> dict[str, Any]:
    sniff = SNIFFS[protocol]
    # Saved as soon as it ends, however it ends: any other command could clear it from the Proxmark
    path = new_capture(f"sniff_{protocol}_{timestamp()}", "unsorted", ".trace")
    await in_thread(
        engine.launch,
        sniff.command,
        float("inf") if sniff.needs_button else LONGEST_SNIFF,
        kind="sniff",
        then=f'trace save -f "{path}"',
        details={"protocol": protocol, "needs_button": sniff.needs_button, "path": path},
    )
    press = "one short press of the Proxmark button and " if sniff.needs_button else ""
    return {
        "running": True,
        "protocol": protocol,
        "next": f"bring the reader and the card together; then {press}pm5_sniff(action='stop')",
    }


def _view_sniff(task: Task) -> dict[str, Any]:
    path = task.details["path"]
    return {
        "running": not task.done,
        "protocol": task.details["protocol"],
        "error": task.error or None,
        "file": str(path) if task.done and path.exists() else None,
    }


async def _collect_sniff(task: Task, name: str, folder: str) -> dict[str, Any]:
    await in_thread(engine.finish, task, needs_button=task.details["needs_button"])
    if task.error:
        raise PM5Error(task.error)
    task.details["collected"] = True
    saved: Path = task.details["path"]
    if not saved.exists():
        output = task.result.text if task.result else ""
        return {"saved": False, "reason": "nothing was captured", "text": output[-400:]}
    path = saved.rename(new_capture(name or saved.stem, folder, ".trace"))
    summary = await in_thread(_summarize, path, task.details["protocol"])
    return {"saved": True, "file": str(path), "summary": summary}


@tool(READS)
async def pm5_trace(
    file: str,
    protocol: str = "14a",
    expected_pwd: str = "",
    expected_pack: str = "",
    detail: bool = True,
    show_keys: bool = False,
) -> dict[str, Any]:
    """Analyses a saved trace, even with the Proxmark busy or not connected.

    For 14a it summarises the NTAG conversation: pages read and written, and whether the password
    and PACK match the given ones, without showing them. protocol takes those of `trace list -t`
    (14a, 14b, 15, iclass, mf, des, seos…).
    """
    path = existing_file(file)
    if not re.fullmatch(r"[a-z0-9]{1,10}", protocol):
        raise PM5Error("Invalid protocol")
    summary = await in_thread(_summarize, path, protocol, expected_pwd, expected_pack)
    secret_pages = traces.secret_pages(traces.read(path)) if protocol == "14a" else set()
    if not detail:
        return {"summary": summary}
    listing = await in_thread(
        run_offline, f'trace load -f "{path}"', f"trace list -1 -t {protocol} -c"
    )
    shown = present(listing, show_keys=show_keys, secret_pages=secret_pages)
    return {"summary": summary} | shown


def _summarize(path: Path, protocol: str, pwd: str = "", pack: str = "") -> dict[str, Any]:
    frames = traces.read(path)
    if protocol != "14a":
        return {"frames": len(frames)}
    return traces.summarize_ntag(
        frames,
        pwd=bytes.fromhex(hex_bytes(pwd)) if pwd else None,
        pack=bytes.fromhex(hex_bytes(pack, 2)) if pack else None,
    )
