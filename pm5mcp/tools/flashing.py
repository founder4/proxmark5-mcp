# SPDX-License-Identifier: GPL-3.0-or-later
"""Backing up, building, flashing, recovering and analysing the firmware."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Annotated, Any, Literal

import anyio
from mcp.server.mcpserver import Context, Resolve

from .. import audit, catalog, config, dfu, elf, firmware, re_bridge, risk, status
from ..app import CHANGES, SAVES, engine, in_thread, tool, with_progress
from ..errors import PM5Error
from ..permission import NOT_ASKED, Permission, Question, ask, require
from ..ports import choose_port, is_wireless

BACK_UP_FIRST = "run pm5_firmware(action='backup') first"
BUILD_FIRST = "run pm5_firmware(action='build') first"
NEEDS_PRESENCE = {"bootrom", "module"}  # if these go wrong, somebody has to be there
UNREADABLE = (
    "Its firmware speaks another protocol, so what is connected could not be checked: confirm only "
    "if it is a Proxmark5."
)
NO_MODULE_SUPPORT = "The build does not support the battery module: only if yours does not have it."
RESTART = 3  # seconds the Proxmark takes to come back after flashing
RESTART_WIRELESS = 10


@tool(CHANGES)
async def pm5_firmware(
    ctx: Context,
    action: Literal["list", "backup", "compare", "build"],
    file: str = "",
    update: bool = False,
) -> dict[str, Any]:
    """Firmware backups and images. It does not flash.

    backup: reads the flash twice and saves it. compare: tells whether a backup (or the last one)
    is exactly what was built. build: builds for the PM5; update=True pulls the latest from the
    repository first.
    """
    if action == "backup":
        return await with_progress(ctx, "reading the flash", firmware.back_up, engine)
    if action == "build":
        return await with_progress(ctx, "building", _build, update=update)
    if action == "compare":
        return await in_thread(_compare, file)
    return await in_thread(_list)


def _build(*, update: bool) -> dict[str, Any]:
    # It replaces the client, so nobody can be using it
    with engine.turn("build", can_be_stopped=False):
        engine.release()
        answer = firmware.build(update=update)
        answer["commands"] = len(catalog.generate())
    answer["unclassified"] = [
        command.name
        for command in catalog.load().values()
        if risk.risk_by_name(command).reason == risk.UNCLASSIFIED
    ]
    return answer


def _list() -> dict[str, Any]:
    return {
        "backups": [str(path) for path in firmware.backups()],
        "images": {image.name: str(image) for image in firmware.IMAGES if image.exists()},
        "built_version": firmware.built_version(firmware.OS),
        "module_available": firmware.module_version(),
    }


def _compare(file: str) -> dict[str, Any]:
    path = _existing(file) if file else _last_backup()
    if not (firmware.BOOTROM.exists() and firmware.OS.exists()):
        raise PM5Error("There are no built images to compare with", BUILD_FIRST)
    dump = path.read_bytes()
    return {
        "backup": str(path),
        "bootrom": firmware.image_version(dump[: firmware.OS_START]),
        "os": firmware.image_version(dump[firmware.OS_START :]),
        "result": [elf.compare(dump, image) for image in (firmware.BOOTROM, firmware.OS)],
    }


async def _flash_permission(parts: list[str]) -> Question:
    try:
        readable = await in_thread(_check_flash, parts)
    except (PM5Error, OSError, subprocess.SubprocessError):
        return NOT_ASKED  # it cannot be flashed: the tool will say why, no need to ask
    if not _needs_permission(parts, readable=readable):
        return NOT_ASKED
    consequences = (
        "While it lasts, do not unplug it, move it or touch the button. Confirm only if you are "
        "next to it."
    )
    if not readable:
        consequences += f"\n\n{UNREADABLE}"
        if not firmware.supports_module():
            consequences += f" {NO_MODULE_SUPPORT}"
    return ask(f"flash {', '.join(parts)}", consequences)


def _needs_permission(parts: list[str], *, readable: bool) -> bool:
    return bool(NEEDS_PRESENCE & set(parts)) or not readable


@tool(CHANGES)
async def pm5_flash(
    ctx: Context,
    parts: list[Literal["bootrom", "os", "fpga", "module"]],
    *,
    permission: Annotated[Permission, Resolve(_flash_permission)],
) -> dict[str, Any]:
    """Writes the firmware that was built, and checks the result. Experimental: tell the user.

    The user, who has to be next to it, confirms bootrom and module. It requires a valid backup,
    image and client of the same version and, for the module, 50 % battery. If the firmware speaks
    another protocol than the client, start with the os: the user confirms that too.
    """
    chosen: list[str] = list(dict.fromkeys(parts))
    readable = await in_thread(_check_flash, chosen)
    if _needs_permission(chosen, readable=readable):
        require(permission, f"flash {', '.join(chosen)}")
    audit.record(action="flash", parts=chosen)
    answer = await with_progress(ctx, "flashing: do not unplug it", firmware.flash, engine, chosen)
    await anyio.sleep(RESTART_WIRELESS if is_wireless(choose_port()) else RESTART)
    answer["status"] = await in_thread(status.read, engine)
    audit.record(action="flashed", parts=chosen, versions_match=answer["status"]["versions_match"])
    return answer


def _check_flash(parts: list[str]) -> bool:
    """Fails if they cannot be flashed. Returns whether the status of the device was readable."""
    found = status.read_to_flash(engine)
    firmware.check_flash(parts, found)
    return bool(found["readable"])


async def _dfu_permission(action: str, file: str = "") -> Question:
    if action != "recover":
        return NOT_ASKED
    try:
        await in_thread(_recovery_image, file)
    except (PM5Error, OSError, subprocess.SubprocessError):
        return NOT_ASKED  # it cannot be recovered: the tool will say why, no need to ask
    return ask(
        f"rewrite bootrom and OS over DFU with {file or 'the recovery image'}",
        "Keep the button pressed and do not unplug it until it finishes.",
    )


@tool(CHANGES)
async def pm5_dfu(
    ctx: Context,
    action: Literal["find", "recover"],
    file: str = "",
    *,
    permission: Annotated[Permission, Resolve(_dfu_permission)],
) -> dict[str, Any]:
    """Last resort if the Proxmark does not boot: recovery over DFU. Experimental: tell the user.

    find: tells whether it is in DFU mode and how to enter it. recover: writes the recovery image
    that was built, or one of your own 1 MB backups if file is given.
    """
    if action == "find":
        return await in_thread(dfu.find)
    image = await in_thread(_recovery_image, file)
    require(permission, f"recover over DFU with {image.name}")
    audit.record(action="dfu", image=str(image))
    return await with_progress(ctx, "recovering: do not unplug it", dfu.recover, image)


def _recovery_image(file: str) -> Path:
    """The image to write, once it is known that it can be."""
    image = _existing(file or str(firmware.RECOVERY))
    dfu.check(image)
    return image


@tool(SAVES)
async def pm5_prepare_re(source: str = "last_backup") -> dict[str, Any]:
    """Prepares the firmware for analysis with REA (Ghidra).

    source: `last_backup`, `built` (the built images, with symbols) or the path of an internal
    flash dump. A dump becomes two ELF files mapped at their real address, with the function
    starts marked.
    """
    if source == "built":
        return _built_elfs()
    dump = await in_thread(_last_backup) if source == "last_backup" else _existing(source)
    folder = config.FIRMWARE / "re" / dump.parent.name
    return await in_thread(re_bridge.prepare, dump, folder)


def _built_elfs() -> dict[str, Any]:
    images = {"bootrom": firmware.BOOTROM, "os": firmware.OS_WITH_SYMBOLS}
    if missing := [str(path) for path in images.values() if not path.is_file()]:
        raise PM5Error(f"Missing: {', '.join(missing)}", BUILD_FIRST)
    return {part: {"elf": str(path)} for part, path in images.items()} | {
        "next": "open them in REA with open_binary"
    }


def _last_backup() -> Path:
    available = firmware.backups()
    if not available:
        raise PM5Error("There is no valid backup", BACK_UP_FIRST)
    return available[-1]


def _existing(file: str) -> Path:
    path = Path(file).expanduser()
    if not path.is_file():
        raise PM5Error(f"{path} does not exist")
    return path
