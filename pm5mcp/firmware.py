# SPDX-License-Identifier: GPL-3.0-or-later
"""Firmware backup, build and flashing."""

from __future__ import annotations

import datetime as dt
import hashlib
import os
import re
import shutil
import subprocess
from collections.abc import Iterable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from . import config
from .errors import NotAllowedError, PM5Error
from .files import open_private, timestamp
from .ports import is_wireless
from .session import clean

if TYPE_CHECKING:
    from .engine import Engine

FLASH_SIZE = 1024 * 1024
OS_START = 0x4000  # the bootrom goes before
PARTS = ("bootrom", "os", "fpga", "module")
LOWEST_CHARGE = 50  # percent that the module asks for to update itself

BOOTROM = config.REPO / "bootrom/obj/bootrom.elf"
OS = config.REPO / "armsrc/obj/fullimage.elf"
# Same code as OS from an earlier linking stage, which still has the symbols
OS_WITH_SYMBOLS = config.REPO / "armsrc/obj/fullimage.stage1.elf"
RECOVERY = config.REPO / "recovery/recovery.bin"
FPGA = config.REPO / "client/resources/fpga_pm5.bin"
MODULE = config.REPO / "client/resources/proxmark5_ble_wifi_module.bin"
IMAGES = (BOOTROM, OS, RECOVERY, FPGA, MODULE)

ESP_DESCRIPTOR = b"\x32\x54\xcd\xab"  # marks the application descriptor of an ESP32 image

# How to update each peripheral, and what the client says when it ends well
UPGRADES = {
    "fpga": (f"pm5 fpga upgrade -f {FPGA.name}", "firmware upgrade successful"),
    "module": (f'pm5 bwm upgrade -f "{MODULE}"', "firmware upload finalized"),
}


# The `version_information_t` of the source: magic, two ones, state of the source tree, version
VERSION = re.compile(rb"PM[35]V\x01\x01([\x00-\x02])([^\0]{1,49})\0")
TREE_STATES = {0: "-unclean", 1: "", 2: "-suspect"}


def looks_like_firmware(data: bytes) -> bool:
    """The vector table starts with a stack in RAM and a reset address in flash."""
    return len(data) > OS_START and data[3] == 0x20 and data[7] == 0x08


def image_version(data: bytes) -> str | None:
    """As `hw version` shows it: the client adds the state of the source tree to the version."""
    match = VERSION.search(data)
    if not match:
        return None
    version = match[2].decode(errors="replace") + TREE_STATES[match[1][0]]
    return version.split()[0]


def built_version(image: Path) -> str | None:
    return image_version(image.read_bytes()) if image.exists() else None


def module_version() -> str | None:
    """Version of the module firmware that comes with the client."""
    if not MODULE.exists():
        return None
    header = MODULE.read_bytes()[:0x60]
    if header[0x20:0x24] != ESP_DESCRIPTOR:
        return None
    return header[0x30:0x50].split(b"\0")[0].decode(errors="replace")


# --- Backups ---


def back_up(engine: Engine) -> dict[str, Any]:
    """Reads the internal flash twice, to be sure, and the external memory once."""
    folder = config.FIRMWARE / "backups" / timestamp()
    with engine.exclusive("firmware backup") as port:
        if is_wireless(port):
            raise NotAllowedError(
                "The firmware is not backed up over the air: parts of it can get lost on the way",
                "connect the USB cable",
            )
        folder.mkdir(parents=True, mode=0o700)
        first, second = (_dump_flash(port, folder / name) for name in ("first", "second"))
    data = first.read_bytes()
    if len(data) != FLASH_SIZE or data != second.read_bytes():
        raise PM5Error(
            f"The two reads differ or are incomplete; they were left in {folder}",
            "repeat the backup",
        )
    if not looks_like_firmware(data):
        raise PM5Error(f"The backup does not look like firmware; it was left in {folder}")
    second.unlink()
    flash = first.rename(folder / "internal_flash.bin")
    external = engine.run(f'mem dump -f "{folder / "external_flash"}"', 120)
    answer: dict[str, Any] = {
        "folder": str(folder),
        "file": str(flash),
        "sha256": _write_checksums(folder, folder.glob("*.bin")),
        "bootrom": image_version(data[:OS_START]),
        "os": image_version(data[OS_START:]),
        "both_reads_identical": True,
        "not_included": "FPGA, module firmware and factory data (EEPROM)",
    }
    if external.code or external.interrupted or not (folder / "external_flash.bin").is_file():
        answer["warning"] = f"The external memory was not saved: {external.text[-300:]}"
    return answer


def _dump_flash(port: str, output: Path) -> Path:
    _run_client(
        [
            *("--incognito", "-p", port, "--dumpmem", str(output)),
            *("--dumpaddr", "0", "--dumplen", str(FLASH_SIZE)),
        ],
        config.LOGS / f"backup_{output.parent.name}_{output.name}.txt",
    )
    return output.with_suffix(".bin")


def backups() -> list[Path]:
    """Internal flash backups whose checksum still matches, oldest first."""
    folders = sorted((config.FIRMWARE / "backups").glob("*/"), key=lambda folder: folder.name)
    return [file for folder in folders for file in sorted(folder.glob("*.bin")) if _is_valid(file)]


def _is_valid(backup: Path) -> bool:
    checksums = backup.with_name("SHA256SUMS")
    return (
        backup.stat().st_size == FLASH_SIZE
        and checksums.exists()
        and looks_like_firmware(backup.read_bytes())
        and _sha256(backup) in checksums.read_text()
    )


# --- Build ---


def build(*, update: bool = False) -> dict[str, Any]:
    """Builds client and firmware, and keeps a copy of the images."""
    _require_source()
    if not _platform_has(r"^PLATFORM=PM5$"):
        raise PM5Error(
            "Makefile.platform does not set PLATFORM=PM5",
            "with the battery module, add PLATFORM_EXTRAS=BWM too",
        )
    previous = _in_repo("git", "rev-parse", "--short", "HEAD")
    if update:
        _in_repo("git", "pull", "--ff-only")
    commit = _in_repo("git", "rev-parse", "--short", "HEAD")
    _make(commit)
    missing = [image.name for image in IMAGES if not image.exists()]
    if missing:
        raise PM5Error(f"Built, but some images are missing: {', '.join(missing)}")

    folder = config.FIRMWARE / "builds" / f"{dt.date.today()}_{commit}"
    folder.mkdir(parents=True, exist_ok=True)
    for image in IMAGES:
        shutil.copy2(image, folder / image.name)
    _write_checksums(folder, [folder / image.name for image in IMAGES])
    return {
        "folder": str(folder),
        "commit": commit,
        "previous_commit": previous,
        "version": built_version(OS),
        "battery_module_support": supports_module(),
    }


def _make(commit: str) -> None:
    """From scratch if what is built is another version: its leftovers could end up in this one."""
    from_scratch = commit not in (built_version(OS) or "")
    if from_scratch:
        _in_repo("make", "clean")
    try:
        _in_repo("make", f"-j{os.cpu_count() or 4}")
    except PM5Error as error:
        if not from_scratch:
            raise
        raise PM5Error(
            str(error), "the previous client was removed: nothing works until a build succeeds"
        ) from None


def _require_source() -> None:
    if not (config.REPO / "armsrc").is_dir():
        raise PM5Error(
            f"The Proxmark3 source code is not in {config.REPO}", "clone it and set PM5MCP_REPO"
        )


def _platform_has(pattern: str) -> bool:
    platform = config.REPO / "Makefile.platform"
    return platform.exists() and bool(re.search(pattern, platform.read_text(), re.M))


def supports_module() -> bool:
    return _platform_has(r"^PLATFORM_EXTRAS=.*\bBWM\b")


def _in_repo(*command: str) -> str:
    result = subprocess.run(
        command,
        cwd=config.REPO,
        env={**os.environ, "PATH": config.SEARCH_PATH},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        errors="replace",
        timeout=900,
        check=False,
    )
    if result.returncode:
        output = (result.stdout + result.stderr)[-1500:]
        raise PM5Error(f"`{' '.join(command)}` failed: {output}")
    return result.stdout.strip()


# --- Flash ---


def check_flash(parts: list[str], status: dict[str, Any]) -> None:
    """Raises `NotAllowedError` unless it is safe to flash these parts on this device.

    If its status is not readable, the user has to confirm what device it is.
    """
    _require_source()
    if not parts or any(part not in PARTS for part in parts):
        raise NotAllowedError(f"Valid parts: {', '.join(PARTS)}")
    if not backups():
        raise NotAllowedError(
            "There is no valid backup of the firmware", "run pm5_firmware(action='backup') first"
        )
    if is_wireless(status["connection"]):
        _check_wireless(parts, status)
    if not status["readable"]:
        _check_unreadable(parts)
    elif status["model"] != "PM5":
        raise NotAllowedError(f"The device identifies itself as {status['model']}, not as a PM5")
    for part, image in (("bootrom", BOOTROM), ("os", OS)):
        if part in parts:
            _check_same_version(image, status["client"])
    if "os" in parts and status["module"] and not supports_module():
        raise NotAllowedError(
            "The device has the battery module, but the build has no support for it",
            "add PLATFORM_EXTRAS=BWM to Makefile.platform and build again",
        )
    if "module" in parts:
        _check_module(status)


def _check_wireless(parts: list[str], status: dict[str, Any]) -> None:
    """If the link drops halfway, the bootrom has to be there to try again."""
    if {"bootrom", "module"} & set(parts):
        raise NotAllowedError(
            "The bootrom and the module are not flashed over the air: a cut halfway could leave "
            "the Proxmark unable to start, or without its wireless link",
            "connect the USB cable",
        )
    _check_charge(status, "flashing over the air needs")


def _check_unreadable(parts: list[str]) -> None:
    """The rest needs the new OS already in place, or the charge of the battery."""
    if "os" not in parts or "module" in parts:
        raise NotAllowedError(
            "The firmware speaks another protocol, so the status of the device cannot be read",
            "flash the os first, and the module once the client understands the device",
        )


def _check_same_version(image: Path, client: str | None) -> None:
    version = built_version(image)
    if version is None or version != client:
        raise NotAllowedError(
            f"{image.name} ({version}) is not the same version as the client ({client})",
            "build with pm5_firmware(action='build')",
        )


def _check_module(status: dict[str, Any]) -> None:
    if not status["module"]:
        raise NotAllowedError("The battery module is not detected")
    _check_charge(status, "the module needs")


def _check_charge(status: dict[str, Any], what_needs_it: str) -> None:
    charge = status["battery"]["charge_pct"] if status["battery"] else None
    if charge is None or charge < LOWEST_CHARGE:
        raise NotAllowedError(
            f"The battery is at {charge} % and {what_needs_it} {LOWEST_CHARGE} %",
            "leave it charging",
        )


def flash(engine: Engine, parts: list[str]) -> dict[str, Any]:
    """Writes the parts. Call `check_flash` first."""
    logs = []
    if "bootrom" in parts or "os" in parts:
        logs.append(_flash_images(engine, parts))
    if "os" not in parts:  # with the OS, the client also updates the FPGA and the module
        logs += [_upgrade(engine, part) for part in UPGRADES if part in parts]
    return {"parts": parts, "logs": [str(log) for log in logs]}


def _flash_images(engine: Engine, parts: list[str]) -> Path:
    args = ["--flash"]
    if "bootrom" in parts:
        args += ["--unlock-bootloader", "--image", str(BOOTROM)]
    if "os" in parts:
        args += ["--image", str(OS)]
    if not {"os", "fpga"} <= set(parts):
        args.append("--no-fpga")
    if not {"os", "module"} <= set(parts):
        args.append("--no-bwm")
    log = config.LOGS / f"flash_{'_'.join(parts)}_{timestamp()}.txt"
    with engine.exclusive("flashing") as port:
        output = _run_client(["--port", port, *args], log)
    if "All done" not in output:
        raise PM5Error(f"Flashing did not end well. Log: {log}. Last lines: {output[-600:]}")
    return log


def _upgrade(engine: Engine, part: str) -> Path:
    """In a client of its own: the one of the session has a time limit, and dies with the server."""
    command, success = UPGRADES[part]
    log = config.LOGS / f"flash_{part}_{timestamp()}.txt"
    with engine.exclusive(f"flashing the {part}") as port:
        output = _run_client(["--incognito", "-p", port, "-c", command], log)
    if success not in output:
        raise PM5Error(f"`{command}` did not end well. Log: {log}. Last lines: {output[-600:]}")
    return log


# --- Helpers ---


def _run_client(args: list[str], log: Path) -> str:
    """Dump and flash modes, and commands that must not be cut halfway."""
    code, output = run_to_the_end([config.client(), *args], log)
    if code:
        raise PM5Error(f"The client ended with error {code}. Log: {log}. {output[-900:]}")
    return output


def run_to_the_end(command: list[str], log: Path) -> tuple[int, str]:
    """Runs what is dangerous to cut halfway: without a time limit, and even if the server dies.

    That is why it writes straight to `log`. Through a pipe, the death of the server would kill it
    as soon as it printed another line (SIGPIPE). Returns its exit code and its output.
    """
    with open_private(log, "wb") as output:
        result = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            umask=0o077,
            check=False,
        )
    text = clean(log.read_text(errors="replace"))
    log.write_text(text)
    return result.returncode, text


def _write_checksums(folder: Path, files: Iterable[Path]) -> dict[str, str]:
    checksums = {file.name: _sha256(file) for file in sorted(files)}
    lines = [f"{checksum}  {name}\n" for name, checksum in checksums.items()]
    (folder / "SHA256SUMS").write_text("".join(lines))
    return checksums


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()
