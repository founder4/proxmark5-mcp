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


def looks_like_firmware(data: bytes) -> bool:
    """The vector table starts with a stack in RAM and a reset address in flash."""
    return len(data) > OS_START and data[3] == 0x20 and data[7] == 0x08


def image_version(data: bytes) -> str | None:
    match = re.search(rb"Iceman/[\w./-]+", data)
    return match.group(0).decode() if match else None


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
    folder = config.FIRMWARE / "backups" / _timestamp()
    folder.mkdir(parents=True, mode=0o700)
    with engine.exclusive("firmware backup") as port:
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
    engine.run(f'mem dump -f "{folder / "external_flash"}"', 120)
    return {
        "folder": str(folder),
        "file": str(flash),
        "sha256": _write_checksums(folder, folder.glob("*.bin")),
        "bootrom": image_version(data[:OS_START]),
        "os": image_version(data[OS_START:]),
        "both_reads_identical": True,
        "not_included": "FPGA, module firmware and factory data (EEPROM)",
    }


def _dump_flash(port: str, output: Path) -> Path:
    _run_client(
        [
            *("--incognito", "-p", port, "--dumpmem", str(output)),
            *("--dumpaddr", "0", "--dumplen", str(FLASH_SIZE)),
        ]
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
    _in_repo("make", f"-j{os.cpu_count() or 4}")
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
        "battery_module_support": _supports_module(),
    }


def _require_source() -> None:
    if not (config.REPO / "armsrc").is_dir():
        raise PM5Error(
            f"The Proxmark3 source code is not in {config.REPO}", "clone it and set PM5MCP_REPO"
        )


def _platform_has(pattern: str) -> bool:
    platform = config.REPO / "Makefile.platform"
    return platform.exists() and bool(re.search(pattern, platform.read_text(), re.M))


def _supports_module() -> bool:
    return _platform_has(r"^PLATFORM_EXTRAS=.*\bBWM\b")


def _in_repo(*command: str) -> str:
    search_path = os.pathsep.join([str(config.ROOT / ".venv/bin"), config.SEARCH_PATH])
    result = subprocess.run(
        command,
        cwd=config.REPO,
        env={**os.environ, "PATH": search_path},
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
    """Raises `NotAllowedError` unless it is safe to flash these parts on this device."""
    _require_source()
    if not parts or any(part not in PARTS for part in parts):
        raise NotAllowedError(f"Valid parts: {', '.join(PARTS)}")
    if not backups():
        raise NotAllowedError(
            "There is no valid backup of the firmware", "run pm5_firmware(action='backup') first"
        )
    if status["model"] != "PM5":
        raise NotAllowedError(f"The device identifies itself as {status['model']}, not as a PM5")
    for part, image in (("bootrom", BOOTROM), ("os", OS)):
        if part in parts:
            _check_same_version(image, status["client"])
    if "os" in parts and status["module"] and not _supports_module():
        raise NotAllowedError(
            "The device has the battery module, but the build has no support for it",
            "add PLATFORM_EXTRAS=BWM to Makefile.platform and build again",
        )
    if "module" in parts:
        _check_module(status)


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
    charge = status["battery"]["charge_pct"] if status["battery"] else None
    if charge is None or charge < LOWEST_CHARGE:
        raise NotAllowedError(
            f"The battery is at {charge} % and the module needs {LOWEST_CHARGE} %",
            "leave it charging",
        )


def flash(engine: Engine, parts: list[str]) -> dict[str, Any]:
    """Writes the parts. Call `check_flash` first."""
    log = config.LOGS / f"flash_{'_'.join(parts)}_{_timestamp()}.txt"
    log.parent.mkdir(parents=True, exist_ok=True)
    if "bootrom" in parts or "os" in parts:
        _flash_images(engine, parts, log)
    if "os" not in parts:  # with the OS, the client also updates the FPGA and the module
        _upgrade_peripherals(engine, parts, log)
    return {"parts": parts, "log": str(log)}


def _flash_images(engine: Engine, parts: list[str], log: Path) -> None:
    args = ["--flash"]
    if "bootrom" in parts:
        args += ["--unlock-bootloader", "--image", str(BOOTROM)]
    if "os" in parts:
        args += ["--image", str(OS)]
    if not {"os", "fpga"} <= set(parts):
        args.append("--no-fpga")
    if not {"os", "module"} <= set(parts):
        args.append("--no-bwm")
    with engine.exclusive("flashing") as port:
        output = _run_client(["--port", port, *args], log)
    if "All done" not in output:
        raise PM5Error(f"Flashing did not end well. Log: {log}. Last lines: {output[-600:]}")


def _upgrade_peripherals(engine: Engine, parts: list[str], log: Path) -> None:
    commands = {
        "fpga": f"pm5 fpga upgrade -f {FPGA.name}",
        "module": f'pm5 bwm upgrade -f "{MODULE}"',
    }
    for part, command in commands.items():
        if part not in parts:
            continue
        result = engine.run(command, 900)
        with log.open("a") as file:
            file.write(f"\n# {command}\n{result.text}\n")
        if result.code or result.interrupted:
            raise PM5Error(
                f"`{command}` ended with code {result.code}. Log: {log}. "
                f"Last lines: {result.text[-600:]}"
            )


# --- Helpers ---


def _run_client(args: list[str], log: Path | None = None) -> str:
    """Dump and flash modes. No time limit: cutting them halfway is the dangerous thing."""
    result = subprocess.run(
        [config.client(), *args],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
        start_new_session=True,
        umask=0o077,
        check=False,
    )
    output = clean(result.stdout)
    if log:
        log.write_text(output)
    if result.returncode:
        raise PM5Error(f"The client ended with error {result.returncode}: {output[-900:]}")
    return output


def _write_checksums(folder: Path, files: Iterable[Path]) -> dict[str, str]:
    checksums = {file.name: _sha256(file) for file in sorted(files)}
    lines = [f"{checksum}  {name}\n" for name, checksum in checksums.items()]
    (folder / "SHA256SUMS").write_text("".join(lines))
    return checksums


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _timestamp() -> str:
    return f"{dt.datetime.now():%Y-%m-%d_%H%M%S}"
