# SPDX-License-Identifier: GPL-3.0-or-later
"""Recovery over DFU, for a Proxmark that no longer boots."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import Any

from . import config
from .errors import NotAllowedError, PM5Error
from .firmware import FLASH_SIZE, looks_like_firmware

USB_ID = "2e3c:df11"
HOW_TO_ENTER = (
    "Unplug USB and switch it off. Hold the button, plug USB in and do not let go during the whole "
    "process: B and D light up and then go out"
)


def find() -> dict[str, Any]:
    devices = sorted(set(re.findall(r"\[([0-9a-f]{4}:[0-9a-f]{4})\]", _dfu_util("-l"))))
    return {"in_dfu": USB_ID in devices, "devices": devices, "how_to_enter": HOW_TO_ENTER}


def recover(image: Path) -> dict[str, Any]:
    """Writes the whole internal flash, bootrom included."""
    data = image.read_bytes()
    if len(data) > FLASH_SIZE or not looks_like_firmware(data):
        raise NotAllowedError(f"{image.name} does not look like a PM5 recovery image")
    if not find()["in_dfu"]:
        raise PM5Error("The Proxmark is not in DFU mode", HOW_TO_ENTER)
    output = _dfu_util("-d", USB_ID, "-a", "0", "-s", "0x08000000:leave", "-D", str(image))
    if "File downloaded successfully" not in output:
        raise PM5Error(
            f"dfu-util did not confirm the write: {output[-900:]}",
            "do not let go of the button and repeat",
        )
    return {"image": str(image), "output": output[-300:]}


def _dfu_util(*args: str) -> str:
    """No time limit: cutting a write halfway is the dangerous thing."""
    result = subprocess.run(
        [config.tool("dfu-util", "install it first"), *args],
        capture_output=True,
        text=True,
        errors="replace",
        start_new_session=True,
        check=False,
    )
    return result.stdout + result.stderr
