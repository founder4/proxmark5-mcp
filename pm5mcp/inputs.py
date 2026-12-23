# SPDX-License-Identifier: GPL-3.0-or-later
"""Checks what the agent sends before it becomes part of a client command."""

from __future__ import annotations

import datetime as dt
import re
from pathlib import Path

from . import config
from .errors import PM5Error


def hex_bytes(text: str, size: int = 4) -> str:
    digits = re.sub(r"[\s:]", "", text)
    if not re.fullmatch(rf"[0-9A-Fa-f]{{{size * 2}}}", digits):
        raise PM5Error(f"It has to be {size} bytes in hexadecimal")
    return digits.upper()


def existing_file(name: str) -> Path:
    """Relative paths are looked up in captures/."""
    path = Path(name).expanduser()
    if not path.is_absolute():
        path = config.CAPTURES / path
    if not path.is_file():
        raise PM5Error(f"{path} does not exist")
    if re.search(r"[\n\r'\";\\]", str(path)):
        raise PM5Error("The client does not support paths with quotes, backslashes or semicolons")
    return path


def new_capture(name: str, folder: str, extension: str = "") -> Path:
    """A free path inside captures/, so that nothing is ever overwritten.

    Without dots in the name: the client would take what follows for an extension, and change it.
    """
    name = re.sub(r"[^\w-]+", "_", name).strip("_") or "capture"
    parent = config.CAPTURES / (re.sub(r"[^\w-]+", "_", folder).strip("_") or "misc")
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = parent / (name + extension)
    # The client adds the extension of a dump itself, so any `name.*` counts as taken
    if path.exists() or any(parent.glob(name + ".*")):
        path = parent / f"{name}_{timestamp()}{extension}"
    return path


def timestamp() -> str:
    return f"{dt.datetime.now():%Y-%m-%d_%H%M%S}"
