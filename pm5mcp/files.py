# SPDX-License-Identifier: GPL-3.0-or-later
"""Names and permissions of what we save."""

from __future__ import annotations

import datetime as dt
import os
from pathlib import Path
from typing import IO, Any


def timestamp() -> str:
    return f"{dt.datetime.now():%Y-%m-%d_%H%M%S}"


def open_private(path: Path, mode: str) -> IO[Any]:
    """Only for the user, from the very first moment: it may hold keys."""
    path.parent.mkdir(parents=True, exist_ok=True)
    return open(path, mode, opener=lambda name, flags: os.open(name, flags, 0o600))
