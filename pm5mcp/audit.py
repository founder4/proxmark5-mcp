# SPDX-License-Identifier: GPL-3.0-or-later
"""Local record of what changes something or gets confirmed. It never stores output or keys."""

from __future__ import annotations

import datetime as dt
import json
from typing import Any

from . import config
from .files import open_private


def record(**details: Any) -> None:
    entry = {"time": f"{dt.datetime.now():%Y-%m-%d %H:%M:%S}", **details}
    with open_private(config.AUDIT, "a") as log:
        log.write(json.dumps(entry, ensure_ascii=False) + "\n")
