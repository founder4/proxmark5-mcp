# SPDX-License-Identifier: GPL-3.0-or-later
"""Local record of what changes something or gets confirmed. It never stores output or keys."""

from __future__ import annotations

import datetime as dt
import json
import os
from typing import Any

from . import config


def record(**details: Any) -> None:
    config.LOGS.mkdir(parents=True, exist_ok=True)
    entry = {"time": f"{dt.datetime.now():%Y-%m-%d %H:%M:%S}", **details}
    # os.open so that the file is private from the very first moment
    descriptor = os.open(config.AUDIT, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    with os.fdopen(descriptor, "a") as log:
        log.write(json.dumps(entry, ensure_ascii=False) + "\n")
