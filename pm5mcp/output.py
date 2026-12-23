# SPDX-License-Identifier: GPL-3.0-or-later
"""Prepares the client's output for the agent: keys hidden and a reasonable length."""

from __future__ import annotations

import datetime as dt
import os
from collections.abc import Collection
from pathlib import Path
from typing import Any

from . import config
from .redact import redact

LONGEST_TEXT = 14_000  # characters


def present(
    text: str, *, show_keys: bool = False, secret_pages: Collection[int] = ()
) -> dict[str, Any]:
    """`secret_pages`: those of the tag in a trace that hold its password, PACK or key."""
    answer: dict[str, Any] = {}
    if not show_keys:
        text, hidden = redact(text, secret_pages)
        if hidden:
            answer["keys_hidden"] = hidden
    if len(text) > LONGEST_TEXT:
        answer["full_output"] = str(_save(text))
        half = LONGEST_TEXT // 2
        text = f"{text[:half]}\n[… trimmed …]\n{text[-half:]}"
    return answer | {"text": text}


def _save(text: str) -> Path:
    config.LOGS.mkdir(parents=True, exist_ok=True)
    path = config.LOGS / f"output_{dt.datetime.now():%Y-%m-%d_%H%M%S}.txt"
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w") as file:
        file.write(text)
    return path
