# SPDX-License-Identifier: GPL-3.0-or-later
"""Paths and settings. Everything can be changed with PM5MCP_* environment variables."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

from .errors import PM5Error


def _path(variable: str) -> Path | None:
    value = os.environ.get(variable)
    return Path(value).expanduser().resolve() if value else None


# Workspace: the folder holding repos/proxmark3 if the server lives inside it, otherwise ~/pm5mcp
_nearby = Path(__file__).resolve().parents[2]
ROOT = _path("PM5MCP_ROOT") or (
    _nearby if (_nearby / "repos/proxmark3").is_dir() else Path.home() / "pm5mcp"
)
# Proxmark3 source tree, already built. Only needed for the firmware tools
REPO = _path("PM5MCP_REPO") or ROOT / "repos" / "proxmark3"
_built = REPO / "client" / "proxmark3"

CAPTURES = ROOT / "captures"
FIRMWARE = ROOT / "firmware"
LOGS = ROOT / "logs"
AUDIT = LOGS / "pm5mcp.jsonl"
WORKER = Path(__file__).with_name("worker.py")
GUARD = Path(__file__).with_name("guard.py")
LIVE = Path(__file__).with_name("live.py")
CACHE = _path("PM5MCP_CACHE") or Path.home() / ".cache" / "pm5mcp"
CATALOG = CACHE / "commands.json"

# Where to look for programs besides PATH: MCP clients often start servers with a minimal one
SEARCH_PATH = os.pathsep.join(
    [
        os.environ.get("PATH", ""),
        "/opt/homebrew/bin",
        "/usr/local/bin",
        "/usr/bin",
        "/bin",
        "/usr/sbin",
        "/sbin",
    ]
)
CLIENT = _path("PM5MCP_CLIENT") or (
    _built if _built.exists() else Path(shutil.which("proxmark3", path=SEARCH_PATH) or _built)
)

# Fixed port, wireless or not; empty = the only Proxmark connected over USB
PORT = os.environ.get("PM5MCP_PORT", "")
# What to use when there is none over USB, e.g. "tcp:Proxmark5.local" or "ble:Proxmark5"
WIRELESS = os.environ.get("PM5MCP_WIRELESS", "")
# Seconds without use before the port is released, so that other programs can have it
IDLE = float(os.environ.get("PM5MCP_IDLE", "20"))


def client() -> str:
    """Path of the Proxmark3 client."""
    if not CLIENT.is_file():
        raise PM5Error(
            "The proxmark3 client was not found",
            "set PM5MCP_CLIENT, or PM5MCP_REPO to its built source tree",
        )
    return str(CLIENT)


def tool(name: str, hint: str = "") -> str:
    """Path of an installed program."""
    path = shutil.which(name, path=SEARCH_PATH)
    if not path:
        raise PM5Error(f"{name} is not installed", hint)
    return path
