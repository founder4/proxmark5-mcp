# SPDX-License-Identifier: GPL-3.0-or-later
"""Entry point: `python -m pm5mcp.server`, or the `pm5mcp` script."""

from __future__ import annotations

from .app import mcp
from .tools import cards, commands, flashing, sniffing

__all__ = ["cards", "commands", "flashing", "main", "sniffing"]


def main() -> None:
    mcp.run("stdio")


if __name__ == "__main__":
    main()
