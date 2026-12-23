# SPDX-License-Identifier: GPL-3.0-or-later
"""Command catalogue, generated from the compiled client itself.

`doc/commands.json` is not used: the upstream generator (`pm3_help2json.py`) loses the first command
of every group, and a command missing from the catalogue would be a command without a risk level.
"""

from __future__ import annotations

import functools
import json
import re
import shlex
import subprocess
from dataclasses import dataclass
from typing import Any

from . import config
from .errors import InvalidCommandError, PM5Error

FEWEST_COMMANDS = 300  # fewer than this means that the client printed something else
MOST_WORDS = 6
SEPARATOR = re.compile(r"^(?:-{60,}|={60,})$", re.M)
# The client only understands quotes at the start of a value, and closes them with either kind
TOKENS = re.compile(r"""(?:\s*(?:"[^"'\\]*"|'[^"'\\]*'|[^\s"'\\]+)(?=\s|$))*\s*""")


@dataclass(frozen=True)
class Command:
    name: str
    summary: str
    offline: bool  # works without a Proxmark
    help: str = ""


def resolve(line: str) -> tuple[Command, list[str]]:
    """Splits a line into command and arguments.

    It requires the exact name: the client accepts abbreviations (`hf mf wr`) that would dodge the
    risk check.
    """
    if re.search(r"[;\n\r\0]", line):
        raise InvalidCommandError("One command per call, without `;` or line breaks")
    if not TOKENS.fullmatch(line):
        raise InvalidCommandError(
            "Quotes can only wrap a whole value, and backslashes are not allowed"
        )
    words = shlex.split(line)
    commands = load()
    for length in range(min(len(words), MOST_WORDS), 0, -1):
        name = " ".join(words[:length])
        if name in commands:
            rest = words[length:]
            is_group = any(other.startswith(name + " ") for other in commands)
            if rest and is_group:
                break  # "hf mf wr ...": what follows is neither an option nor a command
            return commands[name], rest
    similar = ", ".join(command.name for command in search(line, 6)) or "none"
    raise InvalidCommandError(
        f"`{line}` is not an exact client command", f"write it in full; similar: {similar}"
    )


def search(text: str, limit: int = 25) -> list[Command]:
    """Best matches first."""
    words = [word for word in re.split(r"[^a-z0-9]+", text.lower()) if word]
    scored = [
        (_relevance(command, words), command)
        for command in load().values()
        if not command.name.endswith("help")
    ]
    matches = [(score, command) for score, command in scored if score]
    matches.sort(key=lambda match: (-match[0], len(match[1].name), match[1].name))
    return [command for _, command in matches[:limit]]


def _relevance(command: Command, words: list[str]) -> int:
    name, summary, help_text = command.name.lower(), command.summary.lower(), command.help.lower()
    return sum(
        6 * (word in name.split())
        + 3 * (word in name)
        + 2 * (word in summary)
        + (word in help_text)
        for word in words
    )


def load() -> dict[str, Command]:
    """The commands of the client as it is now: it may be built again while the server runs."""
    return _load(_client_build())


@functools.lru_cache(maxsize=1)
def _load(build: tuple[str, int]) -> dict[str, Command]:
    saved = _read_saved(build)
    commands = saved if saved is not None else generate()
    return {name: Command(name, **fields) for name, fields in commands.items()}


def _read_saved(build: tuple[str, int]) -> dict[str, dict[str, Any]] | None:
    """The saved catalogue, or None if it is missing or belongs to another build of the client."""
    try:
        saved = json.loads(config.CATALOG.read_text())
    except (OSError, ValueError):
        return None
    return saved["commands"] if saved.get("client") == list(build) else None


def _client_build() -> tuple[str, int]:
    return config.client(), config.CLIENT.stat().st_mtime_ns


def generate() -> dict[str, dict[str, Any]]:
    """Asks the client for its commands and saves them."""
    commands = parse_dump(_dump("--markdown"), _dump("--fulltext"))
    if len(commands) < FEWEST_COMMANDS:
        raise PM5Error(f"The client only listed {len(commands)} commands; they were not saved")
    config.CACHE.mkdir(parents=True, exist_ok=True)
    # Renamed when complete, as another server may be reading it
    partial = config.CATALOG.with_suffix(".tmp")
    partial.write_text(json.dumps({"client": _client_build(), "commands": commands}))
    partial.replace(config.CATALOG)
    _load.cache_clear()
    return commands


def _dump(option: str) -> str:
    result = subprocess.run(
        [config.client(), "--incognito", option],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    return re.sub(r"\x1b\[[0-9;]*m", "", result.stdout)


def parse_dump(markdown: str, fulltext: str) -> dict[str, dict[str, Any]]:
    """`--markdown` gives the complete list; `--fulltext`, the help of each command."""
    commands: dict[str, dict[str, Any]] = {}
    for row in re.finditer(r"^\|`([^`]+)`\s*\|([YN])\s*\|`(.*)`\s*$", markdown, re.M):
        name = " ".join(row.group(1).split())
        commands[name] = {
            "summary": row.group(3).strip(),
            "offline": row.group(2) == "Y",
            "help": "",
        }
    for block in SEPARATOR.split(fulltext):
        title, *body = block.strip("\n").split("\n")
        name = " ".join(title.split())
        if name in commands and body and body[0].startswith("available offline:"):
            commands[name]["help"] = "\n".join(line.rstrip() for line in body[1:]).strip()
    return commands
