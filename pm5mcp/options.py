# SPDX-License-Identifier: GPL-3.0-or-later
"""Parses the arguments of a command the way the client does (getopt_long), from its help text.

The client accepts abbreviated long options (`--loa` for `--load`) and grouped short ones
(`-1p 11223344`), so looking for the literal text of an option is not enough to know what is being
asked for.
"""

from __future__ import annotations

import functools
import re
from collections import deque
from dataclasses import dataclass, field
from typing import NamedTuple

from .catalog import Command

_NAME = re.compile(r"(--[\w+-]+|-[^\s,-])(?:,\s*|\s+|$)")
_VALUE = re.compile(r"=?\s?[<\[]")


class Option(NamedTuple):
    main_name: str  # the long one if it has both, without dashes
    takes_value: bool


@dataclass
class Options:
    """What was asked for, by main name."""

    values: dict[str, list[str]] = field(default_factory=dict)
    positional: list[str] = field(default_factory=list)

    def has(self, *names: str) -> bool:
        return any(name in self.values for name in names)

    def value(self, name: str) -> str | None:
        """None if it is missing or repeated: there is no telling which one the client will use."""
        given = self.values.get(name, [])
        return given[0] if len(given) == 1 else None


class _NotUnderstoodError(Exception):
    pass


def parse(command: Command, args: list[str]) -> Options | None:
    """None if anything is not understood: the caller must then assume the worst."""
    try:
        return _ArgumentReader(accepted_options(command.help), args).read()
    except _NotUnderstoodError:
        return None


@functools.lru_cache(maxsize=2048)
def accepted_options(help_text: str) -> dict[str, Option]:
    """Every name in the "options" section of the help, long or short, without dashes."""
    section = re.search(r"^options:\n((?:.+\n?)*)", help_text, re.M)
    accepted: dict[str, Option] = {}
    for line in section.group(1).split("\n") if section else []:
        if re.match(r" {4}-", line):
            names, takes_value = _read_help_line(line[4:])
            if not names:
                continue  # not understood, so whoever uses it will be asked to confirm
            main_name = next((n for n in names if len(n) > 1), names[0])
            accepted |= {name: Option(main_name, takes_value) for name in names}
    return accepted


def _read_help_line(line: str) -> tuple[list[str], bool]:
    """`-b, --block <dec>    block number` → (["b", "block"], True)"""
    names: list[str] = []
    while match := _NAME.match(line):
        name = match.group(1)
        separator = match.group(0)[len(name) :]
        names.append(name.lstrip("-"))
        line = line[match.end() :]
        if "," not in separator:
            # A single space before "<" means a value; more, that the description starts
            return names, len(separator) == 1 and bool(_VALUE.match(line))
    return names, False


class _ArgumentReader:
    def __init__(self, accepted: dict[str, Option], args: list[str]) -> None:
        self._accepted = accepted
        self._pending = deque(args)
        self._options = Options()

    def read(self) -> Options:
        while self._pending:
            arg = self._pending.popleft()
            if arg == "--":
                raise _NotUnderstoodError
            if arg.startswith("--"):
                self._read_long(arg[2:])
            elif arg.startswith("-") and len(arg) > 1:
                self._read_group(arg[1:])
            else:
                self._options.positional.append(arg)
        return self._options

    def _read_long(self, text: str) -> None:
        name, equals, value = text.partition("=")
        option = self._accepted[self._complete(name)]
        if equals and not option.takes_value:
            raise _NotUnderstoodError
        if option.takes_value and not equals:
            value = self._next_value()
        self._add(option, value)

    def _complete(self, name: str) -> str:
        if name in self._accepted:
            return name
        candidates = [n for n in self._accepted if len(n) > 1 and n.startswith(name)]
        if len(candidates) != 1:
            raise _NotUnderstoodError
        return candidates[0]

    def _read_group(self, letters: str) -> None:
        while letters:
            letter, letters = letters[0], letters[1:]
            if letter not in self._accepted:
                raise _NotUnderstoodError
            option = self._accepted[letter]
            if option.takes_value:
                self._add(option, letters or self._next_value())
                return
            self._add(option, "")

    def _next_value(self) -> str:
        if not self._pending:
            raise _NotUnderstoodError
        return self._pending.popleft()

    def _add(self, option: Option, value: str) -> None:
        self._options.values.setdefault(option.main_name, []).append(value)
