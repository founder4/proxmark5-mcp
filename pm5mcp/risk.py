# SPDX-License-Identifier: GPL-3.0-or-later
"""Decides how much harm a command can do before running it."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from .catalog import Command
from .ntag import PWD_AUTH, SYSTEM_PAGES, WRITE
from .options import Options, parse
from .risk_rules import (
    BLOCK_WRITES,
    BLOCKED,
    BY_NAME,
    EMV_GET_DATA,
    LEVEL_BY_VERB,
    LOCAL_GROUPS,
    OVERRIDES,
    PROPRIETARY_CLASSES,
    READ_14A,
    READ_INSTRUCTIONS,
    READ_TOPAZ,
    WARNINGS,
    Level,
    UserBlocks,
)

UNCLASSIFIED = "unclassified command"
ATTEMPT_LIMIT = (
    "if the password is wrong and the tag limits attempts (AUTHLIM), it can lock itself for good"
)


@dataclass(frozen=True)
class Risk:
    level: Level
    reason: str = ""

    @property
    def needs_confirmation(self) -> bool:
        return self.level is Level.IRREVERSIBLE


UNKNOWN_RAW = Risk(Level.IRREVERSIBLE, "a raw command to the card that is not a known read")


def evaluate(command: Command, args: list[str]) -> Risk:
    """Risk of running the command with these arguments."""
    by_name = risk_by_name(command)
    if by_name.level is Level.BLOCKED:
        return by_name
    if args in (["-h"], ["--help"]):
        return Risk(Level.LOCAL)

    rule = RULES.get(command.name)
    takes_password = command.name.startswith(("hf mfu ", "lf t55xx "))
    if rule is None and (by_name.needs_confirmation or not takes_password):
        return by_name

    options = parse(command, args)
    if options is None:
        return Risk(Level.IRREVERSIBLE, "its options are not understood")
    risk = (rule(options) if rule else None) or by_name
    return _with_password_risk(command, options, risk)


def risk_by_name(command: Command) -> Risk:
    """Risk of the command by its name alone, whatever its arguments."""
    if command.name in BLOCKED:
        return Risk(Level.BLOCKED, BLOCKED[command.name])
    for level, commands in BY_NAME.items():
        if command.name in commands:
            return Risk(level, commands[command.name])
    if command.name.startswith(LOCAL_GROUPS):
        return Risk(Level.LOCAL)
    return _risk_by_verb(command)


def _risk_by_verb(command: Command) -> Risk:
    level = LEVEL_BY_VERB.get(command.name.split()[-1])
    if level is None or (level is Level.LOCAL and not command.offline):
        return Risk(Level.IRREVERSIBLE, UNCLASSIFIED)
    if level is Level.IRREVERSIBLE:
        return Risk(level, "it changes keys, permissions or counters, or erases card data")
    if level is Level.WRITE:
        return _risk_of_writing(command)
    return Risk(level)


def _risk_of_writing(command: Command) -> Risk:
    writes_to_the_device = command.name.startswith(("hw ", "pm5 ", "mem "))
    warning = WARNINGS.search(command.help)
    if warning and not writes_to_the_device:
        return Risk(Level.IRREVERSIBLE, f'the client\'s help warns about it ("{warning.group(0)}")')
    return Risk(Level.WRITE)


def _with_password_risk(command: Command, options: Options, risk: Risk) -> Risk:
    """Sending a password is a risk of its own, even just to read."""
    if risk.level not in (Level.READ, Level.WRITE):
        return risk
    if command.name.startswith("lf t55xx ") and options.has("pwd", "override"):
        return Risk(
            Level.IRREVERSIBLE,
            "the client warns that using a password on a tag without one can ruin it",
        )
    if command.name.startswith("hf mfu ") and options.has("key"):
        return Risk(risk.level, ATTEMPT_LIMIT)
    return risk


# Rules that look at the options. They return None when the level given by the name stands.
Rule = Callable[[Options], Risk | None]


def _factory_data(options: Options) -> Risk | None:
    return None if options.has("load") else Risk(Level.READ)


def _module_name(options: Options) -> Risk | None:
    if not options.has("set"):
        return Risk(Level.READ)
    return Risk(
        Level.IRREVERSIBLE,
        "it restarts the module, and with some firmware neither Wi-Fi nor Bluetooth work again "
        "until `hw reset` over USB",
    )


def _pairing(options: Options) -> Risk | None:
    if options.has("off"):
        return Risk(Level.IRREVERSIBLE, "anybody nearby could use the Proxmark, without a passkey")
    if options.has("on", "key"):
        return Risk(Level.IRREVERSIBLE, "whoever connects over Bluetooth will need the passkey")
    return Risk(Level.READ)


def _memory_info(options: Options) -> Risk | None:
    if options.has("write"):
        return Risk(Level.IRREVERSIBLE, "-w overwrites the signature stored in the memory")
    return None


def _ultralight_restore(options: Options) -> Risk | None:
    if options.has("s", "e", "r"):
        return Risk(Level.IRREVERSIBLE, "-s, -e and -r also write configuration pages")
    return None


def _apdu(options: Options) -> Risk:
    # With -m the header goes there, and -d only carries the data
    text = options.value("make") if options.has("make") else options.value("data")
    apdu = re.sub(r"\s", "", text or "")
    if not re.fullmatch(r"[0-9A-Fa-f]{8,}", apdu):
        return UNKNOWN_RAW
    card_class, instruction = bytes.fromhex(apdu[:4])
    # Other classes give the codes another meaning: 90 CA creates an application in a DESFire
    is_iso = card_class < PROPRIETARY_CLASSES and instruction in READ_INSTRUCTIONS
    if is_iso or (card_class, instruction) == EMV_GET_DATA:
        return Risk(Level.READ)
    return UNKNOWN_RAW


def _raw_14a(options: Options) -> Risk:
    text = "".join(options.positional)
    if not text:
        return Risk(Level.READ)  # it only turns the field on, or selects
    if not re.fullmatch(r"(?:[0-9A-Fa-f]{2})+", text):
        return UNKNOWN_RAW
    code, *rest = bytes.fromhex(text)
    if options.has("topaz"):  # with codes of its own: there, 1B writes
        return Risk(Level.READ) if code in READ_TOPAZ else UNKNOWN_RAW
    if code in READ_14A:
        return Risk(Level.READ, ATTEMPT_LIMIT if code == PWD_AUTH else "")
    if code == WRITE and len(rest) >= 5 and rest[0] not in SYSTEM_PAGES:
        return Risk(Level.WRITE)
    return UNKNOWN_RAW


def _block_write(user: UserBlocks) -> Rule:
    def rule(options: Options) -> Risk:
        if options.has(*OVERRIDES):
            return Risk(Level.IRREVERSIBLE, "it skips the checks that protect the card")
        block = _to_int(options.value(user.option))
        if block is None:
            return Risk(Level.IRREVERSIBLE, "it does not say clearly which block it writes")
        if block not in user.blocks:
            return Risk(
                Level.IRREVERSIBLE, f"block {block} may hold locks, counters, keys or configuration"
            )
        return Risk(Level.WRITE)

    return rule


def _to_int(text: str | None) -> int | None:
    try:
        return int(text, 0) if text else None
    except ValueError:
        return None


RULES: dict[str, Rule] = {
    "hf 14a apdu": _apdu,
    "hf 14a raw": _raw_14a,
    "hf 14b apdu": _apdu,
    "hf mfu restore": _ultralight_restore,
    "mem info": _memory_info,
    "pm5 bwm ble pairing": _pairing,
    "pm5 bwm name": _module_name,
    "pm5 factory": _factory_data,
    "smart raw": _apdu,
    **{name: _block_write(user) for name, user in BLOCK_WRITES.items()},
}
