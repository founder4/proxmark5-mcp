# SPDX-License-Identifier: GPL-3.0-or-later
"""Status of the device, and running any command of the client."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from mcp.server.mcpserver import Resolve

from .. import audit, catalog, risk, status
from ..app import CHANGES, READS, SAVES, engine, in_thread, tool
from ..errors import NotAllowedError, PM5Error
from ..output import present
from ..permission import NOT_ASKED, Permission, Question, ask, require
from ..redact import redact, redact_command
from ..risk_rules import Level
from ..session import clean

LONGEST_RUN = 900  # seconds; for more there is the background
LONGEST_BACKGROUND = 24 * 3600
MOST_RESULTS = 60


@tool(READS)
async def pm5_status(antennas: bool = False) -> dict[str, Any]:
    """Versions, battery, module, FPGA and warnings.

    antennas=True also measures LF and HF, with no cards on them.
    """
    answer = await in_thread(status.read, engine)
    if antennas:
        tuning = await in_thread(engine.run, "hw tune", 40)
        answer["antennas"] = status.parse_antennas(tuning.text)
    return answer


@tool(READS)
async def pm5_commands(search: str = "", command: str = "", limit: int = 20) -> dict[str, Any]:
    """Searches the client's 1,000+ commands, or gives the full help and the risk of one of them."""
    if command:
        return await in_thread(_describe, command)
    if not search:
        raise PM5Error("Give either search or command")
    found = await in_thread(catalog.search, search, _clamp(limit, MOST_RESULTS))
    return {
        "commands": [
            {"command": c.name, "summary": c.summary, "risk": risk.risk_by_name(c).level}
            for c in found
        ]
    }


def _describe(line: str) -> dict[str, Any]:
    command, args = catalog.resolve(line)
    # Without arguments there is nothing to evaluate yet: the name says what it can come to do
    found = risk.evaluate(command, args) if args else risk.risk_by_name(command)
    return {
        "command": command.name,
        "help": command.help or command.summary,
        "works_offline": command.offline,
        "risk": found.level,
        "reason": found.reason,
    }


def _command_permission(command: str) -> Question:
    try:
        found = risk.evaluate(*catalog.resolve(command))
    except PM5Error:
        return NOT_ASKED  # the tool will report the error
    if not found.needs_confirmation:
        return NOT_ASKED
    return ask(f"run `{command}`", f"There may be no way back: {found.reason}.")


@tool(CHANGES)
async def pm5_run(
    command: str,
    seconds: float = 60,
    background: bool = False,
    show_keys: bool = False,
    *,
    permission: Annotated[Permission, Resolve(_command_permission)],
) -> dict[str, Any]:
    """Runs a client command, e.g. `hf 14a info`.

    Past the time limit it is interrupted and returns what it has. Use background for long ones
    (emulation, brute force) and follow them with pm5_task. Files without a path are saved in
    captures/. The user confirms anything irreversible.
    """
    resolved, args = await in_thread(catalog.resolve, command)
    found = risk.evaluate(resolved, args)
    if found.level is Level.BLOCKED:
        raise NotAllowedError(f"`{resolved.name}` cannot be run from here: {found.reason}")
    if found.needs_confirmation:
        require(permission, command)
    if found.level not in (Level.LOCAL, Level.READ):
        shown = redact_command(command, hide_data=found.needs_confirmation)
        audit.record(action="command", level=found.level, command=shown)

    answer: dict[str, Any] = {"command": resolved.name, "risk": found.level}
    if found.reason and not found.needs_confirmation:
        answer["warning"] = found.reason
    if background:
        limit_s = _clamp(seconds, LONGEST_BACKGROUND)
        await in_thread(engine.launch, command, limit_s, local=resolved.offline)
        return answer | {"running": True, "next": "pm5_task"}

    result = await in_thread(
        engine.run, command, _clamp(seconds, LONGEST_RUN), local=resolved.offline
    )
    if not result.text:
        # Some commands keep quiet instead of saying that they found no card (upstream issue #3466)
        answer["note"] = "It printed nothing. If it needs a card, check that it is on the antenna"
    return (
        answer
        | {"code": result.code, "seconds": result.seconds, "interrupted": result.interrupted}
        | present(result.text, show_keys=show_keys)
    )


@tool(SAVES)
async def pm5_task(
    action: Literal["view", "stop"] = "view", since: int = 0, show_keys: bool = False
) -> dict[str, Any]:
    """Checks or stops whatever is in the background (command, sniff or emulation).

    It also stops a pm5_run that has not returned yet. To read only what is new, pass the `until`
    of the previous answer as since.
    """
    if running := engine.foreground:
        return await _foreground(running, stop=action == "stop")
    task = engine.task
    if not task:
        return {"task": None}
    if action == "stop" and not task.done:
        if task.kind == "sniff":
            raise PM5Error(
                "It is a sniff", "end it with pm5_sniff(action='stop') to collect the trace"
            )
        await in_thread(engine.finish, task)
    output = "".join(task.chunks)
    return {
        "task": redact(task.command)[0],
        "kind": task.kind,
        "done": task.done,
        "until": len(output),
        "code": task.result.code if task.result else None,
        "error": redact(task.error)[0] or None,
    } | present(clean(output[max(0, since) :]), show_keys=show_keys)


async def _foreground(running: str, *, stop: bool) -> dict[str, Any]:
    if stop:
        await in_thread(engine.stop_foreground)
    return {
        "task": redact(running)[0],
        "kind": "foreground",
        "done": stop,
        "next": "the call that started it returns its output",
    }


def _clamp(value: float, highest: int) -> int:
    return int(max(1, min(value, highest)))
